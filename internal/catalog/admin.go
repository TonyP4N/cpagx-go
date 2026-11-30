package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Administrator console: user lifecycle, dataset access and the audit trail.
// Every mutation commits together with its audit row. Passwords, hashes and
// session tokens never enter audit details or responses.

// bcrypt ignores bytes past 72, so longer passwords would silently truncate.
const (
	minPasswordBytes = 12
	maxPasswordBytes = 72
)

var auditAction = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

type adminUser struct {
	ID             string     `json:"id"`
	Username       string     `json:"username"`
	Role           string     `json:"role"`
	DisabledAt     *time.Time `json:"disabled_at"`
	CreatedAt      time.Time  `json:"created_at"`
	ActiveSessions int64      `json:"active_sessions"`
	LastLoginAt    *time.Time `json:"last_login_at"`
	DatasetGrants  int64      `json:"dataset_grants"`
}

const adminUserSelect = `SELECT u.id,u.username,u.role,u.disabled_at,u.created_at,
 (SELECT count(*) FROM v3_sessions x WHERE x.user_id=u.id AND x.revoked_at IS NULL AND x.expires_at>clock_timestamp()),
 (SELECT max(x.created_at) FROM v3_sessions x WHERE x.user_id=u.id),
 (SELECT count(*) FROM v3_dataset_acl a WHERE a.user_id=u.id)
 FROM v3_users u`

type rowScanner interface{ Scan(...any) error }

func scanAdminUser(row rowScanner) (adminUser, error) {
	var u adminUser
	err := row.Scan(&u.ID, &u.Username, &u.Role, &u.DisabledAt, &u.CreatedAt, &u.ActiveSessions, &u.LastLoginAt, &u.DatasetGrants)
	return u, err
}

func validRole(role string) bool { return role == "admin" || role == "analyst" || role == "viewer" }
func validPassword(v string) bool {
	return len(v) >= minPasswordBytes && len(v) <= maxPasswordBytes
}

func (s *Server) serveUsers(w http.ResponseWriter, r *http.Request, p *principal, parts []string) {
	if p.Role != "admin" {
		fail(w, 403, "forbidden", "access denied")
		return
	}
	switch {
	case len(parts) == 1 && r.Method == "GET":
		s.listUsers(w, r)
	case len(parts) == 1 && r.Method == "POST":
		s.createUser(w, r, p)
	case len(parts) == 1:
		fail(w, 405, "method_not_allowed", "method not allowed")
	case !safeID.MatchString(parts[1]):
		fail(w, 404, "not_found", "user not found")
	case len(parts) == 2 && r.Method == "PATCH":
		s.updateUser(w, r, p, parts[1])
	case len(parts) == 3 && parts[2] == "acl" && r.Method == "GET":
		s.listUserGrants(w, r, parts[1])
	case len(parts) == 2 || (len(parts) == 3 && parts[2] == "acl"):
		fail(w, 405, "method_not_allowed", "method not allowed")
	default:
		fail(w, 404, "not_found", "route not found")
	}
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	rows, e := s.DB.QueryContext(r.Context(), adminUserSelect+" ORDER BY u.username LIMIT 500")
	if e != nil {
		fail(w, 503, "database_error", "users unavailable")
		return
	}
	defer rows.Close()
	out := []adminUser{}
	for rows.Next() {
		u, err := scanAdminUser(rows)
		if err != nil {
			fail(w, 503, "database_error", "user row unavailable")
			return
		}
		out = append(out, u)
	}
	if rows.Err() != nil {
		fail(w, 503, "database_error", "users incomplete")
		return
	}
	respond(w, 200, map[string]any{"users": out})
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, p *principal) {
	var q struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if body(w, r, &q, 4096) != nil || len(q.Username) < 2 || len(q.Username) > 100 || !validPassword(q.Password) || !validRole(q.Role) {
		fail(w, 422, "invalid_user", "invalid user properties")
		return
	}
	h, e := bcrypt.GenerateFromPassword([]byte(q.Password), bcrypt.DefaultCost)
	if e != nil {
		fail(w, 500, "hash_error", "could not create user")
		return
	}
	id := newID()
	tx, e := s.DB.BeginTx(r.Context(), nil)
	if e != nil {
		fail(w, 503, "database_error", "user unavailable")
		return
	}
	defer tx.Rollback()
	_, e = tx.ExecContext(r.Context(), "INSERT INTO v3_users(id,username,role,password_hash) VALUES($1,$2,$3,$4)", id, q.Username, q.Role, string(h))
	if e == nil {
		e = auditTx(r.Context(), tx, p, "", "", "user_create", "ok", id)
	}
	if e != nil || tx.Commit() != nil {
		fail(w, 409, "user_conflict", "username exists")
		return
	}
	respond(w, 201, map[string]any{"user": principal{id, q.Username, q.Role}})
}

type userUpdate struct {
	Role           *string `json:"role"`
	Disabled       *bool   `json:"disabled"`
	Password       *string `json:"password"`
	RevokeSessions bool    `json:"revoke_sessions"`
}

var errLastAdmin = errors.New("last active administrator")

// updateUser applies role, enable/disable, password reset and sign-out in one
// transaction. Active administrators are locked in id order before the target
// row, so two concurrent demotions cannot both pass the last-admin check.
func (s *Server) updateUser(w http.ResponseWriter, r *http.Request, p *principal, id string) {
	var q userUpdate
	if body(w, r, &q, 4096) != nil || (q.Role == nil && q.Disabled == nil && q.Password == nil && !q.RevokeSessions) ||
		(q.Role != nil && !validRole(*q.Role)) || (q.Password != nil && !validPassword(*q.Password)) {
		fail(w, 422, "invalid_user_update", "invalid user update")
		return
	}
	if q.Disabled != nil && *q.Disabled && id == p.ID {
		fail(w, 409, "self_disable", "administrators cannot disable their own account")
		return
	}
	var hash []byte
	if q.Password != nil {
		var e error
		if hash, e = bcrypt.GenerateFromPassword([]byte(*q.Password), bcrypt.DefaultCost); e != nil {
			fail(w, 500, "hash_error", "could not set password")
			return
		}
	}
	// Signing out the caller's own other sessions keeps the current one alive.
	keep := ""
	if c, e := r.Cookie("cpag_session"); e == nil && id == p.ID {
		keep = tokenHash(c.Value)
	}
	revoked, err := s.applyUserUpdate(r.Context(), p, id, q, hash, keep)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		fail(w, 404, "not_found", "user not found")
		return
	case errors.Is(err, errLastAdmin):
		fail(w, 409, "last_admin", "at least one enabled administrator must remain")
		return
	case err != nil:
		fail(w, 503, "database_error", "user update unavailable")
		return
	}
	// The change is committed; a failed re-read must not report it as failed.
	var user any
	if u, err := scanAdminUser(s.DB.QueryRowContext(r.Context(), adminUserSelect+" WHERE u.id=$1", id)); err == nil {
		user = u
	}
	respond(w, 200, map[string]any{"user": user, "revoked_sessions": revoked})
}

func (s *Server) applyUserUpdate(ctx context.Context, p *principal, id string, q userUpdate, hash []byte, keep string) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	demoting := (q.Role != nil && *q.Role != "admin") || (q.Disabled != nil && *q.Disabled)
	admins := map[string]bool{}
	if demoting {
		rows, e := tx.QueryContext(ctx, "SELECT id FROM v3_users WHERE role='admin' AND disabled_at IS NULL ORDER BY id FOR UPDATE")
		if e != nil {
			return 0, e
		}
		for rows.Next() {
			var admin string
			if e = rows.Scan(&admin); e != nil {
				rows.Close()
				return 0, e
			}
			admins[admin] = true
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return 0, e
		}
	}
	var role string
	var disabled *time.Time
	if err = tx.QueryRowContext(ctx, "SELECT role,disabled_at FROM v3_users WHERE id=$1 FOR UPDATE", id).Scan(&role, &disabled); err != nil {
		return 0, err
	}
	if demoting && admins[id] && len(admins) <= 1 {
		return 0, errLastAdmin
	}
	audit := func(action, object string) error {
		return auditTx(ctx, tx, p, "", "", action, "ok", object)
	}
	revokeAll := q.RevokeSessions || q.Password != nil
	if q.Role != nil && *q.Role != role {
		if _, err = tx.ExecContext(ctx, "UPDATE v3_users SET role=$2 WHERE id=$1", id, *q.Role); err == nil {
			err = audit("user_role_change", id+"/"+role+"->"+*q.Role)
		}
		if err != nil {
			return 0, err
		}
	}
	if q.Disabled != nil && *q.Disabled != (disabled != nil) {
		action := "user_enable"
		update := "UPDATE v3_users SET disabled_at=NULL WHERE id=$1"
		if *q.Disabled {
			action, update, revokeAll = "user_disable", "UPDATE v3_users SET disabled_at=clock_timestamp() WHERE id=$1", true
		}
		if _, err = tx.ExecContext(ctx, update, id); err == nil {
			err = audit(action, id)
		}
		if err != nil {
			return 0, err
		}
	}
	if q.Password != nil {
		if _, err = tx.ExecContext(ctx, "UPDATE v3_users SET password_hash=$2 WHERE id=$1", id, string(hash)); err == nil {
			err = audit("user_password_reset", id)
		}
		if err != nil {
			return 0, err
		}
	}
	var revoked int64
	if revokeAll {
		res, e := tx.ExecContext(ctx, "UPDATE v3_sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp() AND token_hash<>$2", id, keep)
		if e != nil {
			return 0, e
		}
		if revoked, e = res.RowsAffected(); e != nil {
			return 0, e
		}
		if e = audit("user_sessions_revoke", id+"/"+strconv.FormatInt(revoked, 10)); e != nil {
			return 0, e
		}
	}
	return revoked, tx.Commit()
}

func (s *Server) listUserGrants(w http.ResponseWriter, r *http.Request, id string) {
	var exists bool
	if e := s.DB.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM v3_users WHERE id=$1)", id).Scan(&exists); e != nil {
		fail(w, 503, "database_error", "access unavailable")
		return
	} else if !exists {
		fail(w, 404, "not_found", "user not found")
		return
	}
	rows, e := s.DB.QueryContext(r.Context(), "SELECT a.dataset_id,d.name,a.access FROM v3_dataset_acl a JOIN v3_datasets d ON d.id=a.dataset_id WHERE a.user_id=$1 ORDER BY d.name,a.dataset_id LIMIT 500", id)
	if e != nil {
		fail(w, 503, "database_error", "access unavailable")
		return
	}
	defer rows.Close()
	out := []map[string]string{}
	for rows.Next() {
		var dataset, name, access string
		if rows.Scan(&dataset, &name, &access) != nil {
			fail(w, 503, "database_error", "access row unavailable")
			return
		}
		out = append(out, map[string]string{"dataset_id": dataset, "dataset_name": name, "access": access})
	}
	if rows.Err() != nil {
		fail(w, 503, "database_error", "access incomplete")
		return
	}
	respond(w, 200, map[string]any{"user_id": id, "grants": out})
}

// serveACL handles /datasets/{id}/acl[/{user}] for administrators.
func (s *Server) serveACL(w http.ResponseWriter, r *http.Request, p *principal, id string, parts []string) {
	switch {
	case len(parts) == 3 && r.Method == "POST":
		s.grantACL(w, r, p, id)
	case len(parts) == 3 && r.Method == "GET":
		s.listACL(w, r, p, id)
	case len(parts) == 4 && r.Method == "DELETE":
		s.revokeACL(w, r, p, id, parts[3])
	case len(parts) == 3 || len(parts) == 4:
		fail(w, 405, "method_not_allowed", "method not allowed")
	default:
		fail(w, 404, "not_found", "route not found")
	}
}

func (s *Server) listACL(w http.ResponseWriter, r *http.Request, p *principal, id string) {
	if p.Role != "admin" {
		fail(w, 403, "forbidden", "admin required")
		return
	}
	var exists bool
	if e := s.DB.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM v3_datasets WHERE id=$1)", id).Scan(&exists); e != nil {
		fail(w, 503, "database_error", "access unavailable")
		return
	} else if !exists {
		fail(w, 404, "not_found", "dataset not found")
		return
	}
	rows, e := s.DB.QueryContext(r.Context(), "SELECT a.user_id,u.username,u.role,u.disabled_at,a.access FROM v3_dataset_acl a JOIN v3_users u ON u.id=a.user_id WHERE a.dataset_id=$1 ORDER BY a.access='owner' DESC,u.username LIMIT 500", id)
	if e != nil {
		fail(w, 503, "database_error", "access unavailable")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var user, name, role, access string
		var disabled *time.Time
		if rows.Scan(&user, &name, &role, &disabled, &access) != nil {
			fail(w, 503, "database_error", "access row unavailable")
			return
		}
		out = append(out, map[string]any{"user_id": user, "username": name, "role": role, "disabled_at": disabled, "access": access})
	}
	if rows.Err() != nil {
		fail(w, 503, "database_error", "access incomplete")
		return
	}
	respond(w, 200, map[string]any{"dataset_id": id, "grants": out})
}

// revokeACL removes a viewer or analyst grant. The creator's owner row is the
// dataset's provenance and is never removed here.
func (s *Server) revokeACL(w http.ResponseWriter, r *http.Request, p *principal, id, user string) {
	if p.Role != "admin" {
		fail(w, 403, "forbidden", "admin required")
		return
	}
	if !safeID.MatchString(user) {
		fail(w, 404, "not_found", "grant not found")
		return
	}
	tx, e := s.DB.BeginTx(r.Context(), nil)
	if e != nil {
		fail(w, 503, "database_error", "access unavailable")
		return
	}
	defer tx.Rollback()
	var access string
	e = tx.QueryRowContext(r.Context(), "SELECT access FROM v3_dataset_acl WHERE dataset_id=$1 AND user_id=$2 FOR UPDATE", id, user).Scan(&access)
	if errors.Is(e, sql.ErrNoRows) {
		fail(w, 404, "not_found", "grant not found")
		return
	} else if e != nil {
		fail(w, 503, "database_error", "access unavailable")
		return
	}
	if access == "owner" {
		fail(w, 409, "owner_grant", "the dataset owner's access cannot be removed")
		return
	}
	_, e = tx.ExecContext(r.Context(), "DELETE FROM v3_dataset_acl WHERE dataset_id=$1 AND user_id=$2", id, user)
	if e == nil {
		e = auditTx(r.Context(), tx, p, id, "", "acl_revoke", "ok", user+"/"+access)
	}
	if e != nil || tx.Commit() != nil {
		fail(w, 503, "database_error", "access revoke failed")
		return
	}
	respond(w, 200, map[string]any{"dataset_id": id, "user_id": user, "revoked": access})
}

type auditEvent struct {
	ID          int64           `json:"id"`
	OccurredAt  time.Time       `json:"occurred_at"`
	UserID      *string         `json:"user_id"`
	Username    *string         `json:"username"`
	DatasetID   *string         `json:"dataset_id"`
	DatasetName *string         `json:"dataset_name"`
	JobID       *string         `json:"job_id"`
	Action      string          `json:"action"`
	Outcome     string          `json:"outcome"`
	Details     json.RawMessage `json:"details"`
}

// serveAudit pages the audit trail newest first. With no query it keeps the
// original contract: the latest 200 events.
func (s *Server) serveAudit(w http.ResponseWriter, r *http.Request, p *principal) {
	if p.Role != "admin" {
		fail(w, 403, "forbidden", "access denied")
		return
	}
	if r.Method != "GET" {
		fail(w, 405, "method_not_allowed", "method not allowed")
		return
	}
	query := r.URL.Query()
	allowed := map[string]bool{"limit": true, "before": true, "action": true, "user_id": true, "dataset_id": true, "problems": true}
	for name, values := range query {
		if !allowed[name] || len(values) != 1 {
			fail(w, 422, "invalid_query", "unsupported audit query")
			return
		}
	}
	limit, e1 := boundedOperationInt(r, "limit", 200, 1, 200)
	before, e2 := strconv.ParseInt(query.Get("before"), 10, 64)
	if query.Get("before") == "" {
		before, e2 = 0, nil
	}
	action, user, dataset, problems := query.Get("action"), query.Get("user_id"), query.Get("dataset_id"), query.Get("problems")
	if e1 != nil || e2 != nil || before < 0 || (action != "" && !auditAction.MatchString(action)) ||
		(user != "" && !safeID.MatchString(user)) || (dataset != "" && !safeID.MatchString(dataset)) || !(problems == "" || problems == "1") {
		fail(w, 422, "invalid_query", "invalid audit query")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// Only the filters present enter the WHERE clause, so each one can use its
	// (column, id) index from migration 021 instead of an always-true OR branch.
	where, args := []string{}, []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.Replace(cond, "?", "$"+strconv.Itoa(len(args)), 1))
	}
	if before > 0 {
		add("e.id<?", before)
	}
	if action != "" {
		add("e.action=?", action)
	}
	if user != "" {
		add("e.user_id=?", user)
	}
	if dataset != "" {
		add("e.dataset_id=?", dataset)
	}
	if problems != "" {
		where = append(where, "e.outcome NOT IN ('ok','accepted','queued')")
	}
	clause := ""
	if len(where) > 0 {
		clause = " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit+1)
	rows, e := s.DB.QueryContext(ctx, `SELECT e.id,e.occurred_at,e.user_id,u.username,e.dataset_id,d.name,e.job_id,e.action,e.outcome,e.details
 FROM v3_audit_events e LEFT JOIN v3_users u ON u.id=e.user_id LEFT JOIN v3_datasets d ON d.id=e.dataset_id`+clause+`
 ORDER BY e.id DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if e != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			fail(w, 504, "audit_query_timeout", "audit query took too long; narrow the filters")
			return
		}
		fail(w, 503, "database_error", "audit unavailable")
		return
	}
	defer rows.Close()
	out := []auditEvent{}
	for rows.Next() {
		var ev auditEvent
		if err := rows.Scan(&ev.ID, &ev.OccurredAt, &ev.UserID, &ev.Username, &ev.DatasetID, &ev.DatasetName, &ev.JobID, &ev.Action, &ev.Outcome, &ev.Details); err != nil {
			fail(w, 503, "database_error", "audit row unavailable")
			return
		}
		out = append(out, ev)
	}
	if rows.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			fail(w, 504, "audit_query_timeout", "audit query took too long; narrow the filters")
			return
		}
		fail(w, 503, "database_error", "audit incomplete")
		return
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	var next any
	if more {
		next = out[len(out)-1].ID
	}
	respond(w, 200, map[string]any{"events": out, "has_more": more, "next_before": next})
}
