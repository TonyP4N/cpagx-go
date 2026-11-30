package integration

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TonyP4N/cpagx-go/internal/catalog"
	_ "github.com/jackc/pgx/v5/stdlib"
)

const adminConsoleAddr = "127.0.0.1:8095"

type consoleClient struct {
	t    *testing.T
	base string
	http *http.Client
}

func newConsoleClient(t *testing.T, base string) *consoleClient {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &consoleClient{t: t, base: base, http: &http.Client{Jar: jar}}
}

func (c *consoleClient) do(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", "http://"+adminConsoleAddr)
	res, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	raw, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(raw, &out)
	return res.StatusCode, out
}

func (c *consoleClient) login(user, password string) int {
	c.t.Helper()
	status, _ := c.do("POST", "/api/v3/session", map[string]string{"username": user, "password": password})
	return status
}

func errorCode(body map[string]any) string {
	if e, ok := body["error"].(map[string]any); ok {
		code, _ := e["code"].(string)
		return code
	}
	return ""
}

func TestAdminConsoleLifecycle(t *testing.T) {
	dsn := os.Getenv("M4_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("isolated M4_TEST_DATABASE_URL required")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	var name string
	if err = db.QueryRowContext(ctx, "SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name != "m4_validation" {
		t.Fatalf("refusing destructive tests on database %q", name)
	}
	files, err := os.ReadDir("../migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".sql") {
			continue
		}
		migration, e := os.ReadFile("../migrations/" + file.Name())
		if e != nil {
			t.Fatal(e)
		}
		if _, e = db.ExecContext(ctx, string(migration)); e != nil {
			t.Fatalf("%s: %v", file.Name(), e)
		}
	}
	if _, err = db.ExecContext(ctx, "TRUNCATE v3_users, m4_jobs CASCADE"); err != nil {
		t.Fatal(err)
	}
	const adminPassword = "initial-long-secret"
	server, err := catalog.New(db, catalog.Config{DatabaseURL: "postgres://unused", SharedRoot: t.TempDir(), ControlRoot: t.TempDir(), PublicAddr: adminConsoleAddr, InternalAddr: "127.0.0.1:8094",
		WorkerToken: "worker-secret-with-adequate-length", CoordinatorToken: "coordinator-secret-with-length", BootstrapAdminUsername: "admin", BootstrapAdminPassword: adminPassword})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ts := httptest.NewServer(server)
	defer ts.Close()

	admin := newConsoleClient(t, ts.URL)
	if status := admin.login("admin", adminPassword); status != 200 {
		t.Fatalf("admin login=%d", status)
	}
	ids := map[string]string{}
	for _, u := range []struct{ name, role string }{{"ana", "analyst"}, {"vic", "viewer"}, {"adm2", "admin"}} {
		status, body := admin.do("POST", "/api/v3/users", map[string]string{"username": u.name, "password": u.name + "-password-1", "role": u.role})
		if status != 201 {
			t.Fatalf("create %s=%d %v", u.name, status, body)
		}
		ids[u.name] = body["user"].(map[string]any)["id"].(string)
	}
	if status, _ := admin.do("POST", "/api/v3/users", map[string]string{"username": "long", "password": strings.Repeat("x", 73), "role": "viewer"}); status != 422 {
		t.Fatalf("73-byte password=%d", status)
	}
	status, body := admin.do("GET", "/api/v3/users", nil)
	if status != 200 {
		t.Fatalf("list=%d", status)
	}
	for _, raw := range body["users"].([]any) {
		u := raw.(map[string]any)
		if u["username"] == "admin" {
			ids["admin"] = u["id"].(string)
			if u["active_sessions"] != float64(1) || u["last_login_at"] == nil || u["created_at"] == nil {
				t.Fatalf("admin row=%v", u)
			}
		}
		if _, leaked := u["password_hash"]; leaked {
			t.Fatal("password hash leaked")
		}
	}

	// Last-admin and self guards.
	if status, body = admin.do("PATCH", "/api/v3/users/"+ids["admin"], map[string]bool{"disabled": true}); status != 409 || errorCode(body) != "self_disable" {
		t.Fatalf("self disable=%d %v", status, body)
	}
	if status, body = admin.do("PATCH", "/api/v3/users/"+ids["adm2"], map[string]bool{"disabled": true}); status != 200 || body["user"].(map[string]any)["disabled_at"] == nil {
		t.Fatalf("disable adm2=%d %v", status, body)
	}
	if status, body = admin.do("PATCH", "/api/v3/users/"+ids["admin"], map[string]string{"role": "viewer"}); status != 409 || errorCode(body) != "last_admin" {
		t.Fatalf("last admin demote=%d %v", status, body)
	}
	if status, _ = admin.do("PATCH", "/api/v3/users/"+strings.Repeat("0", 32), map[string]string{"role": "viewer"}); status != 404 {
		t.Fatalf("missing user=%d", status)
	}

	// Disabling signs the user out and blocks login; re-enabling with a reset password works.
	ana := newConsoleClient(t, ts.URL)
	if status = ana.login("ana", "ana-password-1"); status != 200 {
		t.Fatalf("ana login=%d", status)
	}
	if status, _ = ana.do("GET", "/api/v3/users", nil); status != 403 {
		t.Fatalf("analyst users=%d", status)
	}
	if status, _ = ana.do("GET", "/api/v3/audit", nil); status != 403 {
		t.Fatalf("analyst audit=%d", status)
	}
	if status, _ = ana.do("PATCH", "/api/v3/users/"+ids["ana"], map[string]string{"role": "admin"}); status != 403 {
		t.Fatalf("analyst self-promote=%d", status)
	}
	if status, body = admin.do("PATCH", "/api/v3/users/"+ids["ana"], map[string]bool{"disabled": true}); status != 200 || body["revoked_sessions"] != float64(1) {
		t.Fatalf("disable ana=%d %v", status, body)
	}
	if status, _ = ana.do("GET", "/api/v3/session", nil); status != 401 {
		t.Fatalf("disabled session=%d", status)
	}
	if status = ana.login("ana", "ana-password-1"); status != 401 {
		t.Fatalf("disabled login=%d", status)
	}
	if status, body = admin.do("PATCH", "/api/v3/users/"+ids["ana"], map[string]any{"disabled": false, "password": "ana-password-2"}); status != 200 || body["user"].(map[string]any)["disabled_at"] != nil {
		t.Fatalf("enable ana=%d %v", status, body)
	}
	if status = ana.login("ana", "ana-password-1"); status != 401 {
		t.Fatalf("old password login=%d", status)
	}
	if status = ana.login("ana", "ana-password-2"); status != 200 {
		t.Fatalf("new password login=%d", status)
	}

	// A login that verified the old password while a reset is in flight must not
	// outlive the reset: it waits on the user row and then sees the new hash.
	resetTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = resetTx.ExecContext(ctx, "SELECT id FROM v3_users WHERE id=$1 FOR UPDATE", ids["ana"]); err != nil {
		t.Fatal(err)
	}
	if _, err = resetTx.ExecContext(ctx, "UPDATE v3_users SET password_hash=(SELECT password_hash FROM v3_users WHERE username='vic') WHERE id=$1", ids["ana"]); err != nil {
		t.Fatal(err)
	}
	racing := newConsoleClient(t, ts.URL)
	loginDone := make(chan int, 1)
	go func() { loginDone <- racing.login("ana", "ana-password-2") }()
	time.Sleep(300 * time.Millisecond)
	if err = resetTx.Commit(); err != nil {
		t.Fatal(err)
	}
	if status = <-loginDone; status != 401 {
		t.Fatalf("login racing a reset=%d", status)
	}
	if status, _ = admin.do("PATCH", "/api/v3/users/"+ids["ana"], map[string]string{"password": "ana-password-2"}); status != 200 {
		t.Fatalf("restore ana password=%d", status)
	}
	if status = ana.login("ana", "ana-password-2"); status != 200 {
		t.Fatalf("ana relogin=%d", status)
	}

	// Signing out one's own sessions keeps the current one.
	other := newConsoleClient(t, ts.URL)
	if status = other.login("admin", adminPassword); status != 200 {
		t.Fatalf("second admin login=%d", status)
	}
	if status, body = admin.do("PATCH", "/api/v3/users/"+ids["admin"], map[string]bool{"revoke_sessions": true}); status != 200 || body["revoked_sessions"] != float64(1) {
		t.Fatalf("revoke own=%d %v", status, body)
	}
	if status, _ = admin.do("GET", "/api/v3/session", nil); status != 200 {
		t.Fatalf("current session revoked=%d", status)
	}
	if status, _ = other.do("GET", "/api/v3/session", nil); status != 401 {
		t.Fatalf("other session kept=%d", status)
	}

	// Dataset access: list, grant, owner protection, revoke.
	if _, err = db.ExecContext(ctx, "INSERT INTO v3_datasets(id,name,source_kind,source,batch,authorization_ref,created_by) VALUES('ds-admin','Admin fixture','synthetic','fixture','b1','ref',$1)", ids["ana"]); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "INSERT INTO v3_dataset_acl(dataset_id,user_id,access) VALUES('ds-admin',$1,'owner')", ids["ana"]); err != nil {
		t.Fatal(err)
	}
	if status, _ = ana.do("GET", "/api/v3/datasets/ds-admin/acl", nil); status != 403 {
		t.Fatalf("owner lists acl=%d", status)
	}
	if status, _ = admin.do("POST", "/api/v3/datasets/ds-admin/acl", map[string]string{"user_id": ids["vic"], "access": "viewer"}); status != 200 {
		t.Fatalf("grant=%d", status)
	}
	status, body = admin.do("GET", "/api/v3/datasets/ds-admin/acl", nil)
	grants, _ := body["grants"].([]any)
	if status != 200 || len(grants) != 2 || grants[0].(map[string]any)["access"] != "owner" || grants[1].(map[string]any)["username"] != "vic" {
		t.Fatalf("acl list=%d %v", status, body)
	}
	if status, body = admin.do("DELETE", "/api/v3/datasets/ds-admin/acl/"+ids["ana"], nil); status != 409 || errorCode(body) != "owner_grant" {
		t.Fatalf("owner revoke=%d %v", status, body)
	}
	if status, _ = admin.do("DELETE", "/api/v3/datasets/ds-admin/acl/"+ids["vic"], nil); status != 200 {
		t.Fatalf("revoke=%d", status)
	}
	if status, _ = admin.do("DELETE", "/api/v3/datasets/ds-admin/acl/"+ids["vic"], nil); status != 404 {
		t.Fatalf("revoke twice=%d", status)
	}
	if status, _ = admin.do("GET", "/api/v3/datasets/missing/acl", nil); status != 404 {
		t.Fatalf("missing dataset acl=%d", status)
	}
	status, body = admin.do("GET", "/api/v3/users/"+ids["ana"]+"/acl", nil)
	if grants, _ = body["grants"].([]any); status != 200 || len(grants) != 1 || grants[0].(map[string]any)["dataset_name"] != "Admin fixture" {
		t.Fatalf("user grants=%d %v", status, body)
	}

	// Audit: filters, joins and paging.
	status, body = admin.do("GET", "/api/v3/audit?action=acl_revoke", nil)
	events, _ := body["events"].([]any)
	if status != 200 || len(events) != 1 {
		t.Fatalf("audit action=%d %v", status, body)
	}
	if ev := events[0].(map[string]any); ev["username"] != "admin" || ev["dataset_name"] != "Admin fixture" || !strings.Contains(string(mustJSON(t, ev["details"])), ids["vic"]+"/viewer") {
		t.Fatalf("audit row=%v", ev)
	}
	status, body = admin.do("GET", "/api/v3/audit?limit=2", nil)
	if status != 200 || body["has_more"] != true || len(body["events"].([]any)) != 2 {
		t.Fatalf("audit page=%d %v", status, body)
	}
	cursor := int64(body["next_before"].(float64))
	status, body = admin.do("GET", "/api/v3/audit?limit=2&before="+jsonNumber(cursor), nil)
	if status != 200 || len(body["events"].([]any)) != 2 {
		t.Fatalf("audit page 2=%d %v", status, body)
	}
	for _, raw := range body["events"].([]any) {
		if int64(raw.(map[string]any)["id"].(float64)) >= cursor {
			t.Fatalf("page 2 not older: %v", body)
		}
	}
	status, body = admin.do("GET", "/api/v3/audit?problems=1", nil)
	if status != 200 {
		t.Fatalf("audit problems=%d %v", status, body)
	}
	for _, raw := range body["events"].([]any) {
		if raw.(map[string]any)["outcome"] == "ok" {
			t.Fatalf("problems filter returned ok: %v", raw)
		}
	}
	if len(body["events"].([]any)) == 0 {
		t.Fatal("expected denied logins in problems filter")
	}
	status, body = admin.do("GET", "/api/v3/audit?user_id="+ids["ana"], nil)
	if status != 200 || len(body["events"].([]any)) == 0 {
		t.Fatalf("audit user filter=%d %v", status, body)
	}
	for _, raw := range body["events"].([]any) {
		if raw.(map[string]any)["user_id"] != ids["ana"] {
			t.Fatalf("user filter leaked: %v", raw)
		}
	}
	for _, bad := range []string{"?limit=0", "?limit=201", "?before=-1", "?action=DROP", "?problems=yes", "?path=x", "?limit=1&limit=2"} {
		if status, _ = admin.do("GET", "/api/v3/audit"+bad, nil); status != 422 {
			t.Fatalf("audit %s=%d", bad, status)
		}
	}
	if status, body = admin.do("GET", "/api/v3/health/operations", nil); status != 200 {
		t.Fatalf("operations=%d %v", status, body)
	}

	// Two administrators demoting each other at once must leave one enabled admin.
	for round := 0; round < 5; round++ {
		if _, err = db.ExecContext(ctx, "UPDATE v3_users SET role='admin',disabled_at=NULL WHERE username IN ('admin','adm2')"); err != nil {
			t.Fatal(err)
		}
		first, second := newConsoleClient(t, ts.URL), newConsoleClient(t, ts.URL)
		if first.login("admin", adminPassword) != 200 || second.login("adm2", "adm2-password-1") != 200 {
			t.Fatal("race logins failed")
		}
		done := make(chan int, 2)
		go func() {
			s, _ := first.do("PATCH", "/api/v3/users/"+ids["adm2"], map[string]string{"role": "viewer"})
			done <- s
		}()
		go func() {
			s, _ := second.do("PATCH", "/api/v3/users/"+ids["admin"], map[string]string{"role": "viewer"})
			done <- s
		}()
		a, b := <-done, <-done
		var admins int
		if err = db.QueryRowContext(ctx, "SELECT count(*) FROM v3_users WHERE role='admin' AND disabled_at IS NULL").Scan(&admins); err != nil {
			t.Fatal(err)
		}
		if admins != 1 || (a == 200) == (b == 200) {
			t.Fatalf("round %d: statuses %d/%d left %d enabled admins", round, a, b, admins)
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func jsonNumber(v int64) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
