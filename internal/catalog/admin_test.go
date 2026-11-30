package catalog

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// Database-backed behaviour (last-admin guard, sign-out, ACL revoke, audit paging)
// is covered in internal/jobs/integration/admin_console_test.go. These checks
// stop before any query, so they run without PostgreSQL.

func TestAdminRoutesRequireAdministrator(t *testing.T) {
	s := &Server{}
	cases := []struct {
		method, path string
		parts        []string
		serve        func(*Server, *principal, string, string, []string) int
	}{
		{"GET", "/api/v3/users", []string{"users"}, serveUsersStatus},
		{"PATCH", "/api/v3/users/u1", []string{"users", "u1"}, serveUsersStatus},
		{"GET", "/api/v3/users/u1/acl", []string{"users", "u1", "acl"}, serveUsersStatus},
		{"GET", "/api/v3/datasets/d1/acl", []string{"datasets", "d1", "acl"}, serveACLStatus},
		{"DELETE", "/api/v3/datasets/d1/acl/u1", []string{"datasets", "d1", "acl", "u1"}, serveACLStatus},
		{"POST", "/api/v3/datasets/d1/acl", []string{"datasets", "d1", "acl"}, serveACLStatus},
		{"GET", "/api/v3/audit?action=login", []string{"audit"}, serveAuditStatus},
	}
	for _, role := range []string{"analyst", "viewer"} {
		for _, c := range cases {
			if got := c.serve(s, &principal{ID: "u1", Role: role}, c.method, c.path, c.parts); got != 403 {
				t.Fatalf("%s %s as %s=%d", c.method, c.path, role, got)
			}
		}
	}
}

func TestUserUpdateValidationStopsBeforeDatabase(t *testing.T) {
	s := &Server{}
	admin := &principal{ID: "self", Role: "admin"}
	for name, raw := range map[string]string{
		"empty":         `{}`,
		"unknown field": `{"role":"viewer","username":"x"}`,
		"bad role":      `{"role":"root"}`,
		"short pass":    `{"password":"short"}`,
		"long pass":     `{"password":"` + strings.Repeat("x", 73) + `"}`,
		"two objects":   `{"role":"viewer"}{}`,
		"not json":      `role=viewer`,
	} {
		w := httptest.NewRecorder()
		s.serveUsers(w, httptest.NewRequest("PATCH", "/api/v3/users/u1", strings.NewReader(raw)), admin, []string{"users", "u1"})
		if w.Code != 422 {
			t.Fatalf("%s=%d %s", name, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	s.serveUsers(w, httptest.NewRequest("PATCH", "/api/v3/users/self", strings.NewReader(`{"disabled":true}`)), admin, []string{"users", "self"})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "self_disable") {
		t.Fatalf("self disable=%d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.serveUsers(w, httptest.NewRequest("POST", "/api/v3/users", strings.NewReader(`{"username":"long","password":"`+strings.Repeat("x", 73)+`","role":"viewer"}`)), admin, []string{"users"})
	if w.Code != 422 {
		t.Fatalf("create long password=%d", w.Code)
	}
}

func TestAdminRouteShapes(t *testing.T) {
	s := &Server{}
	admin := &principal{ID: "self", Role: "admin"}
	for _, c := range []struct {
		method string
		parts  []string
		want   int
	}{
		{"DELETE", []string{"users"}, 405},
		{"DELETE", []string{"users", "u1"}, 405},
		{"POST", []string{"users", "u1", "acl"}, 405},
		{"GET", []string{"users", "../etc"}, 404},
		{"GET", []string{"users", "u1", "sessions"}, 404},
	} {
		w := httptest.NewRecorder()
		s.serveUsers(w, httptest.NewRequest(c.method, "/api/v3/"+strings.Join(c.parts, "/"), nil), admin, c.parts)
		if w.Code != c.want {
			t.Fatalf("%s %v=%d want %d", c.method, c.parts, w.Code, c.want)
		}
	}
	for _, c := range []struct {
		method string
		parts  []string
		want   int
	}{
		{"PUT", []string{"datasets", "d1", "acl"}, 405},
		{"GET", []string{"datasets", "d1", "acl", "u1"}, 405},
		{"DELETE", []string{"datasets", "d1", "acl", "bad id"}, 404},
		{"GET", []string{"datasets", "d1", "acl", "u1", "x"}, 404},
	} {
		w := httptest.NewRecorder()
		s.serveACL(w, httptest.NewRequest(c.method, "/api/v3/datasets/d1/acl", nil), admin, "d1", c.parts)
		if w.Code != c.want {
			t.Fatalf("%s %v=%d want %d", c.method, c.parts, w.Code, c.want)
		}
	}
}

func TestAuditQueryIsBounded(t *testing.T) {
	s := &Server{}
	admin := &principal{ID: "self", Role: "admin"}
	for _, query := range []string{"?limit=0", "?limit=201", "?before=-1", "?before=x", "?action=Login", "?action=a-b", "?user_id=../x", "?dataset_id=a%20b", "?problems=true", "?path=/etc", "?limit=1&limit=2"} {
		w := httptest.NewRecorder()
		s.serveAudit(w, httptest.NewRequest("GET", "/api/v3/audit"+query, nil), admin)
		if w.Code != 422 {
			t.Fatalf("%s=%d", query, w.Code)
		}
	}
	w := httptest.NewRecorder()
	s.serveAudit(w, httptest.NewRequest("POST", "/api/v3/audit", nil), admin)
	if w.Code != 405 {
		t.Fatalf("post=%d", w.Code)
	}
}

func serveUsersStatus(s *Server, p *principal, method, path string, parts []string) int {
	w := httptest.NewRecorder()
	s.serveUsers(w, httptest.NewRequest(method, path, strings.NewReader(`{"role":"viewer"}`)), p, parts)
	return w.Code
}
func serveACLStatus(s *Server, p *principal, method, path string, parts []string) int {
	w := httptest.NewRecorder()
	s.serveACL(w, httptest.NewRequest(method, path, strings.NewReader(`{"user_id":"u2","access":"viewer"}`)), p, "d1", parts)
	return w.Code
}
func serveAuditStatus(s *Server, p *principal, method, path string, _ []string) int {
	w := httptest.NewRecorder()
	s.serveAudit(w, httptest.NewRequest(method, path, nil), p)
	return w.Code
}
