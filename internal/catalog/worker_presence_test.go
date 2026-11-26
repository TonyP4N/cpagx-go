package catalog

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

type presenceDriver struct{}
type presenceConn struct{ empty bool }
type presenceRows struct {
	columns []string
	values  []driver.Value
	done    bool
}

func (presenceDriver) Open(name string) (driver.Conn, error) {
	return presenceConn{empty: name == "empty"}, nil
}
func (presenceConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (presenceConn) Close() error                        { return nil }
func (presenceConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c presenceConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "to_regclass") {
		return &presenceRows{columns: []string{"exists"}, values: []driver.Value{true}}, nil
	}
	if strings.Contains(query, "m4_worker_observations") {
		if c.empty {
			return &presenceRows{columns: []string{"total", "fresh", "age"}, values: []driver.Value{int64(0), int64(0), nil}}, nil
		}
		return &presenceRows{columns: []string{"total", "fresh", "age"}, values: []driver.Value{int64(3), int64(2), 4.5}}, nil
	}
	return nil, errors.New("unexpected query")
}
func (r *presenceRows) Columns() []string { return r.columns }
func (r *presenceRows) Close() error      { return nil }
func (r *presenceRows) Next(values []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(values, r.values)
	return nil
}
func init() { sql.Register("catalog-presence-test", presenceDriver{}) }

func presenceServer(t *testing.T, name string) *Server {
	t.Helper()
	db, err := sql.Open("catalog-presence-test", name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &Server{DB: db}
}

func TestWorkerPresenceReportsCountsOnly(t *testing.T) {
	w := httptest.NewRecorder()
	presenceServer(t, "up").serveWorkerPresence(w, httptest.NewRequest("GET", "/api/v3/health/workers", nil))
	if w.Code != 200 {
		t.Fatalf("status=%d %s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["version"] != "worker-presence-1" || body["worker_total"] != float64(3) || body["worker_fresh"] != float64(2) || body["newest_seen_age_seconds"] != 4.5 || body["stale_seconds"] != float64(120) {
		t.Fatalf("body=%v", body)
	}
	for _, private := range []string{"\"worker\":", "workers", "queue", "errors"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatalf("presence leaked %s: %s", private, w.Body.String())
		}
	}
}

func TestWorkerPresenceWithoutObservationsIsNull(t *testing.T) {
	w := httptest.NewRecorder()
	presenceServer(t, "empty").serveWorkerPresence(w, httptest.NewRequest("GET", "/api/v3/health/workers", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "\"newest_seen_age_seconds\":null") || !strings.Contains(w.Body.String(), "\"worker_fresh\":0") {
		t.Fatalf("empty=%d %s", w.Code, w.Body.String())
	}
}

func TestWorkerPresenceBoundsAndSchema(t *testing.T) {
	s := presenceServer(t, "up")
	w := httptest.NewRecorder()
	s.serveWorkerPresence(w, httptest.NewRequest("GET", "/api/v3/health/workers?stale=1", nil))
	if w.Code != 422 {
		t.Fatalf("query=%d", w.Code)
	}
	w = httptest.NewRecorder()
	s.serveWorkerPresence(w, httptest.NewRequest("POST", "/api/v3/health/workers", nil))
	if w.Code != 405 {
		t.Fatalf("post=%d", w.Code)
	}
	missing := healthFixture(t, "up")
	w = httptest.NewRecorder()
	missing.serveWorkerPresence(w, httptest.NewRequest("GET", "/api/v3/health/workers", nil))
	if w.Code != 503 || !strings.Contains(w.Body.String(), "operations_schema_not_ready") {
		t.Fatalf("missing schema=%d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	missing.ServeHTTP(w, httptest.NewRequest("GET", "/api/v3/health/workers", nil))
	if w.Code != 401 {
		t.Fatalf("unauthenticated=%d", w.Code)
	}
}
