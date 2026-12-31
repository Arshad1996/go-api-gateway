package httpx

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestWriteErrorEnvelope(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req = req.WithContext(WithRequestID(req.Context(), "req-12345678"))
	rec := httptest.NewRecorder()

	WriteError(rec, req, http.StatusTooManyRequests, CodeRateLimited, "rate limit exceeded", map[string]any{"retry_after_seconds": 12})

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	if xcto := rec.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", xcto)
	}
	var env ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("response is not JSON: %v (%s)", err, rec.Body.String())
	}
	if env.Error.Code != CodeRateLimited || env.Error.Message != "rate limit exceeded" {
		t.Errorf("error = %+v", env.Error)
	}
	if env.Error.RequestID != "req-12345678" {
		t.Errorf("request_id = %q, want req-12345678", env.Error.RequestID)
	}
	if env.Error.Details["retry_after_seconds"] != float64(12) {
		t.Errorf("details = %v", env.Error.Details)
	}
	if strings.Contains(rec.Body.String(), "\"request_id\":\"\"") {
		t.Error("request_id must be omitted when empty rather than blank")
	}
}

func TestWriteErrorWithoutRequestIDOmitsField(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteError(rec, httptest.NewRequest(http.MethodGet, "/x", nil), http.StatusNotFound, CodeRouteNotFound, "no route", nil)
	if strings.Contains(rec.Body.String(), "request_id") {
		t.Errorf("request_id should be omitted: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "details") {
		t.Errorf("details should be omitted: %s", rec.Body.String())
	}
}

func TestRequestIDMiddleware(t *testing.T) {
	tests := []struct {
		name        string
		inbound     string
		wantExact   string
		wantReplace bool
	}{
		{"generated when absent", "", "", true},
		{"preserved when valid", "client-req-0001", "client-req-0001", false},
		{"replaced when too short", "abc", "", true},
		{"replaced when containing spaces", "valid id 12345", "", true},
		{"replaced when containing header injection", "abcdefgh\r\nX-Evil: 1", "", true},
		{"replaced when too long", strings.Repeat("a", 129), "", true},
	}
	for _, tc := range tests {
		var seen string
		h := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = RequestIDFromContext(r.Context())
			if seen == "" || !ValidRequestID(seen) {
				t.Errorf("handler saw invalid request id %q", seen)
			}
		}))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if tc.inbound != "" {
			req.Header.Set(RequestIDHeader, tc.inbound)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		header := rec.Header().Get(RequestIDHeader)
		if header == "" || header != seen {
			t.Errorf("%s: response header %q != context id %q", tc.name, header, seen)
		}
		if tc.wantReplace && header == tc.inbound {
			t.Errorf("%s: inbound id %q was reflected", tc.name, tc.inbound)
		}
		if tc.wantExact != "" && header != tc.wantExact {
			t.Errorf("%s: id = %q, want %q", tc.name, header, tc.wantExact)
		}
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}
	tests := []struct {
		name    string
		remote  string
		xff     []string
		trusted []netip.Prefix
		want    string
	}{
		{"no trusted proxies ignores XFF", "203.0.113.5:1234", []string{"1.2.3.4"}, nil, "203.0.113.5"},
		{"untrusted peer ignores XFF", "203.0.113.5:1234", []string{"1.2.3.4"}, trusted, "203.0.113.5"},
		{"trusted peer single hop", "10.0.0.2:5555", []string{"198.51.100.7"}, trusted, "198.51.100.7"},
		{"trusted chain skipped right to left", "10.0.0.2:5555", []string{"198.51.100.7, 10.1.2.3, 192.168.1.9"}, trusted, "198.51.100.7"},
		{"spoofed leftmost entry ignored", "10.0.0.2:5555", []string{"203.0.113.99, 198.51.100.7"}, trusted, "198.51.100.7"},
		{"all hops trusted returns leftmost hop", "10.0.0.2:5555", []string{"10.0.0.3"}, trusted, "10.0.0.3"},
		{"invalid XFF falls back to peer", "10.0.0.2:5555", []string{"not-an-ip"}, trusted, "10.0.0.2"},
		{"empty XFF falls back to peer", "10.0.0.2:5555", nil, trusted, "10.0.0.2"},
		{"port in XFF hop", "10.0.0.2:5555", []string{"198.51.100.8:4321"}, trusted, "198.51.100.8"},
		{"multiple XFF headers", "10.0.0.2:5555", []string{"203.0.113.1", "198.51.100.7"}, trusted, "198.51.100.7"},
		{"ipv6 peer without port", "[2001:db8::1]:443", nil, nil, "2001:db8::1"},
		{"ipv6 trusted peer", "[fd00::1]:443", []string{"2001:db8::99"}, []netip.Prefix{netip.MustParsePrefix("fd00::/8")}, "2001:db8::99"},
		{"malformed remote", "garbage", []string{"1.2.3.4"}, trusted, ""},
	}
	for _, tc := range tests {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.remote
		for _, v := range tc.xff {
			req.Header.Add("X-Forwarded-For", v)
		}
		if got := ClientIPString(req, tc.trusted); got != tc.want {
			t.Errorf("%s: ClientIP = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func parseLogLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line is not JSON: %v (%s)", err, line)
		}
		out = append(out, m)
	}
	return out
}

func TestAccessLogFieldsAndNoQueryString(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h := RequestIDMiddleware(AccessLog(logger, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := RequestLogFromContext(r.Context())
		if info == nil {
			t.Error("RequestLog missing from context")
		} else {
			info.Route = "orders"
			info.UserID = "user-1"
			info.UpstreamStatus = 200
			info.Attempts = 2
			info.ClientIP = "203.0.113.9"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})))

	req := httptest.NewRequest(http.MethodPost, "/api/orders?token=supersecret&email=a@b.example", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if strings.Contains(buf.String(), "supersecret") || strings.Contains(buf.String(), "email") {
		t.Errorf("access log leaked query string: %s", buf.String())
	}
	lines := parseLogLines(t, &buf)
	if len(lines) != 1 {
		t.Fatalf("log lines = %d, want 1", len(lines))
	}
	m := lines[0]
	checks := map[string]any{
		"msg":             "request",
		"request_id":      rec.Header().Get(RequestIDHeader),
		"method":          "POST",
		"path":            "/api/orders",
		"route":           "orders",
		"status":          float64(201),
		"bytes":           float64(11),
		"client_ip":       "203.0.113.9",
		"user_id":         "user-1",
		"upstream_status": float64(200),
		"attempts":        float64(2),
		"level":           "INFO",
	}
	for k, want := range checks {
		if got := m[k]; got != want {
			t.Errorf("log field %s = %v (%T), want %v (%T)", k, got, got, want, want)
		}
	}
	if _, ok := m["duration_ms"].(float64); !ok {
		t.Errorf("duration_ms missing or not a number: %v", m["duration_ms"])
	}
}

func TestAccessLogHealthIsDebugLevel(t *testing.T) {
	var infoBuf bytes.Buffer
	infoLogger := slog.New(slog.NewJSONHandler(&infoBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	h := AccessLog(infoLogger, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if infoBuf.Len() != 0 {
		t.Errorf("health check logged at info level: %s", infoBuf.String())
	}

	var debugBuf bytes.Buffer
	debugLogger := slog.New(slog.NewJSONHandler(&debugBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h = AccessLog(debugLogger, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
	lines := parseLogLines(t, &debugBuf)
	if len(lines) != 1 || lines[0]["route"] != "" || lines[0]["client_ip"] == "" {
		t.Errorf("debug log = %v", lines)
	}
}

func TestRecoverer(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	h := RequestIDMiddleware(AccessLog(logger, nil)(Recoverer(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}))))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/panic", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	var env ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("response not JSON: %v (%s)", err, rec.Body.String())
	}
	if env.Error.Code != CodeInternal {
		t.Errorf("code = %q, want %q", env.Error.Code, CodeInternal)
	}
	if env.Error.RequestID == "" || env.Error.RequestID != rec.Header().Get(RequestIDHeader) {
		t.Errorf("request_id = %q, header = %q", env.Error.RequestID, rec.Header().Get(RequestIDHeader))
	}
	if !strings.Contains(buf.String(), "panic recovered") || !strings.Contains(buf.String(), "boom") || !strings.Contains(buf.String(), "stack") {
		t.Errorf("panic was not logged with stack: %s", buf.String())
	}
	// The access log must still report the 500.
	lines := parseLogLines(t, &buf)
	found := false
	for _, m := range lines {
		if m["msg"] == "request" && m["status"] == float64(500) {
			found = true
		}
	}
	if !found {
		t.Errorf("access log missing 500 entry: %s", buf.String())
	}
}

func TestRecovererDoesNotWriteAfterHeadersSent(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	rec := httptest.NewRecorder()
	recorder := &StatusRecorder{ResponseWriter: rec}
	h := Recoverer(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("partial"))
		panic("late")
	}))
	h.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/late", nil))
	if rec.Code != http.StatusAccepted {
		t.Errorf("status = %d, want 202 (original status kept)", rec.Code)
	}
	if rec.Body.String() != "partial" {
		t.Errorf("body = %q, want partial", rec.Body.String())
	}
	if !strings.Contains(buf.String(), "panic recovered") {
		t.Errorf("panic not logged: %s", buf.String())
	}
}

func TestSecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("security headers = %v", rec.Header())
	}
}

func TestStatusRecorder(t *testing.T) {
	rec := httptest.NewRecorder()
	sr := &StatusRecorder{ResponseWriter: rec}
	_, _ = sr.Write([]byte("hello"))
	_, _ = sr.Write([]byte(" world"))
	sr.WriteHeader(http.StatusTeapot) // ignored: too late
	if sr.Status != http.StatusOK || sr.Bytes != 11 {
		t.Errorf("recorder = status %d bytes %d, want 200 and 11", sr.Status, sr.Bytes)
	}
	if sr.Unwrap() != rec {
		t.Error("Unwrap must return the underlying writer")
	}
}

func TestValidRequestID(t *testing.T) {
	valid := []string{"12345678", "550e8400-e29b-41d4-a716-446655440000", "req:abc_DEF-1.2", strings.Repeat("a", 128)}
	invalid := []string{"", "short", "has space 123", "abc\n12345678", "abc\r\nX: y", strings.Repeat("a", 129), "unicode-ééééé-1"}
	for _, s := range valid {
		if !ValidRequestID(s) {
			t.Errorf("ValidRequestID(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if ValidRequestID(s) {
			t.Errorf("ValidRequestID(%q) = true, want false", s)
		}
	}
}
