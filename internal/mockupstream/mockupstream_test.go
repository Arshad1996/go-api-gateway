package mockupstream

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(New().Handler())
	t.Cleanup(srv.Close)
	return srv
}

func TestEchoRedactsCredentialsAndReportsGatewayHeaders(t *testing.T) {
	srv := newUpstream(t)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/echo/deep?x=1&x=2", strings.NewReader("hello gateway"))
	req.Header.Set("Authorization", "Bearer super-secret-token")
	req.Header.Set("X-Request-Id", "req-12345678")
	req.Header.Set("X-User-Id", "alice")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if resp.Header.Get("Server") != "mock-upstream/1.0" || resp.Header.Get("X-Powered-By") != "mock-upstream" {
		t.Errorf("expected noisy upstream headers for the gateway to strip: %v", resp.Header)
	}
	var out echoResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Method != http.MethodPost || out.Path != "/echo/deep" || out.RequestID != "req-12345678" || out.UserID != "alice" {
		t.Errorf("echo = %+v", out)
	}
	if out.Headers["Authorization"] != "[redacted]" {
		t.Errorf("Authorization = %q, want [redacted]", out.Headers["Authorization"])
	}
	if strings.Contains(strings.Join(out.Query["x"], ","), "2") == false || out.Body != "hello gateway" || out.BodyBytes != 13 {
		t.Errorf("echo query/body = %+v", out)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "super-secret-token") {
		t.Error("echo response leaked the Authorization value")
	}
}

func TestEchoLargeBodyIsSummarised(t *testing.T) {
	srv := newUpstream(t)
	body := strings.Repeat("a", echoPreviewBytes+10)
	resp, err := http.Post(srv.URL+"/echo", "text/plain", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out echoResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.BodyBytes != len(body) || out.Body != previewMarker {
		t.Errorf("body_bytes=%d body=%q, want %d and preview marker", out.BodyBytes, out.Body, len(body))
	}
}

func TestOrders(t *testing.T) {
	srv := newUpstream(t)
	resp, err := http.Get(srv.URL + "/orders")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list struct {
		Service string  `json:"service"`
		Orders  []order `json:"orders"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if list.Service != serviceName || len(list.Orders) != 3 {
		t.Errorf("orders = %+v", list)
	}

	resp, err = http.Post(srv.URL+"/orders", "application/json", strings.NewReader(`{"customer":"Test Buyer","total_cents":2500}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("POST /orders status = %d, want 201", resp.StatusCode)
	}

	resp, err = http.Post(srv.URL+"/orders", "application/json", strings.NewReader("not json"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("POST /orders invalid status = %d, want 400", resp.StatusCode)
	}
}

func TestFlakyFailsThenSucceedsPerKey(t *testing.T) {
	srv := newUpstream(t)
	statuses := func(key string) []int {
		var out []int
		for i := 0; i < 3; i++ {
			resp, err := http.Get(srv.URL + "/flaky?key=" + key)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			out = append(out, resp.StatusCode)
		}
		return out
	}
	got := statuses("a")
	want := []int{503, 200, 200}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("key a statuses = %v, want %v", got, want)
		}
	}
	if other := statuses("b"); other[0] != 503 {
		t.Errorf("key b is not isolated from key a: %v", other)
	}
}

func TestFailAndLarge(t *testing.T) {
	srv := newUpstream(t)
	resp, err := http.Get(srv.URL + "/fail")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("/fail status = %d, want 500", resp.StatusCode)
	}

	resp, err = http.Get(srv.URL + "/large?bytes=12345")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	n, _ := io.Copy(io.Discard, resp.Body)
	if n != 12345 || resp.ContentLength != 12345 {
		t.Errorf("/large bytes = %d content-length = %d, want 12345", n, resp.ContentLength)
	}
}

func TestSlowRespectsTimeoutAndContext(t *testing.T) {
	srv := newUpstream(t)
	start := time.Now()
	resp, err := http.Get(srv.URL + "/slow?ms=20")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || time.Since(start) < 15*time.Millisecond {
		t.Errorf("slow status = %d after %s", resp.StatusCode, time.Since(start))
	}

	// A canceled request returns promptly without a response.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/slow?ms=5000", nil)
	client := &http.Client{Timeout: 50 * time.Millisecond}
	start = time.Now()
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
		t.Error("expected timeout error from slow endpoint")
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("slow endpoint ignored cancellation: took %s", time.Since(start))
	}
}
