// Package mockupstream is a synthetic upstream service used by local demos,
// Compose, load tests and documentation. It has no external dependencies and
// exposes deterministic endpoints for healthy, slow, flaky, failing and large
// responses. All data is fictional.
package mockupstream

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	serviceName       = "mock-upstream"
	maxEchoBodyBytes  = 1 << 20
	echoPreviewBytes  = 256
	maxOrderBodyBytes = 64 << 10
	maxLargeBytes     = 32 << 20
	defaultLargeBytes = 5 << 20
	previewMarker     = "[omitted: body larger than 256 bytes]"
)

// Service is the mock upstream HTTP handler.
type Service struct {
	now     func() time.Time
	mu      sync.Mutex
	flaky   map[string]int
	handler http.Handler
}

// New returns a mock upstream service.
func New() *Service {
	s := &Service{now: time.Now, flaky: make(map[string]int)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("/echo", s.handleEcho)
	mux.HandleFunc("/echo/", s.handleEcho)
	mux.HandleFunc("GET /orders", s.handleListOrders)
	mux.HandleFunc("POST /orders", s.handleCreateOrder)
	mux.HandleFunc("GET /slow", s.handleSlow)
	mux.HandleFunc("GET /flaky", s.handleFlaky)
	mux.HandleFunc("GET /fail", s.handleFail)
	mux.HandleFunc("GET /large", s.handleLarge)
	s.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Headers that a well-behaved gateway strips from responses.
		w.Header().Set("Server", "mock-upstream/1.0")
		w.Header().Set("X-Powered-By", "mock-upstream")
		mux.ServeHTTP(w, r)
	})
	return s
}

// Handler returns the HTTP handler.
func (s *Service) Handler() http.Handler { return s.handler }

func (s *Service) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": serviceName})
}

type echoResponse struct {
	Service   string              `json:"service"`
	Method    string              `json:"method"`
	Path      string              `json:"path"`
	Query     map[string][]string `json:"query,omitempty"`
	Headers   map[string]string   `json:"headers"`
	RequestID string              `json:"request_id,omitempty"`
	UserID    string              `json:"user_id,omitempty"`
	BodyBytes int                 `json:"body_bytes"`
	Body      string              `json:"body,omitempty"`
}

func (s *Service) handleEcho(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxEchoBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not read request body"})
		return
	}
	headers := make(map[string]string, len(r.Header))
	for name, values := range r.Header {
		value := strings.Join(values, ", ")
		switch http.CanonicalHeaderKey(name) {
		case "Authorization", "Cookie", "Proxy-Authorization":
			value = "[redacted]"
		}
		headers[name] = value
	}
	resp := echoResponse{
		Service:   serviceName,
		Method:    r.Method,
		Path:      r.URL.Path,
		Query:     r.URL.Query(),
		Headers:   headers,
		RequestID: r.Header.Get("X-Request-ID"),
		UserID:    r.Header.Get("X-User-Id"),
		BodyBytes: len(body),
	}
	if len(body) <= echoPreviewBytes {
		resp.Body = string(body)
	} else {
		resp.Body = previewMarker
	}
	writeJSON(w, http.StatusOK, resp)
}

type order struct {
	ID         string `json:"id"`
	Customer   string `json:"customer"`
	Status     string `json:"status"`
	TotalCents int64  `json:"total_cents"`
	Currency   string `json:"currency"`
}

func (s *Service) handleListOrders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"service": serviceName,
		"orders": []order{
			{ID: "ord-demo-1001", Customer: "Demo Customer", Status: "processing", TotalCents: 12900, Currency: "USD"},
			{ID: "ord-demo-1002", Customer: "Sample Buyer", Status: "shipped", TotalCents: 4500, Currency: "USD"},
			{ID: "ord-demo-1003", Customer: "Example Account", Status: "delivered", TotalCents: 8990, Currency: "USD"},
		},
	})
}

func (s *Service) handleCreateOrder(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxOrderBodyBytes+1))
	if err != nil || len(body) > maxOrderBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "order body too large"})
		return
	}
	var payload struct {
		Customer   string `json:"customer"`
		TotalCents int64  `json:"total_cents"`
	}
	if len(body) == 0 || json.Unmarshal(body, &payload) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body must be a JSON object with customer and total_cents"})
		return
	}
	if strings.TrimSpace(payload.Customer) == "" || payload.TotalCents <= 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "customer and a positive total_cents are required"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"service":  serviceName,
		"id":       "ord-demo-new",
		"customer": payload.Customer,
		"status":   "accepted",
	})
}

func (s *Service) handleSlow(w http.ResponseWriter, r *http.Request) {
	ms := clampQueryInt(r, "ms", 1000, 0, 10000)
	timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
		writeJSON(w, http.StatusOK, map[string]any{"service": serviceName, "delayed_ms": ms})
	case <-r.Context().Done():
		// Client or gateway gave up waiting.
	}
}

func (s *Service) handleFlaky(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" {
		key = "default"
	}
	if len(key) > 64 {
		key = key[:64]
	}
	failFirst := clampQueryInt(r, "fail_first", 1, 0, 10)

	s.mu.Lock()
	s.flaky[key]++
	call := s.flaky[key]
	s.mu.Unlock()

	if call <= failFirst {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":      "synthetic temporary failure",
			"service":    serviceName,
			"key":        key,
			"call":       call,
			"fail_first": failFirst,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"service":    serviceName,
		"ok":         true,
		"key":        key,
		"call":       call,
		"fail_first": failFirst,
	})
}

func (s *Service) handleFail(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "synthetic internal failure", "service": serviceName})
}

func (s *Service) handleLarge(w http.ResponseWriter, r *http.Request) {
	n := clampQueryInt(r, "bytes", defaultLargeBytes, 0, maxLargeBytes)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(n))
	w.WriteHeader(http.StatusOK)
	chunk := make([]byte, 32<<10)
	for i := range chunk {
		chunk[i] = 'x'
	}
	for remaining := n; remaining > 0; {
		size := len(chunk)
		if remaining < size {
			size = remaining
		}
		if _, err := w.Write(chunk[:size]); err != nil {
			return
		}
		remaining -= size
	}
}

func clampQueryInt(r *http.Request, name string, def, min, max int) int {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
