package proxy

import (
	"net/http"
	"reflect"
	"testing"
)

func TestFilterRequestHeadersDropsHopByHopSpoofableAndRouteHeaders(t *testing.T) {
	in := http.Header{}
	// Must be dropped: hop-by-hop.
	for _, h := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		in.Set(h, "x")
	}
	in.Set("Connection", "keep-alive, X-Custom-Hop, x-another-hop")
	in.Set("X-Custom-Hop", "drop me")
	in.Set("X-Another-Hop", "drop me too")
	// Must be dropped: gateway-owned / spoofable.
	for _, h := range []string{
		"Forwarded", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Prefix",
		"X-Request-Id", "X-Correlation-Id", "X-User-Id", "X-User-Subject", "X-User-Roles", "X-Authenticated-User",
		"X-Original-Url", "X-Rewrite-Url", "Traceparent", "Tracestate", "Baggage",
	} {
		in.Set(h, "spoofed")
	}
	// Must be dropped: route-specific removal (matched case-insensitively).
	in.Set("X-Remove-Me", "secret")
	in.Set("X-Remove-Response", "kept")
	// Must be kept.
	in.Set("Authorization", "Bearer abc")
	in.Set("Content-Type", "application/json")
	in.Set("Accept", "application/json")
	in.Set("Cookie", "session=1")
	in.Add("X-Multi", "one")
	in.Add("X-Multi", "two")

	before := in.Clone()
	got := filterRequestHeaders(in, []string{"x-remove-me"})

	if !reflect.DeepEqual(in, before) {
		t.Fatal("filterRequestHeaders mutated the inbound header map")
	}

	dropAll := []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
		"X-Custom-Hop", "X-Another-Hop",
		"Forwarded", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Prefix",
		"X-Request-Id", "X-Correlation-Id", "X-User-Id", "X-User-Subject", "X-User-Roles", "X-Authenticated-User",
		"X-Original-Url", "X-Rewrite-Url", "Traceparent", "Tracestate", "Baggage",
		"X-Remove-Me",
	}
	for _, h := range dropAll {
		if _, ok := got[http.CanonicalHeaderKey(h)]; ok {
			t.Errorf("header %q was forwarded but must be dropped", h)
		}
	}

	if got.Get("Authorization") != "Bearer abc" {
		t.Errorf("Authorization = %q, want kept", got.Get("Authorization"))
	}
	if got.Get("Content-Type") != "application/json" || got.Get("Accept") != "application/json" || got.Get("Cookie") != "session=1" {
		t.Errorf("safe headers were not preserved: %v", got)
	}
	if got.Get("X-Remove-Response") != "kept" {
		t.Errorf("X-Remove-Response = %q, want kept (it is only removed from responses)", got.Get("X-Remove-Response"))
	}
	if want := []string{"one", "two"}; !reflect.DeepEqual(got.Values("X-Multi"), want) {
		t.Errorf("multi-value header = %v, want %v", got.Values("X-Multi"), want)
	}
}

func TestCopyResponseHeadersStripsAndRegenerates(t *testing.T) {
	src := http.Header{}
	for _, h := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Request-Id"} {
		src.Set(h, "upstream")
	}
	src.Set("Connection", "keep-alive, X-Hop-Response")
	src.Set("Keep-Alive", "timeout=5")
	src.Set("X-Hop-Response", "drop")
	src.Set("Proxy-Authenticate", "Basic")
	src.Set("Trailer", "X-Trailer")
	src.Set("Upgrade", "h2c")
	src.Set("X-Remove-Response", "drop")
	src.Set("Content-Type", "application/json")
	src.Set("X-Keep-Header", "keep")
	src.Add("Set-Cookie", "a=1")
	src.Add("Set-Cookie", "b=2")
	src.Add("X-Multi", "one")
	src.Add("X-Multi", "two")

	dst := http.Header{}
	copyResponseHeaders(dst, src, []string{"x-remove-response"}, "gateway-req-id")

	for _, h := range []string{
		"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
		"Connection", "Keep-Alive", "X-Hop-Response", "Proxy-Authenticate", "Trailer", "Upgrade", "X-Remove-Response",
	} {
		if _, ok := dst[http.CanonicalHeaderKey(h)]; ok {
			t.Errorf("response header %q was copied but must be dropped", h)
		}
	}
	if dst.Get("X-Request-Id") != "gateway-req-id" {
		t.Errorf("X-Request-Id = %q, want gateway-req-id", dst.Get("X-Request-Id"))
	}
	if dst.Get("Content-Type") != "application/json" || dst.Get("X-Keep-Header") != "keep" {
		t.Errorf("safe response headers were not copied: %v", dst)
	}
	if want := []string{"a=1", "b=2"}; !reflect.DeepEqual(dst.Values("Set-Cookie"), want) {
		t.Errorf("Set-Cookie = %v, want %v", dst.Values("Set-Cookie"), want)
	}
	if want := []string{"one", "two"}; !reflect.DeepEqual(dst.Values("X-Multi"), want) {
		t.Errorf("X-Multi = %v, want %v", dst.Values("X-Multi"), want)
	}
	if src.Get("X-Request-Id") != "upstream" {
		t.Error("copyResponseHeaders mutated the upstream header map")
	}
}

func TestCopyResponseHeadersWithoutRequestID(t *testing.T) {
	dst := http.Header{}
	src := http.Header{"X-Request-Id": {"upstream-id"}, "X-Keep": {"1"}}
	copyResponseHeaders(dst, src, nil, "")
	if _, ok := dst["X-Request-Id"]; ok {
		t.Errorf("X-Request-Id = %q, want absent when no gateway ID is set", dst.Get("X-Request-Id"))
	}
	if dst.Get("X-Keep") != "1" {
		t.Errorf("X-Keep = %q", dst.Get("X-Keep"))
	}
}
