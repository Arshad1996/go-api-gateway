// Command loadgen is a small dependency-free load generator for reproducible
// load tests against a running gateway. Example:
//
//	go run ./cmd/loadgen -url http://localhost:8080/api/echo -c 20 -n 2000
//
// It is a testing tool, not a benchmark suite: results depend on the machine,
// the mock upstream and whether Redis rate limiting is active.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	var (
		target  = flag.String("url", "http://localhost:8080/api/echo", "request URL")
		method  = flag.String("method", http.MethodGet, "HTTP method")
		conc    = flag.Int("c", 10, "concurrent workers")
		total   = flag.Int("n", 200, "total requests")
		timeout = flag.Duration("timeout", 15*time.Second, "per-request timeout")
		token   = flag.String("token", "", "optional bearer token sent as Authorization: Bearer <token>")
		body    = flag.String("body", "", "optional request body (sent with the chosen method)")
	)
	flag.Parse()

	if *conc < 1 || *total < 1 || *target == "" {
		fmt.Fprintln(os.Stderr, "loadgen: -c and -n must be >= 1 and -url must not be empty")
		os.Exit(2)
	}
	if *conc > *total {
		*conc = *total
	}

	client := &http.Client{
		Timeout: *timeout,
		Transport: &http.Transport{
			MaxIdleConns:        *conc * 2,
			MaxIdleConnsPerHost: *conc * 2,
			IdleConnTimeout:     30 * time.Second,
		},
	}

	var (
		next     atomic.Int64
		mu       sync.Mutex
		statuses = map[int]int{}
		latency  = make([]time.Duration, 0, *total)
		netErrs  int
	)

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if next.Add(1) > int64(*total) {
					return
				}
				status, d, err := do(client, *method, *target, *token, *body)
				mu.Lock()
				if err != nil {
					netErrs++
					statuses[0]++
				} else {
					statuses[status]++
				}
				latency = append(latency, d)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	sort.Slice(latency, func(i, j int) bool { return latency[i] < latency[j] })
	pct := func(p float64) time.Duration {
		if len(latency) == 0 {
			return 0
		}
		idx := int(float64(len(latency)-1) * p)
		return latency[idx]
	}

	fmt.Printf("loadgen target=%s method=%s concurrency=%d requests=%d\n", *target, *method, *conc, *total)
	fmt.Printf("elapsed=%s throughput=%.1f req/s transport_errors=%d\n", elapsed.Round(time.Millisecond), float64(*total)/elapsed.Seconds(), netErrs)
	fmt.Printf("latency p50=%s p95=%s p99=%s max=%s\n", pct(0.50).Round(time.Microsecond), pct(0.95).Round(time.Microsecond), pct(0.99).Round(time.Microsecond), pct(1).Round(time.Microsecond))
	codes := make([]int, 0, len(statuses))
	for code := range statuses {
		codes = append(codes, code)
	}
	sort.Ints(codes)
	fmt.Print("status_counts")
	for _, code := range codes {
		label := fmt.Sprintf("%d", code)
		if code == 0 {
			label = "transport_error"
		}
		fmt.Printf(" %s=%d", label, statuses[code])
	}
	fmt.Println()
}

func do(client *http.Client, method, url, token, body string) (int, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
	defer cancel()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return 0, 0, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	start := time.Now()
	resp, err := client.Do(req)
	d := time.Since(start)
	if err != nil {
		return 0, d, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, d, nil
}
