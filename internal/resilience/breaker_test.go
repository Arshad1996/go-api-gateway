package resilience

import (
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestBreaker(clock *fakeClock) *Breaker {
	return NewBreaker(Config{
		FailureThreshold:    2,
		OpenTimeout:         10 * time.Second,
		HalfOpenMaxRequests: 1,
		Now:                 clock.Now,
	})
}

func TestBreakerOpensAfterThresholdAndRecovers(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	b := newTestBreaker(clock)

	if b.State() != StateClosed {
		t.Fatalf("initial state = %s, want closed", b.State())
	}

	// One failure below the threshold keeps the breaker closed.
	p, _ := b.Acquire()
	if p == nil {
		t.Fatal("closed breaker denied a request")
	}
	p.Failure()
	if b.State() != StateClosed {
		t.Fatalf("state after one failure = %s, want closed", b.State())
	}

	// A success resets the failure streak.
	p, _ = b.Acquire()
	p.Success()
	p, _ = b.Acquire()
	p.Failure()
	if b.State() != StateClosed {
		t.Fatalf("state after reset+one failure = %s, want closed", b.State())
	}

	// Second consecutive failure opens the breaker.
	p, _ = b.Acquire()
	p.Failure()
	if b.State() != StateOpen {
		t.Fatalf("state = %s, want open", b.State())
	}

	// Requests are rejected while open, with the remaining open period.
	if p, retry := b.Acquire(); p != nil || retry != 10*time.Second {
		t.Fatalf("open Acquire = (%v, %v), want (nil, 10s)", p, retry)
	}
	clock.Advance(4 * time.Second)
	if p, retry := b.Acquire(); p != nil || retry != 6*time.Second {
		t.Fatalf("open Acquire after 4s = (%v, %v), want (nil, 6s)", p, retry)
	}

	// After the open timeout a single probe is allowed.
	clock.Advance(6 * time.Second)
	probe, _ := b.Acquire()
	if probe == nil {
		t.Fatal("half-open breaker denied the probe")
	}
	if b.State() != StateHalfOpen {
		t.Fatalf("state = %s, want half_open", b.State())
	}

	// A second concurrent request is rejected while the probe is in flight.
	if p, retry := b.Acquire(); p != nil || retry <= 0 {
		t.Fatalf("second half-open Acquire = (%v, %v), want denied with retryAfter", p, retry)
	}

	// Successful probe closes the breaker.
	probe.Success()
	if b.State() != StateClosed {
		t.Fatalf("state after successful probe = %s, want closed", b.State())
	}
	p, _ = b.Acquire()
	if p == nil {
		t.Fatal("closed breaker denied a request after recovery")
	}
	p.Success()
}

func TestBreakerFailedProbeReopens(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	b := newTestBreaker(clock)

	p, _ := b.Acquire()
	p.Failure()
	p, _ = b.Acquire()
	p.Failure()
	if b.State() != StateOpen {
		t.Fatalf("state = %s, want open", b.State())
	}

	clock.Advance(10 * time.Second)
	probe, _ := b.Acquire()
	if probe == nil {
		t.Fatal("expected half-open probe")
	}
	probe.Failure()
	if b.State() != StateOpen {
		t.Fatalf("state after failed probe = %s, want open", b.State())
	}
	// The open timeout restarts from the failed probe.
	if p, retry := b.Acquire(); p != nil || retry != 10*time.Second {
		t.Fatalf("Acquire = (%v, %v), want (nil, 10s)", p, retry)
	}
}

func TestBreakerNeutralProbeReleasesSlot(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	b := newTestBreaker(clock)
	for range 2 {
		p, _ := b.Acquire()
		p.Failure()
	}
	clock.Advance(10 * time.Second)
	probe, _ := b.Acquire()
	probe.Neutral()
	if b.State() != StateHalfOpen {
		t.Fatalf("state after neutral probe = %s, want half_open", b.State())
	}
	next, _ := b.Acquire()
	if next == nil {
		t.Fatal("probe slot was not released")
	}
	next.Success()
	if b.State() != StateClosed {
		t.Fatalf("state = %s, want closed", b.State())
	}
}

func TestBreakerIgnoresStaleOutcome(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	b := newTestBreaker(clock)

	stale, _ := b.Acquire() // closed-state request
	p1, _ := b.Acquire()
	p1.Failure()
	p2, _ := b.Acquire()
	p2.Failure()
	if b.State() != StateOpen {
		t.Fatalf("state = %s, want open", b.State())
	}
	// A late success from before the breaker opened must not close it.
	stale.Success()
	if b.State() != StateOpen {
		t.Fatalf("state after stale success = %s, want open", b.State())
	}
	// Double completion is ignored.
	p2.Failure()
	if b.State() != StateOpen {
		t.Fatalf("state = %s, want open", b.State())
	}
}

func TestBreakerHalfOpenMaxRequests(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	b := NewBreaker(Config{FailureThreshold: 1, OpenTimeout: time.Second, HalfOpenMaxRequests: 2, Now: clock.Now})
	p, _ := b.Acquire()
	p.Failure()
	clock.Advance(time.Second)

	p1, _ := b.Acquire()
	p2, _ := b.Acquire()
	if p1 == nil || p2 == nil {
		t.Fatal("expected two half-open probes")
	}
	if p3, _ := b.Acquire(); p3 != nil {
		t.Fatal("third half-open probe should be denied")
	}
	p1.Success()
	p2.Failure() // stale relative to the new epoch; ignored
	if b.State() != StateClosed {
		t.Fatalf("state = %s, want closed", b.State())
	}
}
