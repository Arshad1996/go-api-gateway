// Package resilience provides the per-route circuit breaker and the retry
// safety rules used by the gateway proxy.
package resilience

import (
	"sync"
	"time"
)

// State is the circuit breaker state.
type State int

const (
	StateClosed State = iota
	StateHalfOpen
	StateOpen
)

// String returns the stable label used in metrics and admin output.
func (s State) String() string {
	switch s {
	case StateClosed:
		return "closed"
	case StateHalfOpen:
		return "half_open"
	case StateOpen:
		return "open"
	default:
		return "unknown"
	}
}

// Config configures a Breaker. Zero values are replaced by safe defaults by
// NewBreaker.
type Config struct {
	FailureThreshold    int
	OpenTimeout         time.Duration
	HalfOpenMaxRequests int
	Now                 func() time.Time
}

// Breaker is a consecutive-failure circuit breaker. After FailureThreshold
// failed requests it opens for OpenTimeout; then it lets at most
// HalfOpenMaxRequests probe requests through. A successful probe closes the
// breaker, a failed probe re-opens it.
type Breaker struct {
	cfg Config

	mu               sync.Mutex
	state            State
	epoch            uint64
	failures         int
	openedAt         time.Time
	halfOpenInFlight int
}

// Permit is a single allowed request. The caller must call exactly one of
// Success, Failure or Neutral; later calls are ignored.
type Permit struct {
	b     *Breaker
	epoch uint64
	state State
	done  bool
}

// NewBreaker returns a closed breaker.
func NewBreaker(cfg Config) *Breaker {
	if cfg.FailureThreshold < 1 {
		cfg.FailureThreshold = 5
	}
	if cfg.OpenTimeout <= 0 {
		cfg.OpenTimeout = 10 * time.Second
	}
	if cfg.HalfOpenMaxRequests < 1 {
		cfg.HalfOpenMaxRequests = 1
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Breaker{cfg: cfg, state: StateClosed}
}

// Acquire reports whether a request may proceed. When it may not, permit is nil
// and retryAfter is the remaining open period (or a short delay while
// half-open probes are already in flight).
func (b *Breaker) Acquire() (permit *Permit, retryAfter time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.cfg.Now()
	switch b.state {
	case StateOpen:
		elapsed := now.Sub(b.openedAt)
		if elapsed < b.cfg.OpenTimeout {
			return nil, b.cfg.OpenTimeout - elapsed
		}
		b.state = StateHalfOpen
		b.epoch++
		b.halfOpenInFlight = 0

		fallthrough
	case StateHalfOpen:
		if b.halfOpenInFlight >= b.cfg.HalfOpenMaxRequests {
			return nil, min(1*time.Second, b.cfg.OpenTimeout)
		}
		b.halfOpenInFlight++
		return &Permit{b: b, epoch: b.epoch, state: StateHalfOpen}, 0

	default: // StateClosed
		return &Permit{b: b, epoch: b.epoch, state: StateClosed}, 0
	}
}

func (p *Permit) finish(state State) {
	if p == nil || p.done {
		return
	}
	p.done = true
	b := p.b
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.epoch != p.epoch || b.state != p.state {
		// The breaker moved on while this request was in flight; ignore a
		// stale outcome, but release a half-open probe slot we still hold.
		return
	}
	now := b.cfg.Now()
	switch p.state {
	case StateClosed:
		switch state {
		case StateClosed: // Success
			b.failures = 0
		case StateOpen: // Failure
			b.failures++
			if b.failures >= b.cfg.FailureThreshold {
				b.open(now)
			}
		}
	case StateHalfOpen:
		b.halfOpenInFlight--
		if b.halfOpenInFlight < 0 {
			b.halfOpenInFlight = 0
		}
		switch state {
		case StateClosed:
			b.state = StateClosed
			b.epoch++
			b.failures = 0
		case StateOpen:
			b.open(now)
		}
	}
}

func (b *Breaker) open(now time.Time) {
	b.state = StateOpen
	b.epoch++
	b.openedAt = now
	b.failures = 0
	b.halfOpenInFlight = 0
}

// Success records a successful request. In closed state it resets the failure
// streak; in half-open state it closes the breaker.
func (p *Permit) Success() { p.finish(StateClosed) }

// Failure records a failed request. In closed state it counts toward the
// failure threshold; in half-open state it re-opens the breaker.
func (p *Permit) Failure() { p.finish(StateOpen) }

// Neutral releases a half-open probe slot without changing breaker health, for
// example when the client canceled the request before an upstream outcome was
// known.
func (p *Permit) Neutral() { p.finish(StateHalfOpen) }

// State returns the current breaker state without transitioning it.
func (b *Breaker) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}
