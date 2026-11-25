// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeClock returns a deterministic now() function and a record of every
// sleep invocation, so tests can assert the exact backoff sequence without
// burning real time. The mutex makes it safe for concurrent retryPolicy.run
// invocations should future tests need them.
type fakeClock struct {
	mu     sync.Mutex
	t      time.Time
	sleeps []time.Duration
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Unix(1700000000, 0)}
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sleeps = append(c.sleeps, d)
	c.t = c.t.Add(d)
	return nil
}

func (c *fakeClock) recordedSleeps() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]time.Duration, len(c.sleeps))
	copy(out, c.sleeps)
	return out
}

// fixedJitter always returns the same value so the multiplier in delayFor is
// predictable.
func fixedJitter(v float64) func() float64 {
	return func() float64 { return v }
}

// The delay doubles per attempt up to maxRetryDelay and stays there however
// many attempts follow: the doubling must neither overflow into a zero or
// negative delay nor grow without bound.
func TestRetryDelayIsCapped(t *testing.T) {
	t.Parallel()
	rp := &retryPolicy{baseDelay: 10 * time.Second, jitter: fixedJitter(0.5)} // factor 1
	require.Equal(t, 10*time.Second, rp.delayFor(0))
	require.Equal(t, 40*time.Second, rp.delayFor(2))
	for _, attempt := range []int{3, 30, 31, 62, 63, 64, 1000} {
		require.Equal(t, maxRetryDelay, rp.delayFor(attempt), "attempt %d", attempt)
	}
}

func TestRetryRunSuccessOnFirstAttempt(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	rp := &retryPolicy{
		maxRetries: 3,
		baseDelay:  100 * time.Millisecond,
		now:        clock.now,
		sleep:      clock.sleep,
		jitter:     fixedJitter(0),
	}
	calls := 0
	err := rp.run(context.Background(), func(_ context.Context) error {
		calls++
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Empty(t, clock.recordedSleeps())
}

func TestRetryRunRetriesTransientThenSucceeds(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	rp := &retryPolicy{
		maxRetries: 3,
		baseDelay:  100 * time.Millisecond,
		now:        clock.now,
		sleep:      clock.sleep,
		// Jitter = 0 -> factor = 0.5 so delays are 50ms, 100ms, 200ms.
		jitter: fixedJitter(0),
	}
	attempts := 0
	err := rp.run(context.Background(), func(_ context.Context) error {
		attempts++
		if attempts < 3 {
			return &httpStatusError{method: "POST", path: "/x", code: http.StatusServiceUnavailable}
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 3, attempts)
	require.Equal(t, []time.Duration{50 * time.Millisecond, 100 * time.Millisecond}, clock.recordedSleeps())
}

func TestRetryRunStopsAtBudget(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	rp := &retryPolicy{
		maxRetries: 2,
		baseDelay:  10 * time.Millisecond,
		now:        clock.now,
		sleep:      clock.sleep,
		jitter:     fixedJitter(0.5),
	}
	transient := &httpStatusError{method: "POST", path: "/x", code: http.StatusBadGateway}
	attempts := 0
	err := rp.run(context.Background(), func(_ context.Context) error {
		attempts++
		return transient
	})
	require.ErrorIs(t, err, transient)
	require.Equal(t, 3, attempts, "1 initial + 2 retries")
	require.Len(t, clock.recordedSleeps(), 2)
}

func TestRetryRunDoesNotRetryTerminalError(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	rp := &retryPolicy{
		maxRetries: 5,
		baseDelay:  10 * time.Millisecond,
		now:        clock.now,
		sleep:      clock.sleep,
		jitter:     fixedJitter(0),
	}
	terminal := &httpStatusError{method: "POST", path: "/x", code: http.StatusForbidden}
	attempts := 0
	err := rp.run(context.Background(), func(_ context.Context) error {
		attempts++
		return terminal
	})
	require.ErrorIs(t, err, terminal)
	require.Equal(t, 1, attempts)
	require.Empty(t, clock.recordedSleeps())
}

func TestRetryRunRetriesNetworkError(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	rp := &retryPolicy{
		maxRetries: 1,
		baseDelay:  10 * time.Millisecond,
		now:        clock.now,
		sleep:      clock.sleep,
		jitter:     fixedJitter(0),
	}
	netErr := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	attempts := 0
	err := rp.run(context.Background(), func(_ context.Context) error {
		attempts++
		return netErr
	})
	require.Error(t, err)
	require.Equal(t, 2, attempts)
}

func TestRetryRunDoesNotRetrySentRequest(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	rp := &retryPolicy{
		maxRetries: 3,
		baseDelay:  10 * time.Millisecond,
		now:        clock.now,
		sleep:      clock.sleep,
		jitter:     fixedJitter(0),
	}
	// Both would be retried unwrapped.
	for _, inner := range []error{
		&httpStatusError{code: http.StatusServiceUnavailable},
		&net.OpError{Op: "read", Err: errors.New("connection reset by peer")},
	} {
		attempts := 0
		err := rp.run(context.Background(), func(_ context.Context) error {
			attempts++
			return &requestSentError{err: inner}
		})
		require.ErrorIs(t, err, inner)
		require.Equal(t, 1, attempts, "inner=%v", inner)
	}
	require.Empty(t, clock.recordedSleeps())
}

func TestRetryShouldRetryStatusBuckets(t *testing.T) {
	t.Parallel()
	rp := &retryPolicy{}
	for code, want := range map[int]bool{
		500: true, 502: true, 503: true, 504: true,
		408: true, 429: true,
		400: false, 401: false, 403: false, 404: false, 422: false,
	} {
		got := rp.shouldRetry(&httpStatusError{code: code})
		require.Equal(t, want, got, "code=%d", code)
	}
}

func TestSleepCtxRespectsCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.Error(t, sleepCtx(ctx, 10*time.Second))
}
