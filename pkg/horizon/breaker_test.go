// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// steppedClock is a settable clock for the breaker.
type steppedClock struct{ t time.Time }

func (c *steppedClock) now() time.Time          { return c.t }
func (c *steppedClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func TestBreakerStartsClosed(t *testing.T) {
	t.Parallel()
	b := newMintBreaker((&steppedClock{t: time.Unix(1700000000, 0)}).now)
	ok, _, _ := b.admit()
	require.True(t, ok)
}

func TestBreakerOpensForFiveMinutesThenLetsOneAttemptThrough(t *testing.T) {
	t.Parallel()
	clock := &steppedClock{t: time.Unix(1700000000, 0)}
	b := newMintBreaker(clock.now)

	b.failedAfterHorizonActed("chain_rejected, certificate cert-1")
	ok, retryAt, cause := b.admit()
	require.False(t, ok)
	require.Equal(t, clock.t.Add(5*time.Minute), retryAt)
	require.Equal(t, "chain_rejected, certificate cert-1", cause)

	clock.advance(5*time.Minute - time.Second)
	ok, _, _ = b.admit()
	require.False(t, ok, "still open one second before the wait ends")

	clock.advance(time.Second)
	ok, _, _ = b.admit()
	require.True(t, ok, "the attempt after the wait goes through")
}

func TestBreakerDoublesItsWaitUpToOneHour(t *testing.T) {
	t.Parallel()
	clock := &steppedClock{t: time.Unix(1700000000, 0)}
	b := newMintBreaker(clock.now)

	var waits []time.Duration
	for range 7 {
		b.failedAfterHorizonActed("horizon_pending")
		_, retryAt, _ := b.admit()
		waits = append(waits, retryAt.Sub(clock.t))
		clock.t = retryAt
	}
	require.Equal(t, []time.Duration{
		5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute,
		time.Hour, time.Hour, time.Hour,
	}, waits)
}

func TestBreakerSuccessClosesItAndRestartsTheWaitAtFiveMinutes(t *testing.T) {
	t.Parallel()
	clock := &steppedClock{t: time.Unix(1700000000, 0)}
	b := newMintBreaker(clock.now)

	b.failedAfterHorizonActed("horizon_denied")
	b.failedAfterHorizonActed("horizon_denied") // wait is now 10 minutes
	b.succeeded()
	ok, _, _ := b.admit()
	require.True(t, ok)

	b.failedAfterHorizonActed("horizon_denied")
	_, retryAt, _ := b.admit()
	require.Equal(t, clock.t.Add(5*time.Minute), retryAt)
}

func TestBreakerResetClosesIt(t *testing.T) {
	t.Parallel()
	clock := &steppedClock{t: time.Unix(1700000000, 0)}
	b := newMintBreaker(clock.now)

	b.failedAfterHorizonActed("chain_fetch_failed")
	b.reset()
	ok, _, _ := b.admit()
	require.True(t, ok)
}
