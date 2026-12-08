// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"crypto/tls"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"time"
)

// retryPolicy controls bounded retries with jittered exponential backoff. The
// clock and rand sources are injectable so unit tests can drive a
// deterministic backoff sequence.
type retryPolicy struct {
	maxRetries int
	baseDelay  time.Duration
	now        func() time.Time
	sleep      func(context.Context, time.Duration) error
	jitter     func() float64 // returns a value in [0,1)
}

// defaultRetryPolicy builds a retry policy from the validated config plus the
// production clock and a non-deterministic jitter source. The jitter only
// affects backoff timing, never security-sensitive material; math/rand/v2
// uses a ChaCha8 generator auto-seeded from the OS entropy pool, which is
// adequate for this use.
func defaultRetryPolicy(cfg *Config) *retryPolicy {
	return &retryPolicy{
		maxRetries: cfg.MaxRetries,
		baseDelay:  cfg.RetryBackoff,
		now:        time.Now,
		sleep:      sleepCtx,
		jitter:     rand.Float64, // #nosec G404 -- jitter is not security-sensitive
	}
}

// run invokes op until it returns nil, the configured retry budget is
// exhausted, or the context is cancelled. Only transient failures are
// retried; non-retryable errors (4xx other than 408/429, validation errors,
// failures of a request that already reached Horizon) surface immediately.
func (p *retryPolicy) run(ctx context.Context, op func(context.Context) error) error {
	var attempt int
	for {
		err := op(ctx)
		if err == nil || !p.shouldRetry(err) {
			return err
		}
		if attempt >= p.maxRetries {
			return err
		}
		delay := p.delayFor(attempt)
		if sleepErr := p.sleep(ctx, delay); sleepErr != nil {
			return errors.Join(err, sleepErr)
		}
		attempt++
	}
}

// requestSentError marks a failure that happened after a request Horizon
// must not process twice had reached the wire. Horizon may already have acted
// on it, so shouldRetry treats it as terminal whatever the underlying error.
type requestSentError struct{ err error }

func (e *requestSentError) Error() string {
	return e.err.Error() + "; not retried, the request had already reached Horizon"
}

func (e *requestSentError) Unwrap() error { return e.err }

// shouldRetry classifies an error as transient (retryable) or terminal.
// A requestSentError is terminal, and so is a TLS failure no retry can fix.
// Otherwise network-level errors and HTTP 5xx (plus 408 Request Timeout and
// 429 Too Many Requests) are retryable; everything else is terminal.
func (p *retryPolicy) shouldRetry(err error) bool {
	if err == nil {
		return false
	}
	// Checked first: a wrapped 503 or timeout still matches the branches
	// below through Unwrap.
	var sent *requestSentError
	if errors.As(err, &sent) {
		return false
	}
	var hse *httpStatusError
	if errors.As(err, &hse) {
		switch {
		case hse.code >= 500 && hse.code < 600:
			return true
		case hse.code == http.StatusRequestTimeout:
			return true
		case hse.code == http.StatusTooManyRequests:
			return true
		}
		return false
	}
	// A TLS failure fails the same way on every attempt, so retrying it only
	// delays the error. Checked before the net.Error branch: net/http wraps
	// every failure in a *url.Error, which satisfies net.Error.
	if isPermanentTLSFailure(err) {
		return false
	}
	// Any other network failure is transient: a timeout, a refused or reset
	// connection while Horizon restarts, or a host name that does not resolve
	// yet (a Kubernetes service can be briefly missing from DNS at startup).
	var nerr net.Error
	if errors.As(err, &nerr) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr)
}

// isPermanentTLSFailure reports a TLS handshake that no retry can fix: the
// Horizon certificate did not verify (unknown authority, host name mismatch,
// expired), or Horizon answered with a TLS alert, which is how it refuses the
// client certificate under mTLS ("certificate required" in TLS 1.3,
// "handshake failure" in TLS 1.2). crypto/tls reports a received alert as a
// *net.OpError whose Op is "remote error"; the exported tls.AlertError type is
// used only by QUIC and does not match it.
func isPermanentTLSFailure(err error) bool {
	var verr *tls.CertificateVerificationError
	if errors.As(err, &verr) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "remote error"
}

// maxRetryDelay caps a single backoff delay before jitter. parseConfig
// refuses a retry_backoff above it.
const maxRetryDelay = time.Minute

// delayFor computes the backoff duration for the given attempt. The base
// delay doubles per attempt up to maxRetryDelay and is multiplied by a jitter
// factor in [0.5, 1.5) so concurrent clients do not stampede a recovering
// Horizon. Doubling stops at the cap, so no max_retries and retry_backoff
// combination can overflow into a zero or negative delay.
func (p *retryPolicy) delayFor(attempt int) time.Duration {
	if p.baseDelay <= 0 {
		return 0
	}
	d := p.baseDelay
	for i := 0; i < attempt && d < maxRetryDelay; i++ {
		d *= 2
	}
	d = min(d, maxRetryDelay)
	jitterFactor := 0.5 + p.jitter() // [0.5, 1.5)
	return time.Duration(float64(d) * jitterFactor)
}

// sleepCtx pauses for the supplied duration but cancels early if ctx is
// cancelled. Returned error is the context error or nil.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
