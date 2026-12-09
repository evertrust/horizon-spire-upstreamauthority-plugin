// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"errors"
	"net/http"
	"sync"
	"time"
)

// SPIRE Server retries a failed CA preparation every 10 seconds, with no
// backoff. When a mint fails after Horizon has acted on the request (it issued
// a certificate the plugin cannot use, or it left the request pending or
// denied), each of those retries leaves one more certificate or request in
// Horizon: up to about 8,600 a day until someone notices. The mint breaker
// stops that loop. After such a failure the plugin refuses to submit for a
// wait that starts at breakerFirstWait and doubles up to breakerMaxWait; once
// the wait is over, one attempt goes through. A success, a reconfigure or a
// SPIRE Server restart closes the breaker.
//
// Failures where Horizon did not act (the request never reached it, or
// Horizon answered with a 4xx and created nothing) leave the breaker as it is:
// retrying them costs nothing in Horizon.
const (
	breakerFirstWait = 5 * time.Minute
	breakerMaxWait   = time.Hour
)

// Mint outcomes after which the breaker opens: Horizon acted on the request,
// or may have.
var breakerOutcomes = map[string]bool{
	"horizon_pending":             true, // a request waits for approval
	"horizon_denied":              true, // a request was denied
	"chain_rejected":              true, // a certificate was issued, unusable
	"chain_decode_failed":         true, // a certificate was issued, unreadable
	"chain_fetch_failed":          true, // a certificate was issued, its chain could not be read
	"horizon_response_unreadable": true, // Horizon accepted the request, its answer could not be read
	"submit_outcome_unknown":      true, // the request reached Horizon, its outcome is unknown
}

type mintBreaker struct {
	mu      sync.Mutex
	now     func() time.Time
	wait    time.Duration // zero while closed
	retryAt time.Time     // no submission before this while open
	cause   string        // the failure that opened the breaker
}

func newMintBreaker(now func() time.Time) *mintBreaker {
	return &mintBreaker{now: now}
}

// admit reports whether a mint may submit to Horizon. When it may not, it
// also returns when the next attempt is allowed and why the breaker is open.
func (b *mintBreaker) admit() (bool, time.Time, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wait == 0 || !b.now().Before(b.retryAt) {
		return true, time.Time{}, ""
	}
	return false, b.retryAt, b.cause
}

// failedAfterHorizonActed opens the breaker, or doubles its wait when the
// attempt that just failed was the one let through after a wait.
func (b *mintBreaker) failedAfterHorizonActed(cause string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.wait == 0:
		b.wait = breakerFirstWait
	case b.wait < breakerMaxWait:
		b.wait = min(2*b.wait, breakerMaxWait)
	}
	b.retryAt = b.now().Add(b.wait)
	b.cause = cause
}

// succeeded closes the breaker.
func (b *mintBreaker) succeeded() { b.reset() }

// reset closes the breaker.
func (b *mintBreaker) reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.wait = 0
	b.retryAt = time.Time{}
	b.cause = ""
}

// chainFetchError marks a trust-chain fetch that failed after Horizon issued
// the certificate. certID names that certificate, which stays in Horizon.
type chainFetchError struct {
	certID string
	err    error
}

func (e *chainFetchError) Error() string { return "fetch trust chain: " + e.err.Error() }
func (e *chainFetchError) Unwrap() error { return e.err }

// unreadableResponseError marks an enrollment Horizon accepted whose answer
// the plugin could not read.
type unreadableResponseError struct{ err error }

func (e *unreadableResponseError) Error() string { return e.err.Error() }
func (e *unreadableResponseError) Unwrap() error { return e.err }

// issuedCertificateID returns the ID of the certificate Horizon issued before
// the failed SubmitEnroll that err reports, or "" when none is known.
func issuedCertificateID(err error) string {
	var fetchErr *chainFetchError
	if errors.As(err, &fetchErr) {
		return fetchErr.certID
	}
	return ""
}

// submitFailureOutcome names the mint outcome of a failed SubmitEnroll. A
// request that reached Horizon and got a 4xx answer was refused, so nothing
// was created; any other failure after sending (a 5xx, a timeout, a dropped
// connection) leaves the outcome unknown.
func submitFailureOutcome(err error) string {
	var fetchErr *chainFetchError
	if errors.As(err, &fetchErr) {
		return "chain_fetch_failed"
	}
	var unreadable *unreadableResponseError
	if errors.As(err, &unreadable) {
		return "horizon_response_unreadable"
	}
	var sent *requestSentError
	if errors.As(err, &sent) {
		var hse *httpStatusError
		if errors.As(sent.err, &hse) && hse.code < http.StatusInternalServerError {
			return "horizon_error"
		}
		return "submit_outcome_unknown"
	}
	return "horizon_error"
}
