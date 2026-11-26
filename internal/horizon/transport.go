// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"errors"
	"io"
	"net/http"
)

// maxHorizonResponseBytes caps the size of any Horizon HTTP response we will
// read into memory. Large responses fail with errResponseTooLarge so a
// runaway server cannot exhaust plugin memory.
const maxHorizonResponseBytes = 4 << 20 // 4 MiB

// errResponseTooLarge is returned by the body of a Horizon response once more
// than maxHorizonResponseBytes have been read from it.
var errResponseTooLarge = errors.New("horizon response body exceeds the size limit")

// horizonTransport wraps the transport built from the plugin configuration
// with what horizon-go does not do itself: it stamps the correlation ID of the
// calling context on each request, and it bounds every response body, because
// the generated client reads bodies whole with io.ReadAll.
type horizonTransport struct {
	base http.RoundTripper
}

func (t *horizonTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if rid := requestIDFromContext(req.Context()); rid != "" {
		// A RoundTripper must not modify the request it was given.
		req = req.Clone(req.Context())
		req.Header.Set(requestIDHeader, rid)
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &cappedBody{rc: resp.Body, remaining: maxHorizonResponseBytes}
	return resp, nil
}

// cappedBody fails with errResponseTooLarge as soon as more than remaining
// bytes have been read, rather than silently truncating the body.
type cappedBody struct {
	rc        io.ReadCloser
	remaining int64
}

func (b *cappedBody) Read(p []byte) (int, error) {
	if b.remaining < 0 {
		return 0, errResponseTooLarge
	}
	// Read at most one byte past the limit: enough to tell an exact-size
	// body from an oversize one.
	if int64(len(p)) > b.remaining+1 {
		p = p[:b.remaining+1]
	}
	n, err := b.rc.Read(p)
	b.remaining -= int64(n)
	if b.remaining < 0 {
		return n, errResponseTooLarge
	}
	return n, err
}

func (b *cappedBody) Close() error { return b.rc.Close() }
