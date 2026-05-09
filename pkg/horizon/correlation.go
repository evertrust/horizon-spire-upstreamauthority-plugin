// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"crypto/rand"
	"encoding/hex"
)

// requestIDHeader is the HTTP header name used to correlate plugin-side log
// lines with Horizon-side request entries.
const requestIDHeader = "X-Request-Id"

// newRequestID returns a fresh RFC 4122 v4 UUID string. crypto/rand backs the
// random source so the identifiers are unguessable; the failure mode (rand
// read error) returns a deterministic sentinel so the caller never has to
// handle an error and the mint flow does not depend on entropy availability.
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	// Set version (4) and variant (10xx) bits per RFC 4122.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	dst := make([]byte, 36)
	hex.Encode(dst[0:8], b[0:4])
	dst[8] = '-'
	hex.Encode(dst[9:13], b[4:6])
	dst[13] = '-'
	hex.Encode(dst[14:18], b[6:8])
	dst[18] = '-'
	hex.Encode(dst[19:23], b[8:10])
	dst[23] = '-'
	hex.Encode(dst[24:36], b[10:16])
	return string(dst)
}
