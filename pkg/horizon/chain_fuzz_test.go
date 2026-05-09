// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"testing"
)

// FuzzDecodeOne ensures the chain decoder never panics on malformed input.
// The decoder is reachable from production code (parseChain) over operator-
// supplied PEM blobs and over data fetched from Horizon, so an attacker-
// influenced byte sequence must not crash the plugin.
func FuzzDecodeOne(f *testing.F) {
	seeds := []string{
		"",
		"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
		"not a cert",
		"-----BEGIN PUBLIC KEY-----\nABCD\n-----END PUBLIC KEY-----",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		// decodeOne must not panic on any input.
		_, _ = decodeOne(in)
	})
}

// FuzzParseChain stress-tests the chain splitter with arbitrary leaf and
// chain payloads. The combination of inputs is encoded as a single fuzz
// argument by length-prefixing the leaf.
func FuzzParseChain(f *testing.F) {
	f.Add("", "")
	f.Add("not a cert", "")
	f.Add("-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----", "")
	f.Fuzz(func(t *testing.T, leaf, chain string) {
		// Provide a one-element chain so parseChain reaches the
		// self-signed-CA check.
		_, _, _, _ = parseChain(leaf, []string{chain})
	})
}
