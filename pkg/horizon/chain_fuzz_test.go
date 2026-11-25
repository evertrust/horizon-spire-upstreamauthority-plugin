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

// FuzzParseChain stress-tests the chain parser with arbitrary leaf and
// chain payloads. The arbitrary leaf runs without a CSR key; the arbitrary
// chain entry also runs under a valid leaf and key, so it reaches the
// signature and self-signed-root checks.
func FuzzParseChain(f *testing.F) {
	root, rootKey := selfSignedCert(f, "root")
	leaf, leafKey := signedBy(f, "leaf", root, rootKey)
	validLeaf := toPEM(leaf)

	f.Add("", "")
	f.Add("not a cert", "")
	f.Add("-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----", "")
	f.Add(validLeaf, toPEM(root))
	f.Fuzz(func(t *testing.T, leafBlob, chain string) {
		_, _, _, _ = parseChain(leafBlob, []string{chain}, nil)
		_, _, _, _ = parseChain(validLeaf, []string{chain}, &leafKey.PublicKey)
	})
}
