// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/types"
)

// parseChain decodes a leaf certificate plus an issuer-to-root chain (as
// returned by Horizon's /api/v1/rfc5280/tc endpoint) into typed certificates.
// Each chain entry may be a PEM-encoded block or a base64-encoded DER blob.
//
// The function returns:
//
//	leaf - the issued cert (the new SPIRE intermediate)
//	caChain - leaf + intermediates between leaf and root, excluding root
//	root - the trust anchor (the last element of the issuer chain)
//
// At least one chain element is required; a single-entry chain is treated as
// the root, producing caChain = [leaf] and root = chain[0].
func parseChain(leafBlob string, chainBlobs []string) (*x509.Certificate, []*x509.Certificate, *x509.Certificate, error) {
	leaf, err := decodeOne(leafBlob)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode leaf: %w", err)
	}

	if len(chainBlobs) == 0 {
		return nil, nil, nil, errors.New("chain returned no certificates")
	}

	chain := make([]*x509.Certificate, 0, len(chainBlobs))
	for i, b := range chainBlobs {
		c, err := decodeOne(b)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("decode chain entry %d: %w", i, err)
		}
		chain = append(chain, c)
	}

	root := chain[len(chain)-1]
	if !root.IsCA || !bytes.Equal(root.RawIssuer, root.RawSubject) {
		return nil, nil, nil, errors.New("last chain entry is not a self-signed CA: refusing to treat it as the trust anchor")
	}
	intermediates := chain[:len(chain)-1]

	caChain := make([]*x509.Certificate, 0, 1+len(intermediates))
	caChain = append(caChain, leaf)
	caChain = append(caChain, intermediates...)
	return leaf, caChain, root, nil
}

// decodeOne decodes a single certificate. Inputs are tolerated as either:
//
//   - PEM-encoded `CERTIFICATE` block, or
//   - bare base64-encoded DER, or
//   - raw DER bytes packed in a string.
func decodeOne(in string) (*x509.Certificate, error) {
	if in == "" {
		return nil, errors.New("empty certificate blob")
	}

	if block, _ := pem.Decode([]byte(in)); block != nil {
		if block.Type != "" && block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM type %q", block.Type)
		}
		return x509.ParseCertificate(block.Bytes)
	}

	if der, err := base64.StdEncoding.DecodeString(in); err == nil {
		if cert, err := x509.ParseCertificate(der); err == nil {
			return cert, nil
		}
	}

	return x509.ParseCertificate([]byte(in))
}

// toPluginCerts converts a slice of *x509.Certificate to the SDK's transport
// type used in MintX509CAResponse fields.
func toPluginCerts(in []*x509.Certificate) []*types.X509Certificate {
	out := make([]*types.X509Certificate, 0, len(in))
	for _, c := range in {
		if c == nil {
			continue
		}
		out = append(out, &types.X509Certificate{Asn1: c.Raw})
	}
	return out
}
