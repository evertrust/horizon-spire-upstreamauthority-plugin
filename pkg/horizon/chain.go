// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/types"
)

// Errors parseChain returns when the certificate Horizon issued, or the chain
// above it, cannot serve as SPIRE's upstream CA. Each names one check, so the
// mint error says which one failed.
var (
	errLeafKeyMismatch   = errors.New("issued certificate does not carry the CSR's public key")
	errLeafNotCA         = errors.New("issued certificate is not a CA allowed to sign certificates (basicConstraints CA and keyUsage keyCertSign required)")
	errChainBroken       = errors.New("chain is not signed in order")
	errRootNotSelfSigned = errors.New("last chain entry is not a self-signed CA")
)

// isChainRejection reports whether err is one of the checks above failing,
// as opposed to a certificate that could not be decoded at all.
func isChainRejection(err error) bool {
	return errors.Is(err, errLeafKeyMismatch) || errors.Is(err, errLeafNotCA) ||
		errors.Is(err, errChainBroken) || errors.Is(err, errRootNotSelfSigned)
}

// parseChain decodes the certificate Horizon issued plus its issuer chain, in
// leaf-to-root order without the leaf (Horizon's /api/v1/rfc5280/tc with
// order=iltr), and verifies them before SPIRE sees them. Each chain entry may
// be a PEM-encoded block or a base64-encoded DER blob.
//
// The function returns:
//
//	leaf - the issued cert (the new SPIRE intermediate)
//	caChain - leaf + intermediates between leaf and root, excluding root
//	root - the trust anchor (the last element of the issuer chain)
//
// At least one chain element is required; a single-entry chain is treated as
// the root, producing caChain = [leaf] and root = chain[0].
//
// The leaf must carry csrKey, the public key of the CSR SPIRE submitted, and
// be a CA allowed to sign certificates; every certificate must be signed by
// the next one; the last one must be a self-signed CA. The root is not pinned:
// whichever self-signed CA Horizon returns over the authenticated connection
// becomes SPIRE's upstream root.
func parseChain(leafBlob string, chainBlobs []string, csrKey crypto.PublicKey) (*x509.Certificate, []*x509.Certificate, *x509.Certificate, error) {
	leaf, err := decodeOne(leafBlob)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode leaf: %w", err)
	}
	if err := checkLeaf(leaf, csrKey); err != nil {
		return nil, nil, nil, err
	}

	if len(chainBlobs) == 0 {
		return nil, nil, nil, errors.New("chain returned no certificates")
	}

	chain := make([]*x509.Certificate, 0, len(chainBlobs))
	for i, b := range chainBlobs {
		c, err := decodeOne(b)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("entry %d: %w", i, err)
		}
		chain = append(chain, c)
	}

	if err := checkChain(leaf, chain); err != nil {
		return nil, nil, nil, err
	}
	root := chain[len(chain)-1]
	intermediates := chain[:len(chain)-1]

	caChain := make([]*x509.Certificate, 0, 1+len(intermediates))
	caChain = append(caChain, leaf)
	caChain = append(caChain, intermediates...)
	return leaf, caChain, root, nil
}

// checkLeaf verifies that Horizon issued a CA certificate for the key SPIRE
// asked for. A key type without an Equal method is refused, not trusted.
func checkLeaf(leaf *x509.Certificate, csrKey crypto.PublicKey) error {
	pub, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(csrKey) {
		return errLeafKeyMismatch
	}
	if !leaf.BasicConstraintsValid || !leaf.IsCA || leaf.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errLeafNotCA
	}
	return nil
}

// checkChain verifies that each certificate, from the leaf up, is signed by
// the next one, and that the last one is a self-signed CA.
//
// CheckSignatureFrom also requires each signer to be a CA, and refuses SHA-1
// signatures, as SPIRE's own path validation does. The root's self-signature
// goes through CheckSignature instead, which still accepts SHA-1: crypto/x509
// never checks a root's own signature during path validation, so SPIRE
// accepts SHA-1 roots, and so must the plugin.
func checkChain(leaf *x509.Certificate, chain []*x509.Certificate) error {
	child := leaf
	for i, parent := range chain {
		if err := child.CheckSignatureFrom(parent); err != nil {
			return fmt.Errorf("%w: %q is not signed by chain entry %d %q: %w", errChainBroken, child.Subject, i, parent.Subject, err)
		}
		child = parent
	}
	root := chain[len(chain)-1]
	if !root.IsCA || !bytes.Equal(root.RawIssuer, root.RawSubject) {
		return fmt.Errorf("%w: refusing to treat %q as the trust anchor", errRootNotSelfSigned, root.Subject)
	}
	if err := root.CheckSignature(root.SignatureAlgorithm, root.RawTBSCertificate, root.Signature); err != nil {
		return fmt.Errorf("%w: the self-signature of %q does not verify: %w", errRootNotSelfSigned, root.Subject, err)
	}
	return nil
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
		if block.Type != "CERTIFICATE" {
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
