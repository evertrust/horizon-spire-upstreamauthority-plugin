// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// caTemplate is a CA certificate template allowed to sign certificates, the
// shape Horizon issues for a SPIRE intermediate.
func caTemplate(cn string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return priv
}

// create signs tmpl for pub with signerKey under parent and parses the result.
func create(t testing.TB, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signerKey crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func selfSignedCert(t testing.TB, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv := newKey(t)
	tmpl := caTemplate(cn)
	return create(t, tmpl, tmpl, &priv.PublicKey, priv), priv
}

func signedBy(t testing.TB, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv := newKey(t)
	return create(t, caTemplate(cn), parent, &priv.PublicKey, parentKey), priv
}

func toPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// testHierarchy is root -> intermediate -> leaf, the leaf being the CA Horizon
// issued for SPIRE's key.
type testHierarchy struct {
	root, inter, leaf *x509.Certificate
	rootKey, interKey *ecdsa.PrivateKey
	leafKey           *ecdsa.PrivateKey
}

func newHierarchy(t *testing.T) testHierarchy {
	t.Helper()
	root, rootKey := selfSignedCert(t, "root")
	inter, interKey := signedBy(t, "intermediate", root, rootKey)
	leaf, leafKey := signedBy(t, "leaf", inter, interKey)
	return testHierarchy{root: root, inter: inter, leaf: leaf, rootKey: rootKey, interKey: interKey, leafKey: leafKey}
}

func TestParseChainPEM(t *testing.T) {
	t.Parallel()
	h := newHierarchy(t)

	leaf, caChain, root, err := parseChain(toPEM(h.leaf), []string{toPEM(h.inter), toPEM(h.root)}, &h.leafKey.PublicKey)
	require.NoError(t, err)
	require.Equal(t, "CN=leaf", leaf.Subject.String())
	require.Equal(t, "CN=root", root.Subject.String())
	require.Len(t, caChain, 2, "caChain = leaf + intermediate, root excluded")
	require.Equal(t, "CN=leaf", caChain[0].Subject.String())
	require.Equal(t, "CN=intermediate", caChain[1].Subject.String())
}

func TestParseChainSingleEntry(t *testing.T) {
	t.Parallel()

	root, rootKey := selfSignedCert(t, "root")
	leaf, leafKey := signedBy(t, "leaf", root, rootKey)

	_, caChain, parsedRoot, err := parseChain(toPEM(leaf), []string{toPEM(root)}, &leafKey.PublicKey)
	require.NoError(t, err)
	require.Len(t, caChain, 1, "single-entry chain produces caChain = [leaf] only")
	require.Equal(t, "CN=root", parsedRoot.Subject.String())
}

func TestParseChainBase64DER(t *testing.T) {
	t.Parallel()

	root, rootKey := selfSignedCert(t, "root")
	leaf, leafKey := signedBy(t, "leaf", root, rootKey)

	leafB64 := base64.StdEncoding.EncodeToString(leaf.Raw)
	rootB64 := base64.StdEncoding.EncodeToString(root.Raw)

	_, caChain, parsedRoot, err := parseChain(leafB64, []string{rootB64}, &leafKey.PublicKey)
	require.NoError(t, err)
	require.Len(t, caChain, 1)
	require.Equal(t, "CN=root", parsedRoot.Subject.String())
}

func TestParseChainEmpty(t *testing.T) {
	t.Parallel()

	leaf, leafKey := selfSignedCert(t, "leaf")
	_, _, _, err := parseChain(toPEM(leaf), nil, &leafKey.PublicKey)
	require.ErrorContains(t, err, "no certificates")
}

func TestParseChainBadInput(t *testing.T) {
	t.Parallel()
	h := newHierarchy(t)

	_, _, _, err := parseChain("", []string{toPEM(h.root)}, &h.leafKey.PublicKey)
	require.ErrorContains(t, err, "decode leaf")

	_, _, _, err = parseChain(toPEM(h.leaf), []string{"garbage"}, &h.leafKey.PublicKey)
	require.ErrorContains(t, err, "entry 0")
}

// Horizon issues for the key in the CSR; a certificate for any other key
// cannot be used by SPIRE, which holds only the CSR's private key.
func TestParseChainRejectsLeafForAnotherKey(t *testing.T) {
	t.Parallel()
	h := newHierarchy(t)
	chain := []string{toPEM(h.inter), toPEM(h.root)}

	_, _, _, err := parseChain(toPEM(h.leaf), chain, &newKey(t).PublicKey)
	require.ErrorIs(t, err, errLeafKeyMismatch)

	_, _, _, err = parseChain(toPEM(h.leaf), chain, nil)
	require.ErrorIs(t, err, errLeafKeyMismatch, "a missing CSR key matches nothing")
}

// A profile that issues an end-entity certificate gives SPIRE a CA it cannot
// sign with.
func TestParseChainRejectsLeafThatCannotSign(t *testing.T) {
	t.Parallel()
	h := newHierarchy(t)

	for name, mutate := range map[string]func(*x509.Certificate){
		"not a CA":              func(c *x509.Certificate) { c.IsCA = false },
		"no basic constraints":  func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = false, false },
		"keyUsage without sign": func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tmpl := caTemplate("leaf")
			mutate(tmpl)
			leafKey := newKey(t)
			leaf := create(t, tmpl, h.inter, &leafKey.PublicKey, h.interKey)

			_, _, _, err := parseChain(toPEM(leaf), []string{toPEM(h.inter), toPEM(h.root)}, &leafKey.PublicKey)
			require.ErrorIs(t, err, errLeafNotCA)
		})
	}
}

func TestParseChainRejectsBrokenChain(t *testing.T) {
	t.Parallel()
	h := newHierarchy(t)
	other, _ := selfSignedCert(t, "other root")

	for name, chain := range map[string][]*x509.Certificate{
		"intermediate missing": {h.root},
		"root to leaf order":   {h.root, h.inter},
		// Horizon's default trust chain order starts with the leaf itself.
		"leaf repeated first": {h.leaf, h.inter, h.root},
		"unrelated root":      {h.inter, other},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			blobs := make([]string, 0, len(chain))
			for _, c := range chain {
				blobs = append(blobs, toPEM(c))
			}
			_, _, _, err := parseChain(toPEM(h.leaf), blobs, &h.leafKey.PublicKey)
			require.ErrorIs(t, err, errChainBroken)
		})
	}
}

func TestParseChainRejectsRootThatIsNotSelfIssued(t *testing.T) {
	t.Parallel()
	h := newHierarchy(t)

	// The chain stops at the intermediate: correctly signed, but no anchor.
	_, _, _, err := parseChain(toPEM(h.leaf), []string{toPEM(h.inter)}, &h.leafKey.PublicKey)
	require.ErrorIs(t, err, errRootNotSelfSigned)

	// Signed with its own key, but naming another issuer.
	rootKey := newKey(t)
	named := caTemplate("someone else")
	root := create(t, caTemplate("root"), named, &rootKey.PublicKey, rootKey)
	leaf, leafKey := signedBy(t, "leaf", root, rootKey)
	_, _, _, err = parseChain(toPEM(leaf), []string{toPEM(root)}, &leafKey.PublicKey)
	require.ErrorIs(t, err, errRootNotSelfSigned)
}

// A root whose issuer and subject match but whose signature was made by
// another key is not self-signed, whatever its name says.
func TestParseChainRejectsRootWithForgedSelfSignature(t *testing.T) {
	t.Parallel()

	rootKey, forger := newKey(t), newKey(t)
	rootTmpl := caTemplate("root")
	root := create(t, rootTmpl, rootTmpl, &rootKey.PublicKey, forger)
	leaf, leafKey := signedBy(t, "leaf", root, rootKey)

	_, _, _, err := parseChain(toPEM(leaf), []string{toPEM(root)}, &leafKey.PublicKey)
	require.ErrorIs(t, err, errRootNotSelfSigned)
}

// SHA-1 self-signed roots are still common in enterprise PKIs. crypto/x509
// never checks a root's own signature, so SPIRE accepts them; the plugin
// must too.
func TestParseChainAcceptsSHA1Root(t *testing.T) {
	t.Parallel()

	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rootTmpl := caTemplate("sha1 root")
	rootTmpl.SignatureAlgorithm = x509.SHA1WithRSA
	root := create(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.Equal(t, x509.SHA1WithRSA, root.SignatureAlgorithm)

	leafKey := newKey(t)
	leafTmpl := caTemplate("leaf")
	leafTmpl.SignatureAlgorithm = x509.SHA256WithRSA
	leaf := create(t, leafTmpl, root, &leafKey.PublicKey, rootKey)

	_, _, parsedRoot, err := parseChain(toPEM(leaf), []string{toPEM(root)}, &leafKey.PublicKey)
	require.NoError(t, err)
	require.Equal(t, root.Raw, parsedRoot.Raw)
}

func TestToPluginCerts(t *testing.T) {
	t.Parallel()

	leaf, _ := selfSignedCert(t, "leaf")
	out := toPluginCerts([]*x509.Certificate{leaf, nil, leaf})
	require.Len(t, out, 2, "nil entries are skipped")
	require.Equal(t, leaf.Raw, out[0].Asn1)
	require.False(t, out[0].Tainted)
}
