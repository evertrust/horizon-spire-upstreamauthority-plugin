// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func selfSignedCert(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, priv
}

func signedBy(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &priv.PublicKey, parentKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, priv
}

func toPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func TestParseChainPEM(t *testing.T) {
	t.Parallel()

	root, rootKey := selfSignedCert(t, "root")
	inter, interKey := signedBy(t, "intermediate", root, rootKey)
	leaf, _ := signedBy(t, "leaf", inter, interKey)

	leafPEM, _, root2, err := parseChain(toPEM(leaf), []string{toPEM(inter), toPEM(root)})
	require.NoError(t, err)
	require.Equal(t, "CN=leaf", leafPEM.Subject.String())
	require.Equal(t, "CN=root", root2.Subject.String())

	_, caChain, _, err := parseChain(toPEM(leaf), []string{toPEM(inter), toPEM(root)})
	require.NoError(t, err)
	require.Len(t, caChain, 2, "caChain = leaf + intermediate, root excluded")
	require.Equal(t, "CN=leaf", caChain[0].Subject.String())
	require.Equal(t, "CN=intermediate", caChain[1].Subject.String())
}

func TestParseChainSingleEntry(t *testing.T) {
	t.Parallel()

	root, rootKey := selfSignedCert(t, "root")
	leaf, _ := signedBy(t, "leaf", root, rootKey)

	_, caChain, parsedRoot, err := parseChain(toPEM(leaf), []string{toPEM(root)})
	require.NoError(t, err)
	require.Len(t, caChain, 1, "single-entry chain produces caChain = [leaf] only")
	require.Equal(t, "CN=root", parsedRoot.Subject.String())
}

func TestParseChainBase64DER(t *testing.T) {
	t.Parallel()

	root, rootKey := selfSignedCert(t, "root")
	leaf, _ := signedBy(t, "leaf", root, rootKey)

	leafB64 := base64.StdEncoding.EncodeToString(leaf.Raw)
	rootB64 := base64.StdEncoding.EncodeToString(root.Raw)

	_, caChain, parsedRoot, err := parseChain(leafB64, []string{rootB64})
	require.NoError(t, err)
	require.Len(t, caChain, 1)
	require.Equal(t, "CN=root", parsedRoot.Subject.String())
}

func TestParseChainEmpty(t *testing.T) {
	t.Parallel()

	leaf, _ := selfSignedCert(t, "leaf")
	_, _, _, err := parseChain(toPEM(leaf), nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no certificates")
}

func TestParseChainBadInput(t *testing.T) {
	t.Parallel()

	_, _, _, err := parseChain("", []string{toPEM(mustCert(t))})
	require.Error(t, err)

	leaf := mustCert(t)
	_, _, _, err = parseChain(toPEM(leaf), []string{"garbage"})
	require.Error(t, err)
}

func mustCert(t *testing.T) *x509.Certificate {
	t.Helper()
	c, _ := selfSignedCert(t, "leaf")
	return c
}

func TestParseChainRejectsNonCARoot(t *testing.T) {
	t.Parallel()

	root, rootKey := selfSignedCert(t, "root")
	inter, _ := signedBy(t, "intermediate", root, rootKey)
	leaf := mustCert(t)

	// Last entry is an intermediate (not self-signed); parseChain must refuse.
	_, _, _, err := parseChain(toPEM(leaf), []string{toPEM(inter)})
	require.Error(t, err)
	require.Contains(t, err.Error(), "self-signed")
}

func TestToPluginCerts(t *testing.T) {
	t.Parallel()

	leaf, _ := selfSignedCert(t, "leaf")
	out := toPluginCerts([]*x509.Certificate{leaf, nil, leaf})
	require.Len(t, out, 2, "nil entries are skipped")
	require.Equal(t, leaf.Raw, out[0].Asn1)
	require.False(t, out[0].Tainted)
}
