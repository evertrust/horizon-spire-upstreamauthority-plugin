// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func makeCSR(t *testing.T, mutate func(*x509.CertificateRequest)) ([]byte, *x509.CertificateRequest) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "spire-intermediate"},
	}
	if mutate != nil {
		mutate(tmpl)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	return der, csr
}

func TestExtractTrustDomain(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		uris     []string
		expected string
	}{
		{"none", nil, ""},
		{"single spiffe", []string{"spiffe://example.org/spire/server"}, "example.org"},
		{"non-spiffe ignored", []string{"https://example.org"}, ""},
		{"multiple, first spiffe wins", []string{"spiffe://td1.example", "spiffe://td2.example"}, "td1.example"},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, csr := makeCSR(t, func(c *x509.CertificateRequest) {
				for _, u := range tt.uris {
					parsed, err := url.Parse(u)
					require.NoError(t, err)
					c.URIs = append(c.URIs, parsed)
				}
			})
			require.Equal(t, tt.expected, extractTrustDomain(csr))
		})
	}
}

func TestTrustDomainAllowed(t *testing.T) {
	t.Parallel()
	require.True(t, trustDomainAllowed(nil, "example.org"), "empty allowlist permits anything")
	require.True(t, trustDomainAllowed([]string{}, "example.org"), "empty allowlist slice permits anything")
	require.True(t, trustDomainAllowed([]string{"example.org"}, "example.org"))
	require.False(t, trustDomainAllowed([]string{"example.org"}, "other.org"))
	require.False(t, trustDomainAllowed([]string{"example.org"}, "EXAMPLE.org"), "match is case-sensitive")
}

func TestPickDNValue(t *testing.T) {
	t.Parallel()

	_, csr := makeCSR(t, func(c *x509.CertificateRequest) {
		c.DNSNames = []string{"agent.example.org"}
		u, _ := url.Parse("spiffe://example.org/spire/server")
		c.URIs = []*url.URL{u}
		c.IPAddresses = []net.IP{net.ParseIP("10.0.0.1")}
	})

	cases := []struct {
		strategy, want string
	}{
		{"", "spire-intermediate"},
		{"cn", "spire-intermediate"},
		{"dns", "agent.example.org"},
		{"uri", "spiffe://example.org/spire/server"},
		{"ip", "10.0.0.1"},
		{"literal-value", "literal-value"},
	}
	for _, c := range cases {
		got, err := pickDNValue(c.strategy, csr)
		require.NoError(t, err, "strategy=%q", c.strategy)
		require.Equal(t, c.want, got)
	}

	_, empty := makeCSR(t, nil)
	_, err := pickDNValue("dns", empty)
	require.Error(t, err)
}

func TestParseDNTemplate(t *testing.T) {
	t.Parallel()
	out, err := parseDNTemplate(" CN=spire-intermediate, O=Evertrust, OU=R&D ")
	require.NoError(t, err)
	require.Len(t, out, 3)
	require.Equal(t, "CN", out[0].Type)
	require.Equal(t, "cn.1", out[0].Element)
	require.Equal(t, "spire-intermediate", out[0].Value)
	require.Equal(t, "O", out[1].Type)
	require.Equal(t, "OU", out[2].Type)

	_, err = parseDNTemplate("not a dn")
	require.Error(t, err)

	_, err = parseDNTemplate("")
	require.Error(t, err)
}

func TestMergeLabels(t *testing.T) {
	t.Parallel()

	cfg := &Config{Labels: map[string]string{"environment": "prod", labelSpireRole: "operator-override"}}
	out := mergeLabels(cfg, "example.org", "0.1.0")
	require.Equal(t, "prod", out["environment"])
	require.Equal(t, "example.org", out[labelTrustDomain])
	require.Equal(t, roleIntermediateCA, out[labelSpireRole], "built-in must override operator collision")
	require.Equal(t, issuedByPlugin, out[labelIssuedBy])
	require.Equal(t, "0.1.0", out[labelPluginVersion])
}

func TestValidateCSRAllowlist(t *testing.T) {
	t.Parallel()

	_, csr := makeCSR(t, func(c *x509.CertificateRequest) {
		u, _ := url.Parse("spiffe://example.org/spire/server")
		c.URIs = []*url.URL{u}
	})

	td, err := validateCSR(csr, []string{"example.org"})
	require.NoError(t, err)
	require.Equal(t, "example.org", td)

	td, err = validateCSR(csr, []string{"other.org"})
	require.Error(t, err)
	require.Equal(t, "example.org", td, "violation still reports trust domain")
	require.Contains(t, err.Error(), "allowed_trust_domains")
}

func TestValidateCSRSignatureFailure(t *testing.T) {
	t.Parallel()

	der, _ := makeCSR(t, nil)
	// Mutate one byte in the signed payload to break the signature without
	// breaking the structure.
	mutated := append([]byte(nil), der...)
	// Find the signature offset (last segment of the SEQUENCE) and flip a
	// byte. Easiest: flip a byte in the middle and re-parse.
	mutated[len(mutated)-5] ^= 0xff

	bad, err := x509.ParseCertificateRequest(mutated)
	require.NoError(t, err, "structurally still parseable")

	_, err = validateCSR(bad, nil)
	require.Error(t, err, "tampered signature must fail validation")
}

func TestBuildEnrollRequest(t *testing.T) {
	t.Parallel()

	_, csr := makeCSR(t, func(c *x509.CertificateRequest) {
		u, _ := url.Parse("spiffe://example.org/spire/server")
		c.URIs = []*url.URL{u}
	})

	cfg := &Config{
		Profile:      "spire-intermediate-ca",
		Owner:        "spire-server@example.com",
		Team:         "platform",
		ContactEmail: "platform@example.com",
		DNStrategy:   "cn",
		Labels:       map[string]string{"environment": "prod"},
	}

	req, err := buildEnrollRequest(cfg, csr, "----CSR PEM----", "0.1.0")
	require.NoError(t, err)
	require.Equal(t, "spire-intermediate-ca", req.Profile)
	require.Equal(t, "----CSR PEM----", req.CSRPEM)
	require.Equal(t, "spire-server@example.com", req.Owner)
	require.Len(t, req.Subject, 1)
	require.Equal(t, "CN", req.Subject[0].Type)
	require.Equal(t, "spire-intermediate", req.Subject[0].Value)
	require.Equal(t, "example.org", req.Labels[labelTrustDomain])
	require.Equal(t, "0.1.0", req.Labels[labelPluginVersion])
	require.Equal(t, "prod", req.Labels["environment"])
}

// suppress unused-package warnings for asn1 - referenced for future signature
// surgery in TestValidateCSRSignatureFailure if we ever rebuild instead of
// flipping bytes.
var _ = asn1.NullBytes
