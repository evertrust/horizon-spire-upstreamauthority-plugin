// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// The material newServerTLS writes is what nginx serves and what the plugin
// trusts: a server presenting it is accepted by a client that trusts the CA
// alone, for every host asked for and no other, and refused by one that
// relies on the system roots. Runs without Docker.
func TestServerTLS(t *testing.T) {
	s, err := newServerTLS(t.TempDir(), []string{"localhost", "127.0.0.1", "::1", "docker.example"})
	require.NoError(t, err)

	pair, err := tls.LoadX509KeyPair(s.ChainPath, s.KeyPath)
	require.NoError(t, err, "nginx loads the chain and the key as a pair")
	require.Len(t, pair.Certificate, 2, "the chain holds the server certificate then the CA")

	caPEM, err := os.ReadFile(s.CAPath)
	require.NoError(t, err)
	block, _ := pem.Decode(caPEM)
	require.NotNil(t, block)
	require.Equal(t, pair.Certificate[1], block.Bytes, "ca_bundle_path holds the CA that signed the server certificate")

	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	require.NoError(t, err)
	for _, host := range []string{"localhost", "127.0.0.1", "::1", "docker.example"} {
		_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: s.Pool})
		require.NoError(t, err, host)
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: "other.example", Roots: s.Pool})
	require.Error(t, err, "a host not asked for is not covered")

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	// The refused handshake below is expected; keep it out of the test log.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	resp, err := s.client().Get(srv.URL)
	require.NoError(t, err, "a client trusting the run's CA connects")
	require.NoError(t, resp.Body.Close())

	resp, err = (&http.Client{}).Get(srv.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	var verr *tls.CertificateVerificationError
	require.ErrorAs(t, err, &verr, "the system roots do not trust the run's CA")
}
