// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// These tests perform real TLS handshakes through the transport the plugin
// builds, so they check what the TLS configuration does rather than how it
// is spelled.

const horizonTestHost = "horizon.test"

// horizonTLSServer serves 200 over TLS with a certificate for horizon.test
// only, issued by a test CA, and returns the server and that CA.
func horizonTLSServer(t *testing.T) (*httptest.Server, *x509.Certificate) {
	t.Helper()
	ca, caKey := selfSignedCert(t, "test horizon ca")
	key := newKey(t)
	leaf := create(t, &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: horizonTestHost},
		DNSNames:     []string{horizonTestHost},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, &key.PublicKey, caKey)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, ca
}

// connectProxy is an HTTPS forward proxy, with httptest's own certificate
// (valid for 127.0.0.1, not for horizon.test), that tunnels every CONNECT to
// target whatever host the client names.
func connectProxy(t *testing.T, target string) *httptest.Server {
	t.Helper()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		conns []net.Conn
	)
	track := func(c ...net.Conn) {
		mu.Lock()
		conns = append(conns, c...)
		mu.Unlock()
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		upstream, err := net.Dial("tcp", target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		track(conn, upstream)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = io.Copy(upstream, conn); _ = upstream.Close() }()
		go func() { defer wg.Done(); _, _ = io.Copy(conn, upstream); _ = conn.Close() }()
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	// Tunnels outlive their request (the client keeps the connection for
	// reuse), so close them before waiting for the copy goroutines.
	t.Cleanup(func() {
		srv.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return srv
}

// bundleReader serves a CA bundle holding certs at path ca.pem.
func bundleReader(certs ...*x509.Certificate) readFileFunc {
	var bundle string
	for _, c := range certs {
		bundle += toPEM(c)
	}
	return func(path string) ([]byte, error) {
		if path != "ca.pem" {
			return nil, errors.New("no file " + path)
		}
		return []byte(bundle), nil
	}
}

func getThrough(t *testing.T, cfg *Config, readFile readFileFunc) error {
	t.Helper()
	hcfg, err := newHorizonConfiguration(cfg, readFile)
	require.NoError(t, err)
	defer hcfg.HTTPClient.CloseIdleConnections()
	resp, err := hcfg.HTTPClient.Get(cfg.Endpoint + "/")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	require.Equal(t, "ok", string(body))
	return nil
}

func TestHorizonReachedThroughAnHTTPSProxy(t *testing.T) {
	t.Parallel()
	horizon, ca := horizonTLSServer(t)
	_, port, err := net.SplitHostPort(horizon.Listener.Addr().String())
	require.NoError(t, err)
	proxy := connectProxy(t, horizon.Listener.Addr().String())

	cfg := &Config{
		Endpoint:     "https://" + net.JoinHostPort(horizonTestHost, port),
		ProxyURL:     proxy.URL, // https://127.0.0.1:<port>
		CABundlePath: "ca.pem",
		Timeout:      5 * time.Second,
	}
	// The proxy's certificate is checked against the proxy's host and
	// Horizon's against horizon.test, each against the same bundle.
	require.NoError(t, getThrough(t, cfg, bundleReader(ca, proxy.Certificate())))
}

func TestHorizonCertificateStillCheckedAgainstTheEndpointHost(t *testing.T) {
	t.Parallel()
	horizon, ca := horizonTLSServer(t)

	// The certificate is for horizon.test; reaching the same server as
	// 127.0.0.1 must fail host name verification.
	cfg := &Config{
		Endpoint:     horizon.URL, // https://127.0.0.1:<port>
		CABundlePath: "ca.pem",
		Timeout:      5 * time.Second,
	}
	err := getThrough(t, cfg, bundleReader(ca))
	var herr x509.HostnameError
	require.ErrorAs(t, err, &herr)
}

func TestHorizonCertificateStillCheckedBehindAnHTTPSProxy(t *testing.T) {
	t.Parallel()
	horizon, _ := horizonTLSServer(t)
	_, port, err := net.SplitHostPort(horizon.Listener.Addr().String())
	require.NoError(t, err)
	proxy := connectProxy(t, horizon.Listener.Addr().String())

	// The bundle trusts the proxy but not Horizon's CA: the tunnel opens,
	// and the handshake with Horizon inside it must still fail.
	cfg := &Config{
		Endpoint:     "https://" + net.JoinHostPort(horizonTestHost, port),
		ProxyURL:     proxy.URL,
		CABundlePath: "ca.pem",
		Timeout:      5 * time.Second,
	}
	err = getThrough(t, cfg, bundleReader(proxy.Certificate()))
	var verr *tls.CertificateVerificationError
	require.ErrorAs(t, err, &verr)
}
