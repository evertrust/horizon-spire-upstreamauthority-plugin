// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// These tests classify errors produced by a real net/http client against
// real TLS servers, not hand-built error values: net/http wraps every
// failure in a *url.Error, which satisfies net.Error, so a test built on a
// bare *net.OpError would not see the wrapping that decides the outcome.

// quietTLSServer starts a TLS test server whose handshake errors are not
// printed, configured by tune before it starts.
func quietTLSServer(t *testing.T, handler http.Handler, tune func(*tls.Config)) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	if tune != nil {
		tune(srv.TLS)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// trustingClient returns a client that trusts srv's certificate and sends
// serverName as SNI and for host name verification when it is not empty.
func trustingClient(srv *httptest.Server, serverName string, timeout time.Duration) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		}},
	}
}

// countGets runs a GET of url through a retry policy that may retry three
// times, and returns the number of attempts and the final error.
func countGets(t *testing.T, client *http.Client, url string) (int, error) {
	t.Helper()
	clock := newFakeClock()
	rp := &retryPolicy{
		maxRetries: 3,
		baseDelay:  time.Millisecond,
		now:        clock.now,
		sleep:      clock.sleep,
		jitter:     fixedJitter(0),
	}
	attempts := 0
	err := rp.run(context.Background(), func(ctx context.Context) error {
		attempts++
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	})
	return attempts, err
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
}

func TestRetryRunDoesNotRetryAnUntrustedHorizonCertificate(t *testing.T) {
	t.Parallel()

	srv := quietTLSServer(t, okHandler(), nil)
	// The system roots do not hold the test server's self-signed CA.
	client := &http.Client{Timeout: 5 * time.Second}

	attempts, err := countGets(t, client, srv.URL)
	var verr *tls.CertificateVerificationError
	require.ErrorAs(t, err, &verr)
	require.Equal(t, 1, attempts, "a certificate that does not verify fails the same way every time")
}

func TestRetryRunDoesNotRetryAHostNameMismatch(t *testing.T) {
	t.Parallel()

	srv := quietTLSServer(t, okHandler(), nil)
	client := trustingClient(srv, "horizon.wrong.example", 5*time.Second)

	attempts, err := countGets(t, client, srv.URL)
	var herr x509.HostnameError
	require.ErrorAs(t, err, &herr)
	require.Equal(t, 1, attempts)
}

func TestRetryRunDoesNotRetryARejectedClientCertificate(t *testing.T) {
	t.Parallel()

	// Horizon requires mTLS and the plugin presents no certificate. TLS 1.3
	// reports it as "certificate required", TLS 1.2 as "handshake failure";
	// both arrive as a remote TLS alert.
	for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			t.Parallel()
			srv := quietTLSServer(t, okHandler(), func(c *tls.Config) {
				c.ClientAuth = tls.RequireAndVerifyClientCert
				c.MaxVersion = version
			})
			client := trustingClient(srv, "", 5*time.Second)

			attempts, err := countGets(t, client, srv.URL)
			var opErr *net.OpError
			require.ErrorAs(t, err, &opErr)
			require.Equal(t, "remote error", opErr.Op)
			require.Equal(t, 1, attempts, "Horizon refuses the client certificate the same way every time")
		})
	}
}

func TestRetryRunStillRetriesAConnectionRefused(t *testing.T) {
	t.Parallel()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())

	attempts, err := countGets(t, &http.Client{Timeout: 5 * time.Second}, "https://"+addr+"/")
	require.Error(t, err)
	require.Equal(t, 4, attempts, "Horizon restarting refuses connections for a while")
}

func TestRetryRunStillRetriesATimeout(t *testing.T) {
	t.Parallel()

	srv := quietTLSServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}), nil)
	client := trustingClient(srv, "", 50*time.Millisecond)

	attempts, err := countGets(t, client, srv.URL)
	var nerr net.Error
	require.True(t, errors.As(err, &nerr) && nerr.Timeout(), "want a timeout, got %v", err)
	require.Equal(t, 4, attempts)
}
