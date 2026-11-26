// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	"github.com/stretchr/testify/require"

	"github.com/evertrust/horizon-spire-upstreamauthority-plugin/internal/testutil"
)

// Error text reaches SPIRE Server's logs, Validate notes and gRPC status
// messages. It must not carry a secret, it names a Horizon route rather than
// the concrete URL (which, for the trust-chain GET fallback, holds the whole
// URL-encoded leaf PEM), and values from Horizon are bounded.

func fatalText(t *testing.T, hclText string) string {
	t.Helper()
	cfg, diags := parseConfig(hclText, nil)
	require.Nil(t, cfg)
	var msgs []string
	for _, d := range diags {
		msgs = append(msgs, d.Message)
	}
	return strings.Join(msgs, "\n")
}

func TestAnInvalidURLIsNotEchoedWithItsCredentials(t *testing.T) {
	t.Parallel()
	// url.Parse fails on the bad escape, and its error quotes the whole URL,
	// userinfo included.
	proxy := fatalText(t, strictBase+strictAuth+`proxy_url = "http://puser:Pr0xySecret%ZZ@proxy.example.com:3128"`)
	require.Contains(t, proxy, "proxy_url is not a valid URL")
	require.NotContains(t, proxy, "Pr0xySecret")
	require.NotContains(t, proxy, "puser")

	endpoint := fatalText(t, `
endpoint = "https://euser:EndpointSecret%ZZ@horizon.example.com"
profile  = "spire-intermediate-ca"
`+strictAuth)
	require.Contains(t, endpoint, "endpoint is not a valid URL")
	require.NotContains(t, endpoint, "EndpointSecret")
}

// failingGets fails every GET of the trust-chain fallback at the transport
// level, as a reset connection would.
type failingGets struct{ next http.RoundTripper }

func (f failingGets) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/rfc5280/tc/") {
		return nil, errors.New("connection reset by peer")
	}
	return f.next.RoundTrip(r)
}

func TestAFallbackTransportErrorDoesNotCarryTheCertificate(t *testing.T) {
	t.Parallel()
	fh := testutil.NewFakeHorizon(t)
	fh.TCPostStatusCode = http.StatusNotFound // force the GET fallback
	c := newTestClient(t, &http.Client{Transport: failingGets{next: http.DefaultTransport}}, fh.URL(), nil, nil)

	_, err := c.SubmitEnroll(context.Background(), testEnrollRequest(t))
	require.Error(t, err)
	require.Contains(t, err.Error(), "connection reset by peer")
	require.Contains(t, err.Error(), routeTrustChainPEM, "the error names the route template")
	require.NotContains(t, err.Error(), "BEGIN")
	require.NotContains(t, err.Error(), "MII", "no base64 certificate body either")
	require.Less(t, len(err.Error()), 400)
}

func TestAnUnexpectedRequestStatusIsBounded(t *testing.T) {
	t.Parallel()
	status := strings.Repeat("x", 2000) + "\n\x1b[31mforged log line"
	p := configureWithFakeClient(t, "", &EnrollResult{Status: status}, nil)

	err := p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: mintCSR(t, "example.org")}, newFakeStream(context.Background()))
	require.Error(t, err)
	require.Less(t, len(err.Error()), 700, "the status is capped")
	require.NotContains(t, err.Error(), "\n")
	require.NotContains(t, err.Error(), "\x1b")
}
