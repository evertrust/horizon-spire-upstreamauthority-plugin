// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SPIRE retries a failed CA preparation every 10 seconds with no backoff.
// When a mint fails after Horizon has acted on the request, each of those
// retries would leave another certificate or request in Horizon. These tests
// drive the real client against FakeHorizon and check which failures stop
// the plugin from submitting again, and which do not.

// breakerPlugin configures a plugin against fh with a settable breaker clock.
func breakerPlugin(t *testing.T, fh *FakeHorizon) (*Plugin, *steppedClock) {
	t.Helper()
	p := configurePluginAgainst(t, fh, func(string) ([]byte, error) { return nil, errors.New("no file") }, `
password_auth {
  api_id  = "id"
  api_key = "key"
}
max_retries = 0
`)
	clock := &steppedClock{t: time.Unix(1700000000, 0)}
	p.breaker.now = clock.now
	return p, clock
}

// mintOnce runs one mint and returns its error. A successful mint holds the
// stream open until SPIRE cancels it, so the stream is cancelled once the
// response has been sent.
func mintOnce(t *testing.T, p *Plugin) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := newFakeStream(ctx)
	done := make(chan error, 1)
	go func() {
		done <- p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: mintCSR(t, "example.org")}, stream)
	}()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case err := <-done:
			return err
		case <-deadline:
			t.Fatal("mint did not finish")
		case <-time.After(5 * time.Millisecond):
			if len(stream.snapshotResponses()) == 1 {
				cancel()
			}
		}
	}
}

// endEntityLeaf makes FakeHorizon issue a server and client certificate, which
// the chain checks reject.
func endEntityLeaf(t *testing.T, fh *FakeHorizon) {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "spire-intermediate"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, fh.Intermediate, &key.PublicKey, fh.IntKey)
	require.NoError(t, err)
	fh.LeafOverride = EncodePEM(der)
}

func TestBreakerOpensOnFailuresAfterHorizonActed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		setup   func(*testing.T, *FakeHorizon)
		outcome string
	}{
		{"request pending approval", func(_ *testing.T, fh *FakeHorizon) { fh.SubmitPending = true }, "horizon_pending"},
		{"request denied", func(_ *testing.T, fh *FakeHorizon) { fh.SubmitStatus = "denied" }, "horizon_denied"},
		{"issued certificate rejected", endEntityLeaf, "chain_rejected"},
		{"trust chain fetch fails", func(_ *testing.T, fh *FakeHorizon) { fh.TCStatusCode = http.StatusInternalServerError }, "chain_fetch_failed"},
		{"submission answered 5xx", func(_ *testing.T, fh *FakeHorizon) { fh.SubmitStatusCode = http.StatusServiceUnavailable }, "submit_outcome_unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fh := NewFakeHorizon(t)
			tc.setup(t, fh)
			p, clock := breakerPlugin(t, fh)

			require.Error(t, mintOnce(t, p))
			_, _, _, m := p.snapshotState()
			require.InDelta(t, 1, mintOutcomeCount(t, m, tc.outcome), 0)
			require.Equal(t, 1, fh.SubmitCalls())

			// SPIRE retries 10 seconds later: nothing reaches Horizon.
			clock.advance(10 * time.Second)
			err := mintOnce(t, p)
			require.Equal(t, codes.Unavailable, status.Code(err), "err=%v", err)
			require.ErrorContains(t, err, tc.outcome)
			require.ErrorContains(t, err, "restart SPIRE Server")
			require.Equal(t, 1, fh.SubmitCalls(), "the breaker must stop the submission")
			require.InDelta(t, 1, mintOutcomeCount(t, m, "circuit_open"), 0)

			// After five minutes one attempt goes through again.
			clock.advance(5 * time.Minute)
			require.Error(t, mintOnce(t, p))
			require.Equal(t, 2, fh.SubmitCalls())
		})
	}
}

// When Horizon issued a certificate SPIRE cannot use, the ERROR line and the
// breaker's error name it, since it stays in Horizon and the plugin cannot
// revoke it: whether the certificate itself was refused or its trust chain
// could not be fetched.
func TestBreakerNamesTheCertificateHorizonIssued(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		setup func(*testing.T, *FakeHorizon)
	}{
		{"issued certificate rejected", endEntityLeaf},
		{"trust chain fetch fails", func(_ *testing.T, fh *FakeHorizon) { fh.TCStatusCode = http.StatusInternalServerError }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fh := NewFakeHorizon(t)
			tc.setup(t, fh)
			p, clock := breakerPlugin(t, fh)
			var logs bytes.Buffer
			p.SetLogger(hclog.New(&hclog.LoggerOptions{Output: &logs, Level: hclog.Error}))

			require.Error(t, mintOnce(t, p))
			require.Contains(t, logs.String(), "it stays in Horizon")
			require.Contains(t, logs.String(), "cert_id=cert-1")

			clock.advance(10 * time.Second)
			err := mintOnce(t, p)
			require.Equal(t, codes.Unavailable, status.Code(err), "err=%v", err)
			require.ErrorContains(t, err, "certificate cert-1")
		})
	}
}

func TestBreakerStaysClosedWhenHorizonDidNotAct(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		setup func(*FakeHorizon)
	}{
		// Horizon answered and refused: no request was created.
		{"submission refused 400", func(fh *FakeHorizon) { fh.SubmitStatusCode = http.StatusBadRequest }},
		{"submission refused 401", func(fh *FakeHorizon) { fh.SubmitStatusCode = http.StatusUnauthorized }},
		{"submission refused 429", func(fh *FakeHorizon) { fh.SubmitStatusCode = http.StatusTooManyRequests }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fh := NewFakeHorizon(t)
			tc.setup(fh)
			p, clock := breakerPlugin(t, fh)

			require.Error(t, mintOnce(t, p))
			clock.advance(10 * time.Second)
			err := mintOnce(t, p)
			require.NotEqual(t, codes.Unavailable, status.Code(err), "err=%v", err)
			require.Equal(t, 2, fh.SubmitCalls(), "each SPIRE retry reaches Horizon")
		})
	}
}

func TestBreakerStaysClosedWhenHorizonIsUnreachable(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())

	p, clock := New(), &steppedClock{t: time.Unix(1700000000, 0)}
	p.hooks.getEnv = func(string) string { return "" }
	_, err = p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: `
endpoint                = "http://` + addr + `"
allow_insecure_endpoint = true
profile                 = "spire-intermediate-ca"
max_retries             = 0
password_auth {
  api_id  = "id"
  api_key = "key"
}
`})
	require.NoError(t, err)
	p.breaker.now = clock.now

	require.Error(t, mintOnce(t, p))
	clock.advance(10 * time.Second)
	err = mintOnce(t, p)
	require.NotEqual(t, codes.Unavailable, status.Code(err), "a refused connection sent nothing: err=%v", err)
}

func TestBreakerClosesOnSuccess(t *testing.T) {
	t.Parallel()
	fh := NewFakeHorizon(t)
	fh.SubmitPending = true
	p, clock := breakerPlugin(t, fh)

	require.Error(t, mintOnce(t, p))
	fh.SubmitPending = false // the operator fixed the profile
	clock.advance(5 * time.Minute)
	require.NoError(t, mintOnce(t, p))
	clock.advance(10 * time.Second)
	require.NoError(t, mintOnce(t, p), "closed again: the next mint reaches Horizon")
	require.Equal(t, 3, fh.SubmitCalls())

	// The success also restarted the wait: a new failure opens the breaker
	// for five minutes again, not ten.
	fh.SubmitPending = true
	require.Error(t, mintOnce(t, p))
	clock.advance(5 * time.Minute)
	require.Error(t, mintOnce(t, p))
	require.Equal(t, 5, fh.SubmitCalls(), "the attempt after five minutes reaches Horizon")
}

func TestBreakerResetsOnConfigure(t *testing.T) {
	t.Parallel()
	fh := NewFakeHorizon(t)
	fh.SubmitPending = true
	p, _ := breakerPlugin(t, fh)

	require.Error(t, mintOnce(t, p))
	fh.SubmitPending = false
	// The operator fixes the profile and reconfigures, without waiting.
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: `
endpoint                = "` + fh.URL() + `"
allow_insecure_endpoint = true
profile                 = "spire-intermediate-ca"
password_auth {
  api_id  = "id"
  api_key = "key"
}
`})
	require.NoError(t, err)
	require.NoError(t, mintOnce(t, p), "a reconfigure closes the breaker")
}

func TestSubmitFailureOutcome(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"chain fetch", &chainFetchError{err: errors.New("x")}, "chain_fetch_failed"},
		{"unreadable answer", &unreadableResponseError{err: errors.New("x")}, "horizon_response_unreadable"},
		{"sent, then 400", &requestSentError{err: &httpStatusError{code: 400}}, "horizon_error"},
		{"sent, then 429", &requestSentError{err: &httpStatusError{code: 429}}, "horizon_error"},
		{"sent, then 503", &requestSentError{err: &httpStatusError{code: 503}}, "submit_outcome_unknown"},
		{"sent, then connection reset", &requestSentError{err: &net.OpError{Op: "read", Err: errors.New("reset")}}, "submit_outcome_unknown"},
		{"never sent", &net.OpError{Op: "dial", Err: errors.New("refused")}, "horizon_error"},
	}
	for _, tc := range cases {
		require.Equal(t, tc.want, submitFailureOutcome(tc.err), tc.name)
	}
}

func TestIssuedCertificateID(t *testing.T) {
	t.Parallel()
	require.Equal(t, "cert-1", issuedCertificateID(fmt.Errorf("submit enroll: %w", &chainFetchError{certID: "cert-1", err: errors.New("x")})))
	require.Empty(t, issuedCertificateID(&chainFetchError{err: errors.New("x")}), "an unknown ID stays unknown")
	require.Empty(t, issuedCertificateID(&requestSentError{err: &httpStatusError{code: 503}}), "nothing known to be issued")
}
