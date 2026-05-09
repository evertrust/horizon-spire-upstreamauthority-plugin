// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/hashicorp/go-hclog"
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/evertrust/horizon-spire-upstreamauthority-plugin/internal/testutil"
)

// fakeMintStream implements the gRPC server stream interface used by the
// plugin. Only Send and Context are exercised in tests.
type fakeMintStream struct {
	grpc.ServerStream
	ctx       context.Context
	mu        sync.Mutex
	responses []*upstreamauthorityv1.MintX509CAResponse
}

func newFakeStream(ctx context.Context) *fakeMintStream {
	return &fakeMintStream{ctx: ctx}
}

func (s *fakeMintStream) Context() context.Context { return s.ctx }
func (s *fakeMintStream) Send(r *upstreamauthorityv1.MintX509CAResponse) error {
	s.mu.Lock()
	s.responses = append(s.responses, r)
	s.mu.Unlock()
	return nil
}
func (s *fakeMintStream) SendMsg(any) error              { return nil }
func (s *fakeMintStream) RecvMsg(any) error              { return nil }
func (s *fakeMintStream) SetHeader(_ metadata.MD) error  { return nil }
func (s *fakeMintStream) SendHeader(_ metadata.MD) error { return nil }
func (s *fakeMintStream) SetTrailer(_ metadata.MD)       {}
func (s *fakeMintStream) Method() string                 { return "" }
func (s *fakeMintStream) snapshotResponses() []*upstreamauthorityv1.MintX509CAResponse {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*upstreamauthorityv1.MintX509CAResponse, len(s.responses))
	copy(out, s.responses)
	return out
}

// mintCSR builds a CSR with the supplied trust-domain URI SAN.
func mintCSR(t *testing.T, trustDomain string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "spire-intermediate"},
	}
	if trustDomain != "" {
		u, _ := url.Parse("spiffe://" + trustDomain)
		tmpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	require.NoError(t, err)
	return der
}

// configurePluginWithFakeHorizon spins up FakeHorizon and configures a plugin
// pointed at it via password_auth. Returns the plugin and the stub.
func configurePluginWithFakeHorizon(t *testing.T, hclExtra string) (*Plugin, *testutil.FakeHorizon) {
	t.Helper()
	fh := testutil.NewFakeHorizon(t)

	p := New()
	p.SetLogger(hclog.NewNullLogger())
	p.hooks.getEnv = func(string) string { return "" }
	p.hooks.readFile = func(string) ([]byte, error) { return nil, errors.New("no file") }
	// Use the real horizon-go adapter so we exercise the production HTTP path
	// against the FakeHorizon stub server.
	p.hooks.newHorizonClient = newHorizonAPIClientWithObservability

	hcl := fmt.Sprintf(`
endpoint                = %q
allow_insecure_endpoint = true
profile                 = "spire-intermediate-ca"
password_auth {
  api_id  = "id"
  api_key = "key"
}
%s
`, fh.URL(), hclExtra)

	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: hcl})
	require.NoError(t, err)
	return p, fh
}

func TestMintHappyPath(t *testing.T) {
	t.Parallel()

	p, fh := configurePluginWithFakeHorizon(t, "")
	csr := mintCSR(t, "example.org")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := newFakeStream(ctx)

	done := make(chan error, 1)
	go func() { done <- p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream) }()

	// Wait until exactly one response landed; the plugin then blocks on ctx.
	require.Eventually(t, func() bool { return len(stream.snapshotResponses()) == 1 }, 5*time.Second, 25*time.Millisecond)

	cancel()
	require.NoError(t, <-done)

	resps := stream.snapshotResponses()
	require.Len(t, resps, 1)
	require.GreaterOrEqual(t, len(resps[0].X509CaChain), 1, "leaf must be in the CA chain")
	require.Len(t, resps[0].UpstreamX509Roots, 1)

	// Submit body assertions.
	require.Equal(t, 1, fh.SubmitCalls())
	require.Equal(t, "enroll", fh.LastSubmitWfl)
	require.Equal(t, 0, fh.RevokeCalls(), "revoke is opt-in")
	tpl := fh.LastSubmitBody["template"].(map[string]any)
	require.Contains(t, tpl["csr"].(string), "BEGIN CERTIFICATE REQUEST")
	labels := tpl["labels"].([]any)
	gotLabels := map[string]string{}
	for _, l := range labels {
		m := l.(map[string]any)
		gotLabels[m["label"].(string)] = m["value"].(string)
	}
	require.Equal(t, "example.org", gotLabels[labelTrustDomain])
	require.Equal(t, roleIntermediateCA, gotLabels[labelSpireRole])
	require.Equal(t, issuedByPlugin, gotLabels[labelIssuedBy])
}

func TestMintRejectsMalformedCSR(t *testing.T) {
	t.Parallel()
	p, _ := configurePluginWithFakeHorizon(t, "")
	stream := newFakeStream(context.Background())
	err := p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: []byte("not a csr")}, stream)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestMintRejectsTamperedCSR(t *testing.T) {
	t.Parallel()
	p, fh := configurePluginWithFakeHorizon(t, "")
	csr := mintCSR(t, "example.org")
	csr[len(csr)-5] ^= 0xff
	stream := newFakeStream(context.Background())

	err := p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Equal(t, 0, fh.SubmitCalls(), "tampered CSR must never reach Horizon")
}

func TestMintRejectsTrustDomainMismatch(t *testing.T) {
	t.Parallel()
	p, fh := configurePluginWithFakeHorizon(t, `allowed_trust_domains = ["allowed.example"]`)
	csr := mintCSR(t, "rogue.example")
	stream := newFakeStream(context.Background())

	err := p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Equal(t, 0, fh.SubmitCalls(), "trust domain violation must not contact Horizon")
}

func TestMintHorizonError(t *testing.T) {
	t.Parallel()
	p, fh := configurePluginWithFakeHorizon(t, "")
	fh.SubmitStatusCode = http.StatusInternalServerError
	csr := mintCSR(t, "example.org")
	stream := newFakeStream(context.Background())

	err := p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream)
	require.Equal(t, codes.Internal, status.Code(err))
}

func TestMintPendingStatus(t *testing.T) {
	t.Parallel()
	p, fh := configurePluginWithFakeHorizon(t, "")
	fh.SubmitPending = true
	csr := mintCSR(t, "example.org")
	stream := newFakeStream(context.Background())

	err := p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestRevokeOnRotatePrimary(t *testing.T) {
	t.Parallel()
	p, fh := configurePluginWithFakeHorizon(t, `
revoke_previous_on_rotate = true
revocation_reason         = "SUPERSEDED"
revocation_auth_mode      = "primary"
`)
	csr := mintCSR(t, "example.org")

	// First mint: no previous cert ID, so no revoke.
	mintAndDrain(t, p, csr)
	require.Equal(t, 0, fh.RevokeCalls(), "first mint has no previous cert to revoke")

	// Second mint: previous cert ID was recorded; revoke fires once.
	mintAndDrain(t, p, csr)
	require.Equal(t, 1, fh.RevokeCalls())
	require.Equal(t, "SUPERSEDED", fh.LastRevokeReason)
}

func TestRevokeOnRotateJwtPopUsesDedicatedClient(t *testing.T) {
	t.Parallel()

	// Build a plugin manually so we can supply two distinct factory hooks
	// distinguishable by their ID, while still talking to a real FakeHorizon
	// for the issuance side.
	fh := testutil.NewFakeHorizon(t)
	cert, key := generateClientPair(t)
	files := map[string][]byte{"/etc/horizon/jwt.crt": cert, "/etc/horizon/jwt.key": key}

	p := New()
	p.SetLogger(hclog.NewNullLogger())
	p.hooks.getEnv = func(string) string { return "" }
	p.hooks.readFile = func(path string) ([]byte, error) {
		b, ok := files[path]
		if !ok {
			return nil, fmt.Errorf("missing: %s", path)
		}
		return append([]byte(nil), b...), nil
	}
	var (
		primaryEnrollCalls atomic.Int32
		primaryRevokeCalls atomic.Int32
		jwtPopRevokeCalls  atomic.Int32
		callsLock          sync.Mutex
	)
	p.hooks.newHorizonClient = func(cfg *horizon.Configuration, retry *retryPolicy, metrics *metricsServer) (Client, error) {
		callsLock.Lock()
		defer callsLock.Unlock()
		isPrimary := primaryEnrollCalls.Load() == 0 && primaryRevokeCalls.Load() == 0
		// Heuristic: the first factory invocation is primary, the second is
		// the dedicated JWT-PoP revocation client.
		base, err := newHorizonAPIClientWithObservability(cfg, retry, metrics)
		if err != nil {
			return nil, err
		}
		if isPrimary {
			primaryEnrollCalls.Add(1)
			return &countingClient{
				inner:   base,
				enroll:  &primaryEnrollCalls,
				revokes: &primaryRevokeCalls,
			}, nil
		}
		return &countingClient{
			inner:   base,
			revokes: &jwtPopRevokeCalls,
		}, nil
	}

	hcl := fmt.Sprintf(`
endpoint                = %q
allow_insecure_endpoint = true
profile                 = "spire-intermediate-ca"
password_auth {
  api_id  = "id"
  api_key = "key"
}
revoke_previous_on_rotate = true
revocation_reason         = "SUPERSEDED"
revocation_auth_mode      = "jwt_pop"
revocation_jwt_auth {
  client_cert_path = "/etc/horizon/jwt.crt"
  client_key_path  = "/etc/horizon/jwt.key"
}
`, fh.URL())

	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: hcl})
	require.NoError(t, err)

	csr := mintCSR(t, "example.org")
	mintAndDrain(t, p, csr) // no revoke yet
	mintAndDrain(t, p, csr) // revoke fires through jwt-pop client

	require.Equal(t, int32(0), primaryRevokeCalls.Load(), "primary client must never revoke when revocation_auth_mode=jwt_pop")
	require.Equal(t, int32(1), jwtPopRevokeCalls.Load())
	require.Equal(t, 1, fh.RevokeCalls())
}

func mintAndDrain(t *testing.T, p *Plugin, csr []byte) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := newFakeStream(ctx)
	done := make(chan error, 1)
	go func() { done <- p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream) }()
	require.Eventually(t, func() bool { return len(stream.snapshotResponses()) == 1 }, 5*time.Second, 25*time.Millisecond)
	cancel()
	require.NoError(t, <-done)
}

// countingClient wraps a Client and records the number of times each method is
// invoked. Used to assert that the primary client is never used for revoke
// when revocation_auth_mode = "jwt_pop".
type countingClient struct {
	inner   Client
	enroll  *atomic.Int32
	revokes *atomic.Int32
}

func (c *countingClient) SubmitEnroll(ctx context.Context, req EnrollRequest) (*EnrollResult, error) {
	if c.enroll != nil {
		c.enroll.Add(1)
	}
	return c.inner.SubmitEnroll(ctx, req)
}

func (c *countingClient) GetRequest(ctx context.Context, id string) (*EnrollResult, error) {
	return c.inner.GetRequest(ctx, id)
}

func (c *countingClient) SubmitRevoke(ctx context.Context, req RevokeRequest) error {
	if c.revokes != nil {
		c.revokes.Add(1)
	}
	return c.inner.SubmitRevoke(ctx, req)
}
