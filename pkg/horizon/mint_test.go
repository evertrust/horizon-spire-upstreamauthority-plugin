// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	noFiles := func(string) ([]byte, error) { return nil, errors.New("no file") }
	p := configurePluginAgainst(t, fh, noFiles, `
password_auth {
  api_id  = "id"
  api_key = "key"
}
`+hclExtra)
	return p, fh
}

// configurePluginAgainst configures a plugin pointed at fh with hclBody
// (authentication block plus any extra settings), reading files through
// readFile.
func configurePluginAgainst(t *testing.T, fh *testutil.FakeHorizon, readFile readFileFunc, hclBody string) *Plugin {
	t.Helper()

	p := New()
	p.SetLogger(hclog.NewNullLogger())
	p.hooks.getEnv = func(string) string { return "" }
	p.hooks.readFile = readFile
	// Use the real horizon-go adapter so we exercise the production HTTP path
	// against the FakeHorizon stub server.
	p.hooks.newHorizonClient = newHorizonAPIClientWithObservability

	hcl := fmt.Sprintf(`
endpoint                = %q
allow_insecure_endpoint = true
profile                 = "spire-intermediate-ca"
%s
`, fh.URL(), hclBody)

	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: hcl})
	require.NoError(t, err)
	return p
}

// serviceAccountHCL is a service_account_auth block for the token at path.
func serviceAccountHCL(path string) string {
	return fmt.Sprintf(`
service_account_auth {
  name       = "spire-server"
  token_path = %q
}
`, path)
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
	chain := resps[0].X509CaChain
	require.Len(t, chain, 2, "the issued CA, then the Horizon intermediate; the leaf exactly once")
	leaf, err := x509.ParseCertificate(chain[0].Asn1)
	require.NoError(t, err)
	parsedCSR, err := x509.ParseCertificateRequest(csr)
	require.NoError(t, err)
	require.True(t, leaf.PublicKey.(*ecdsa.PublicKey).Equal(parsedCSR.PublicKey), "chain[0] is the CA issued for SPIRE's key")
	require.Equal(t, fh.Intermediate.Raw, chain[1].Asn1)
	require.Len(t, resps[0].UpstreamX509Roots, 1)
	require.Equal(t, fh.Root.Raw, resps[0].UpstreamX509Roots[0].Asn1)

	// Submit body assertions.
	require.Equal(t, 1, fh.SubmitCalls())
	require.Equal(t, "enroll", fh.LastSubmitWfl)
	tpl := fh.LastSubmitBody["template"].(map[string]any)
	require.Contains(t, tpl["csr"].(string), "BEGIN CERTIFICATE REQUEST")
	_, hasLabels := tpl["labels"]
	require.False(t, hasLabels, "no operator labels configured: template must omit labels")

	auths := fh.RequestAuths()
	require.Len(t, auths, 2, "submit, then the trust chain")
	for _, a := range auths {
		require.Equal(t, "id", a.APIID, "%s: password_auth must reach Horizon", a.Path)
	}
}

func TestMintLabelTemplate(t *testing.T) {
	t.Parallel()

	p, fh := configurePluginWithFakeHorizon(t, `
labels = {
  environment   = "prod"
  trust_domain  = "${spire.trust_domain}"
  spire_role    = "${spire.spire_role}"
  issued_by     = "${spire.issued_by}"
}
`)
	csr := mintCSR(t, "example.org")
	mintAndDrain(t, p, csr)

	tpl := fh.LastSubmitBody["template"].(map[string]any)
	labels := tpl["labels"].([]any)
	got := map[string]string{}
	for _, l := range labels {
		m := l.(map[string]any)
		got[m["label"].(string)] = m["value"].(string)
	}
	require.Equal(t, "prod", got["environment"])
	require.Equal(t, "example.org", got["trust_domain"])
	require.Equal(t, roleIntermediateCA, got["spire_role"])
	require.Equal(t, issuedByPlugin, got["issued_by"])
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

func TestMintDoesNotResubmitAfterHorizonError(t *testing.T) {
	t.Parallel()
	p, fh := configurePluginWithFakeHorizon(t, `
max_retries   = 3
retry_backoff = "1ms"
`)
	fh.SubmitStatusCode = http.StatusServiceUnavailable
	csr := mintCSR(t, "example.org")
	stream := newFakeStream(context.Background())

	err := p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream)
	require.Equal(t, codes.Internal, status.Code(err))
	require.Equal(t, 1, fh.SubmitCalls(), "a submission that reached Horizon must not be resent")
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

// A Horizon response the horizon-go model rejects still mints, and the
// plugin warns so the mismatch between Horizon and the model gets noticed.
func TestMintWarnsOnLenientResponse(t *testing.T) {
	t.Parallel()
	p, fh := configurePluginWithFakeHorizon(t, "")
	fh.MinimalResponses = true
	var logs bytes.Buffer
	p.SetLogger(hclog.New(&hclog.LoggerOptions{Output: &logs, Level: hclog.Warn}))

	mintAndDrain(t, p, mintCSR(t, "example.org"))
	require.Contains(t, logs.String(), "did not match the horizon-go model")
}

// A profile that issues an end-entity certificate instead of a CA fails the
// mint with the check that failed, and the log names the certificate, which
// stays in Horizon.
func TestMintRejectsEndEntityCertificate(t *testing.T) {
	t.Parallel()
	p, fh := configurePluginWithFakeHorizon(t, "")
	var logs bytes.Buffer
	p.SetLogger(hclog.New(&hclog.LoggerOptions{Output: &logs, Level: hclog.Error}))

	csrDER := mintCSR(t, "example.org")
	csr, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "spire-intermediate"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, fh.Intermediate, csr.PublicKey, fh.IntKey)
	require.NoError(t, err)
	fh.LeafOverride = testutil.EncodePEM(der)

	err = p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csrDER}, newFakeStream(context.Background()))
	require.Equal(t, codes.Internal, status.Code(err))
	require.ErrorContains(t, err, "verify Horizon chain: "+errLeafNotCA.Error())
	require.Contains(t, logs.String(), "cert_id=cert-1")
	_, _, _, m := p.snapshotState()
	require.InDelta(t, 1, mintOutcomeCount(t, m, "chain_rejected"), 0)
}

// mintOutcomeCount returns the horizon_spire_mint_total counter of outcome.
func mintOutcomeCount(t *testing.T, m *metricsServer, outcome string) float64 {
	t.Helper()
	families, err := m.registry.Gather()
	require.NoError(t, err)
	for _, f := range families {
		if f.GetName() != "horizon_spire_mint_total" {
			continue
		}
		for _, metric := range f.GetMetric() {
			for _, l := range metric.GetLabel() {
				if l.GetName() == "outcome" && l.GetValue() == outcome {
					return metric.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

func TestMintServiceAccountAuth(t *testing.T) {
	t.Parallel()
	tokenPath := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenPath, []byte("header.first.signature\n"), 0o600))
	fh := testutil.NewFakeHorizon(t)
	p := configurePluginAgainst(t, fh, os.ReadFile, serviceAccountHCL(tokenPath))

	mintAndDrain(t, p, mintCSR(t, "example.org"))
	// Rotated in place, as the kubelet does with a projected token.
	require.NoError(t, os.WriteFile(tokenPath, []byte("header.second.signature\n"), 0o600))
	mintAndDrain(t, p, mintCSR(t, "example.org"))

	auths := fh.RequestAuths()
	require.Len(t, auths, 4, "each mint submits, then fetches the trust chain")
	for i, a := range auths {
		want := "header.first.signature"
		if i >= 2 {
			want = "header.second.signature"
		}
		require.Equal(t, "spire-server", a.ServiceAccount, a.Path)
		require.Equal(t, want, a.Token, a.Path)
		require.Empty(t, a.APIID, a.Path)
		require.Empty(t, a.Authorization, "%s: Authorization would trigger Horizon's CSRF check", a.Path)
	}
}

func TestMintServiceAccountTokenGoneAfterConfigure(t *testing.T) {
	t.Parallel()
	tokenPath := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenPath, []byte("header.payload.signature"), 0o600))
	var reads atomic.Int32
	countingRead := func(path string) ([]byte, error) {
		if path == tokenPath {
			reads.Add(1)
		}
		return os.ReadFile(path)
	}
	fh := testutil.NewFakeHorizon(t)
	p := configurePluginAgainst(t, fh, countingRead, serviceAccountHCL(tokenPath)+`
max_retries   = 3
retry_backoff = "1ms"
`)
	require.NoError(t, os.Remove(tokenPath))

	stream := newFakeStream(context.Background())
	err := p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: mintCSR(t, "example.org")}, stream)
	require.Error(t, err)
	require.Empty(t, fh.RequestAuths(), "nothing may reach Horizon without a token")
	require.Equal(t, int32(2), reads.Load(), "one read at Configure, one by the mint: a missing token is not retried")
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
