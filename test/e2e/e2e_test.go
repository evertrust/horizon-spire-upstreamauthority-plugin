// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/evertrust/horizon-spire-upstreamauthority-plugin/pkg/horizon"
)

// fakeMintStream captures plugin responses without a live SPIRE host.
type fakeMintStream struct {
	grpc.ServerStream
	ctx       context.Context
	mu        sync.Mutex
	responses []*upstreamauthorityv1.MintX509CAResponse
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
func (s *fakeMintStream) snapshot() []*upstreamauthorityv1.MintX509CAResponse {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*upstreamauthorityv1.MintX509CAResponse, len(s.responses))
	copy(out, s.responses)
	return out
}

func TestE2EMintHappyPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	hrz, err := Up(ctx, t)
	if IsSkip(err) {
		t.Skip(err.Error())
	}
	require.NoError(t, err)
	t.Cleanup(func() { hrz.Down(ctx) })

	plugin := configurePlugin(t, hrz.HTTPURL, "")

	csr := newCSR(t, "example.org")
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	stream := &fakeMintStream{ctx: streamCtx}

	done := make(chan error, 1)
	go func() {
		done <- plugin.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream)
	}()

	require.Eventually(t, func() bool { return len(stream.snapshot()) == 1 }, time.Minute, 100*time.Millisecond)
	streamCancel()
	require.NoError(t, <-done)

	resps := stream.snapshot()
	require.Len(t, resps, 1)
	require.NotEmpty(t, resps[0].X509CaChain)
	require.NotEmpty(t, resps[0].UpstreamX509Roots)
}

func TestE2EReconfigure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	hrz, err := Up(ctx, t)
	if IsSkip(err) {
		t.Skip(err.Error())
	}
	require.NoError(t, err)
	t.Cleanup(func() { hrz.Down(ctx) })

	plugin := configurePlugin(t, hrz.HTTPURL, "")
	// Reconfigure without restart and verify a subsequent mint still works.
	_, err = plugin.Configure(ctx, &configv1.ConfigureRequest{
		HclConfiguration: pluginHCL(hrz.HTTPURL, ""),
	})
	require.NoError(t, err)

	csr := newCSR(t, "example.org")
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	stream := &fakeMintStream{ctx: streamCtx}
	done := make(chan error, 1)
	go func() {
		done <- plugin.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream)
	}()
	require.Eventually(t, func() bool { return len(stream.snapshot()) == 1 }, time.Minute, 100*time.Millisecond)
	streamCancel()
	require.NoError(t, <-done)
}

// configurePlugin builds a Plugin pointed at the Horizon stub with the
// supplied profile name and configures it. extra is appended to the HCL.
func configurePlugin(t *testing.T, endpoint, extra string) *horizon.Plugin {
	t.Helper()
	p := horizon.New()
	p.SetLogger(hclog.NewNullLogger())
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
		HclConfiguration: pluginHCL(endpoint, extra),
	})
	require.NoError(t, err)
	return p
}

func pluginHCL(endpoint, extra string) string {
	return fmt.Sprintf(`
endpoint                = %q
allow_insecure_endpoint = true
profile                 = %q
password_auth {
  api_id  = %q
  api_key = %q
}
%s
`, endpoint, IntermediateCAProf, AdminUsername, AdminPassword, extra)
}

func newCSR(t *testing.T, trustDomain string) []byte {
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

// suppress unused-package warning when only one of the test functions is run.
var _ = atomic.AddInt32
