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
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/evertrust/horizon-spire-upstreamauthority-plugin/internal/horizon"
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
	t.Cleanup(func() {
		bg, bgCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer bgCancel()
		if t.Failed() {
			DumpHorizonLogs(bg, t, hrz.Horizon)
		}
		hrz.Down(bg)
	})

	plugin := configurePlugin(t, hrz, "")

	csr := newCSR(t, "example.org")
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	stream := &fakeMintStream{ctx: streamCtx}

	done := make(chan error, 1)
	go func() {
		done <- plugin.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream)
	}()

	if !assert.Eventually(t, func() bool { return len(stream.snapshot()) == 1 }, time.Minute, 100*time.Millisecond) {
		streamCancel()
		select {
		case err := <-done:
			t.Fatalf("MintX509CAAndSubscribe returned without sending a response: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatalf("MintX509CAAndSubscribe timed out without sending a response and goroutine still running")
		}
	}
	streamCancel()
	require.NoError(t, <-done)

	resps := stream.snapshot()
	require.Len(t, resps, 1)
	require.NotEmpty(t, resps[0].X509CaChain)
	require.NotEmpty(t, resps[0].UpstreamX509Roots)

	// Certificate verification is on: the same configuration without
	// ca_bundle_path relies on the system roots, which do not hold the run's
	// CA, so the mint fails at the TLS handshake.
	untrusted := configurePluginHCL(t, fmt.Sprintf(`
endpoint = %q
profile  = %q
password_auth {
  api_id  = %q
  api_key = %q
}
`, hrz.URL, IntermediateCAProf, AdminUsername, AdminPassword))
	err = untrusted.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: newCSR(t, "example.org")}, &fakeMintStream{ctx: ctx})
	require.ErrorContains(t, err, "certificate signed by unknown authority")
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

	plugin := configurePlugin(t, hrz, "")
	// Reconfigure without restart and verify a subsequent mint still works.
	_, err = plugin.Configure(ctx, &configv1.ConfigureRequest{
		HclConfiguration: pluginHCL(hrz, ""),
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
	if !assert.Eventually(t, func() bool { return len(stream.snapshot()) == 1 }, time.Minute, 100*time.Millisecond) {
		streamCancel()
		select {
		case err := <-done:
			t.Fatalf("MintX509CAAndSubscribe returned without sending a response: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatalf("MintX509CAAndSubscribe timed out and goroutine still running")
		}
	}
	streamCancel()
	require.NoError(t, <-done)
}

// configurePlugin builds a Plugin pointed at hrz with the administrator's
// local account and configures it. extra is appended to the HCL.
func configurePlugin(t *testing.T, hrz *HorizonInstance, extra string) *horizon.Plugin {
	t.Helper()
	return configurePluginHCL(t, pluginHCL(hrz, extra))
}

// configurePluginHCL builds a Plugin and configures it with hcl.
func configurePluginHCL(t *testing.T, hcl string) *horizon.Plugin {
	t.Helper()
	p := horizon.New()
	p.SetLogger(hclog.New(&hclog.LoggerOptions{
		Name:   "horizon-plugin",
		Level:  hclog.Trace,
		Output: testWriter{t},
	}))
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
		HclConfiguration: hcl,
	})
	require.NoError(t, err)
	return p
}

// testWriter routes plugin log lines to the test runner so they appear
// when -v is set or when the test fails.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", p)
	return len(p), nil
}

// pluginHCL points the plugin at hrz over HTTPS, trusting the run's CA.
func pluginHCL(hrz *HorizonInstance, extra string) string {
	return fmt.Sprintf(`
endpoint       = %q
ca_bundle_path = %q
profile        = %q
password_auth {
  api_id  = %q
  api_key = %q
}
%s
`, hrz.URL, hrz.CAPath, IntermediateCAProf, AdminUsername, AdminPassword, extra)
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

// Without a Horizon licence the suite skips, so a run without one passes
// unseen. CI sets E2E_REQUIRED so that a missing licence fails the run
// instead.
func TestUpWithoutLicence(t *testing.T) {
	t.Setenv("HORIZON_LICENSE", "")

	t.Run("skips when E2E_REQUIRED is unset", func(t *testing.T) {
		t.Setenv("E2E_REQUIRED", "")
		_, err := Up(context.Background(), t)
		require.True(t, IsSkip(err), "err=%v", err)
	})
	t.Run("fails when E2E_REQUIRED is set", func(t *testing.T) {
		t.Setenv("E2E_REQUIRED", "1")
		_, err := Up(context.Background(), t)
		require.Error(t, err)
		require.False(t, IsSkip(err), "a required run must not skip")
		require.ErrorContains(t, err, "E2E_REQUIRED")
	})
}

// The fixtures directory follows HRZ_FIXTURES_VERSION when set, so a newer
// Horizon image can start from an older version's database dump.
func TestFixturesVersion(t *testing.T) {
	t.Setenv("HRZ_FIXTURES_VERSION", "")
	require.Equal(t, "2.12.2", fixturesVersion("2.12.2"))
	t.Setenv("HRZ_FIXTURES_VERSION", "2.8")
	require.Equal(t, "2.8", fixturesVersion("2.12.2"))
}

// The Horizon image comes from the registry named in REGISTRY_URL; there is
// no default, so the repository names no internal registry.
func TestHorizonImage(t *testing.T) {
	t.Setenv("REGISTRY_URL", "")
	_, err := horizonImage("2.12.2")
	require.ErrorContains(t, err, "REGISTRY_URL")

	t.Setenv("REGISTRY_URL", "registry.example.com/library/")
	image, err := horizonImage("2.12.2")
	require.NoError(t, err)
	require.Equal(t, "registry.example.com/library/horizon:2.12.2", image)
}
