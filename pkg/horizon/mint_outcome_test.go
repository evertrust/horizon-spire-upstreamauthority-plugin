// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"errors"
	"testing"
	"time"

	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Every way a mint can end maps to one gRPC code for SPIRE and one
// horizon_spire_mint_total outcome for the operator's dashboards. Each case
// below pins both, so a change that swaps a code or an outcome label fails
// here rather than in someone's alerting.

// configureWithFakeClient configures a plugin whose Horizon client is a
// fakeClient returning result and err from SubmitEnroll.
func configureWithFakeClient(t *testing.T, hclExtra string, result *EnrollResult, err error) *Plugin {
	t.Helper()
	p, ledger := newPluginWithFakes(t, nil)
	_, cerr := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: `
endpoint = "https://horizon.example.com"
profile  = "spire-intermediate-ca"
password_auth {
  api_id  = "id"
  api_key = "key"
}
` + hclExtra})
	require.NoError(t, cerr)
	c := ledger.snapshot()[0]
	c.enrollResult, c.enrollErr = result, err
	return p
}

func requireMintEnds(t *testing.T, p *Plugin, csr []byte, stream upstreamauthorityv1.UpstreamAuthority_MintX509CAAndSubscribeServer, code codes.Code, outcome string) {
	t.Helper()
	err := p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: csr}, stream)
	require.Equal(t, code, status.Code(err), "err=%v", err)
	_, _, _, m := p.snapshotState()
	require.InDelta(t, 1, mintOutcomeCount(t, m, outcome), 0, "outcome %q", outcome)
}

func TestMintOutcomeForEachFailure(t *testing.T) {
	t.Parallel()

	approved := func(certPEM string, chainPEM ...string) *EnrollResult {
		return &EnrollResult{Status: "completed", CertificateID: "cert-1", CertificatePEM: certPEM, ChainPEM: chainPEM}
	}
	tests := []struct {
		name     string
		hclExtra string
		csr      []byte
		result   *EnrollResult
		err      error
		code     codes.Code
		outcome  string
	}{
		{
			name: "unparsable CSR", csr: []byte("not a csr"),
			code: codes.InvalidArgument, outcome: "csr_invalid",
		},
		{
			name: "trust domain not allowed", hclExtra: `allowed_trust_domains = ["other.org"]`,
			code: codes.PermissionDenied, outcome: "trust_domain_denied",
		},
		{
			name: "enroll request cannot be built", hclExtra: `dn_strategy = "dns"`,
			code: codes.InvalidArgument, outcome: "enroll_build_failed",
		},
		{
			name: "submission fails", err: errors.New("submit enroll: boom"),
			code: codes.Internal, outcome: "horizon_error",
		},
		{
			name: "request pending approval", result: &EnrollResult{Status: "pending"},
			code: codes.FailedPrecondition, outcome: "horizon_pending",
		},
		{
			name: "request denied", result: &EnrollResult{Status: "denied"},
			code: codes.PermissionDenied, outcome: "horizon_denied",
		},
		{
			name: "unknown request status", result: &EnrollResult{Status: "teleported"},
			code: codes.Internal, outcome: "horizon_error",
		},
		{
			name: "issued certificate does not decode", result: approved("not pem", "not pem"),
			code: codes.Internal, outcome: "chain_decode_failed",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := configureWithFakeClient(t, tc.hclExtra, tc.result, tc.err)
			csr := tc.csr
			if csr == nil {
				csr = mintCSR(t, "example.org")
			}
			requireMintEnds(t, p, csr, newFakeStream(context.Background()), tc.code, tc.outcome)
		})
	}
}

// failingSendStream is a mint stream SPIRE has gone away from.
type failingSendStream struct{ *fakeMintStream }

func (failingSendStream) Send(*upstreamauthorityv1.MintX509CAResponse) error {
	return errors.New("stream closed")
}

func TestMintOutcomeWhenTheStreamSendFails(t *testing.T) {
	t.Parallel()
	p, _ := configurePluginWithFakeHorizon(t, "")
	stream := failingSendStream{newFakeStream(context.Background())}
	requireMintEnds(t, p, mintCSR(t, "example.org"), stream, codes.Internal, "stream_send_failed")
}

func TestMintOutcomeOnSuccess(t *testing.T) {
	t.Parallel()
	p, _ := configurePluginWithFakeHorizon(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	stream := newFakeStream(ctx)
	done := make(chan error, 1)
	go func() {
		done <- p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: mintCSR(t, "example.org")}, stream)
	}()
	require.Eventually(t, func() bool { return len(stream.snapshotResponses()) == 1 }, 5*time.Second, 25*time.Millisecond)
	cancel()
	require.NoError(t, <-done)
	_, _, _, m := p.snapshotState()
	require.InDelta(t, 1, mintOutcomeCount(t, m, "success"), 0)
}
