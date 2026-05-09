// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/hashicorp/go-hclog"
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeClient is a test double for Client. It satisfies the interface and
// records the number of times each method is invoked.
type fakeClient struct {
	id           string
	enrollCalls  int32
	revokeCalls  int32
	getCalls     int32
	enrollResult *EnrollResult
	enrollErr    error
}

func (f *fakeClient) SubmitEnroll(_ context.Context, _ EnrollRequest) (*EnrollResult, error) {
	atomic.AddInt32(&f.enrollCalls, 1)
	return f.enrollResult, f.enrollErr
}

func (f *fakeClient) GetRequest(_ context.Context, _ string) (*EnrollResult, error) {
	atomic.AddInt32(&f.getCalls, 1)
	return f.enrollResult, f.enrollErr
}

func (f *fakeClient) SubmitRevoke(_ context.Context, _ RevokeRequest) error {
	atomic.AddInt32(&f.revokeCalls, 1)
	return nil
}

// newPluginWithFakes builds a Plugin wired to in-memory hooks for testing.
// The factory returns a fresh fakeClient per call so the test can distinguish
// the primary and revocation handles.
func newPluginWithFakes(t *testing.T, files map[string][]byte) (*Plugin, *clientLedger) {
	t.Helper()

	ledger := &clientLedger{}
	p := New()
	p.SetLogger(hclog.NewNullLogger())
	p.hooks.getEnv = func(string) string { return "" }
	p.hooks.readFile = func(path string) ([]byte, error) {
		b, ok := files[path]
		if !ok {
			return nil, errors.New("missing file: " + path)
		}
		return append([]byte(nil), b...), nil
	}
	p.hooks.newHorizonClient = func(_ *horizon.Configuration, _ *retryPolicy, _ *metricsServer) (Client, error) {
		return ledger.next(), nil
	}
	return p, ledger
}

// clientLedger tracks each fakeClient handed out to the plugin and assigns it
// a stable identifier so tests can assert on which handle was used.
type clientLedger struct {
	mu      sync.Mutex
	created []*fakeClient
}

func (l *clientLedger) next() Client {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := &fakeClient{id: fmt.Sprintf("client-%d", len(l.created))}
	l.created = append(l.created, c)
	return c
}

func (l *clientLedger) snapshot() []*fakeClient {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*fakeClient, len(l.created))
	copy(out, l.created)
	return out
}

func TestConfigureRejectsInvalidConfig(t *testing.T) {
	t.Parallel()

	p := New()
	p.SetLogger(hclog.NewNullLogger())

	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
		HclConfiguration: `endpoint = "https://horizon.example.com"`,
	})
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	require.Equal(t, codes.InvalidArgument, st.Code())
}

func TestConfigureSwapsClientsAtomically(t *testing.T) {
	t.Parallel()

	files := map[string][]byte{}
	p, ledger := newPluginWithFakes(t, files)

	hcl := `
endpoint = "https://horizon.example.com"
profile  = "spire-intermediate-ca"
password_auth {
  api_id  = "spire-server"
  api_key = "secret"
}
`
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: hcl})
	require.NoError(t, err)

	first := ledger.snapshot()
	require.Len(t, first, 1, "primary-mode revocation must reuse the primary client")
	require.Same(t, p.primary, p.revoke, "primary-mode revocation must reuse the primary client")

	// Reconfigure with new credentials. New clients must replace the old.
	hcl2 := `
endpoint = "https://horizon.example.com"
profile  = "spire-intermediate-ca"
password_auth {
  api_id  = "rotated"
  api_key = "rotated"
}
`
	_, err = p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: hcl2})
	require.NoError(t, err)

	all := ledger.snapshot()
	require.Len(t, all, 2)
	require.NotSame(t, first[0], p.primary, "Configure must replace the primary client")
}

func TestConfigureBuildsSeparateRevocationClient(t *testing.T) {
	t.Parallel()

	certPEM, keyPEM := generateClientPair(t)
	files := map[string][]byte{
		"/etc/h/jwt.crt": certPEM,
		"/etc/h/jwt.key": keyPEM,
	}
	p, ledger := newPluginWithFakes(t, files)

	hcl := `
endpoint = "https://horizon.example.com"
profile  = "spire-intermediate-ca"
password_auth {
  api_id  = "id"
  api_key = "key"
}
revoke_previous_on_rotate = true
revocation_reason         = "SUPERSEDED"
revocation_auth_mode      = "jwt_pop"
revocation_jwt_auth {
  client_cert_path = "/etc/h/jwt.crt"
  client_key_path  = "/etc/h/jwt.key"
}
`
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: hcl})
	require.NoError(t, err)

	all := ledger.snapshot()
	require.Len(t, all, 2, "jwt_pop revocation must build a dedicated client")
	require.NotSame(t, p.primary, p.revoke, "primary and revocation clients must be distinct in jwt_pop mode")
}

func TestValidateReportsDiagnostics(t *testing.T) {
	t.Parallel()

	p := New()
	p.SetLogger(hclog.NewNullLogger())

	resp, err := p.Validate(context.Background(), &configv1.ValidateRequest{
		HclConfiguration: `endpoint = "http://horizon.example.com"`,
	})
	require.NoError(t, err)
	require.False(t, resp.Valid)
	require.NotEmpty(t, resp.Notes)

	hasError := false
	for _, n := range resp.Notes {
		if strings.HasPrefix(n, "error:") {
			hasError = true
		}
	}
	require.True(t, hasError, "Validate must surface fatal diagnostics with an error: prefix; got %v", resp.Notes)
}

func TestConfigureFactoryErrorReturnsInternal(t *testing.T) {
	t.Parallel()

	p := New()
	p.SetLogger(hclog.NewNullLogger())
	p.hooks.getEnv = func(string) string { return "" }
	p.hooks.readFile = func(string) ([]byte, error) { return nil, errors.New("not used") }
	p.hooks.newHorizonClient = func(*horizon.Configuration, *retryPolicy, *metricsServer) (Client, error) {
		return nil, errors.New("synthetic factory failure")
	}

	hcl := `
endpoint = "https://horizon.example.com"
profile  = "spire-intermediate-ca"
password_auth {
  api_id  = "id"
  api_key = "key"
}
`
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: hcl})
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	require.Equal(t, codes.Internal, st.Code())
}

func TestConfigureWarningPathExercised(t *testing.T) {
	t.Parallel()

	files := map[string][]byte{}
	p, _ := newPluginWithFakes(t, files)

	// revocation_reason without revoke_previous_on_rotate triggers a warning;
	// this exercises emitWarnings under a non-nil logger.
	hcl := `
endpoint = "https://horizon.example.com"
profile  = "spire-intermediate-ca"
password_auth {
  api_id  = "id"
  api_key = "key"
}
revocation_reason = "SUPERSEDED"
`
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: hcl})
	require.NoError(t, err)
}

func TestDiagnosticString(t *testing.T) {
	t.Parallel()
	require.Equal(t, "error: boom", Diagnostic{Message: "boom", Fatal: true}.String())
	require.Equal(t, "warning: heads up", Diagnostic{Message: "heads up", Fatal: false}.String())
}

func TestUnimplementedRPCsReturnUnimplemented(t *testing.T) {
	t.Parallel()

	p := New()
	require.Equal(t, codes.Unimplemented, status.Code(p.PublishJWTKeyAndSubscribe(nil, nil)))
	require.Equal(t, codes.Unimplemented, status.Code(p.SubscribeToLocalBundle(nil, nil)))
}

func TestMintX509CARequiresConfigure(t *testing.T) {
	t.Parallel()

	p := New()
	p.SetLogger(hclog.NewNullLogger())
	err := p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{}, nil)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
}
