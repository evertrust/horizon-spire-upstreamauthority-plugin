// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	horizon "github.com/evertrust/horizon-go/v2"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SPIRE Server reconfigures plugins at runtime. A reconfigure that fails
// must leave the plugin exactly as it was; one that succeeds must not lose
// the metrics series or the metrics listener on the way.

func configureHCL(metricsAddr, auth string) string {
	return `
endpoint     = "https://horizon.example.com"
profile      = "spire-intermediate-ca"
metrics_addr = "` + metricsAddr + `"
` + auth
}

const passwordAuthHCL = `
password_auth {
  api_id  = "id"
  api_key = "key"
}
`

// unreadableCertAuthHCL passes parseConfig but fails when Configure loads
// the client certificate.
const unreadableCertAuthHCL = `
cert_auth {
  client_cert_path = "/missing/client.crt"
  client_key_path  = "/missing/client.key"
}
`

func scrapeMetrics(t *testing.T, addr string) (string, error) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/metrics")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

func TestAFailedReconfigureLeavesThePluginAsItWas(t *testing.T) {
	t.Parallel()
	p, _ := newPluginWithFakes(t, nil)
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: configureHCL("127.0.0.1:0", passwordAuthHCL)})
	require.NoError(t, err)
	cfg, primary, _, metrics := p.snapshotState()
	addr := metrics.addr()
	_, err = scrapeMetrics(t, addr)
	require.NoError(t, err)

	_, err = p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: configureHCL("127.0.0.1:0", unreadableCertAuthHCL)})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "err=%v", err)

	cfgAfter, primaryAfter, _, metricsAfter := p.snapshotState()
	require.Same(t, cfg, cfgAfter, "the configuration in use is unchanged")
	require.Same(t, primary, primaryAfter, "the Horizon client in use is unchanged")
	require.Same(t, metrics, metricsAfter, "the metrics server in use is unchanged")
	_, err = scrapeMetrics(t, addr)
	require.NoError(t, err, "the metrics listener still answers")
}

func TestReconfiguringOnTheSameMetricsAddressKeepsTheListenerAndTheSeries(t *testing.T) {
	t.Parallel()
	p, _ := newPluginWithFakes(t, nil)
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: configureHCL("127.0.0.1:0", passwordAuthHCL)})
	require.NoError(t, err)
	_, _, _, metrics := p.snapshotState()
	metrics.observeMint("success", time.Millisecond)
	addr := metrics.addr()

	// Rotated credentials, same metrics_addr: the common reconfigure.
	_, err = p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: configureHCL("127.0.0.1:0", `
password_auth {
  api_id  = "rotated"
  api_key = "rotated"
}
`)})
	require.NoError(t, err)

	_, _, _, metricsAfter := p.snapshotState()
	require.Equal(t, addr, metricsAfter.addr(), "the listener is kept, not rebound")
	body, err := scrapeMetrics(t, addr)
	require.NoError(t, err)
	require.Contains(t, body, `horizon_spire_mint_total{outcome="success"} 1`, "counters survive a reconfigure")
}

func TestReconfiguringOntoAnotherMetricsAddressMovesTheListener(t *testing.T) {
	t.Parallel()
	p, _ := newPluginWithFakes(t, nil)
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: configureHCL("127.0.0.1:0", passwordAuthHCL)})
	require.NoError(t, err)
	_, _, _, before := p.snapshotState()
	oldAddr := before.addr()

	_, err = p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: configureHCL("localhost:0", passwordAuthHCL)})
	require.NoError(t, err)
	_, _, _, after := p.snapshotState()

	_, err = scrapeMetrics(t, after.addr())
	require.NoError(t, err, "the new listener answers")
	require.Eventually(t, func() bool {
		_, err := scrapeMetrics(t, oldAddr)
		return err != nil
	}, 5*time.Second, 20*time.Millisecond, "the old listener is closed")
}

func TestAFailedReconfigureDoesNotLeaveANewListenerBehind(t *testing.T) {
	t.Parallel()
	p, _ := newPluginWithFakes(t, nil)
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: configureHCL("", passwordAuthHCL)})
	require.NoError(t, err)

	// The new listener is started, then building the Horizon client fails:
	// the listener must be released with the failed reconfigure.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	p.hooks.newHorizonClient = func(*horizon.Configuration, *serviceAccountAuth, *retryPolicy, *metricsServer) (Client, error) {
		return nil, errors.New("factory failure")
	}
	_, err = p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: configureHCL(addr, passwordAuthHCL)})
	require.Equal(t, codes.Internal, status.Code(err), "err=%v", err)

	_, _, _, metrics := p.snapshotState()
	require.Empty(t, metrics.addr(), "the plugin still runs without a metrics listener")
	again, err := net.Listen("tcp", addr)
	require.NoError(t, err, "the failed reconfigure released %s", addr)
	require.NoError(t, again.Close())
}
