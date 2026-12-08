// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"testing"

	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/hashicorp/go-hclog"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A new metrics_addr on the port the plugin already listens on cannot be
// bound while the current listener is open: the same socket spelled another
// way collides on every OS, and on Linux so does another host on that port.
// Configure has to release the current listener first.

// freePort returns a loopback port that was free a moment ago.
func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	require.NoError(t, l.Close())
	return port
}

func configureMetricsAddr(p *Plugin, addr string) error {
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{HclConfiguration: configureHCL(addr, passwordAuthHCL)})
	return err
}

func TestReconfiguringOntoTheSameSocketSpelledDifferentlyMovesTheListener(t *testing.T) {
	t.Parallel()
	p, _ := newPluginWithFakes(t, nil)
	port := freePort(t)
	require.NoError(t, configureMetricsAddr(p, "127.0.0.1:"+port))
	t.Cleanup(func() { shutdownAll(p.metrics) })

	require.NoError(t, configureMetricsAddr(p, "localhost:"+port))

	_, _, _, metrics := p.snapshotState()
	require.Equal(t, "localhost:"+port, metrics.configuredAddr)
	_, err := scrapeMetrics(t, metrics.addr())
	require.NoError(t, err, "the listener answers on the new address")
}

func TestReconfiguringOntoTheSamePortOnAnotherHostMovesTheListener(t *testing.T) {
	t.Parallel()
	p, _ := newPluginWithFakes(t, nil)
	port := freePort(t)
	require.NoError(t, configureMetricsAddr(p, "127.0.0.1:"+port))
	t.Cleanup(func() { shutdownAll(p.metrics) })

	require.NoError(t, configureMetricsAddr(p, "0.0.0.0:"+port))

	_, _, _, metrics := p.snapshotState()
	require.Equal(t, "0.0.0.0:"+port, metrics.configuredAddr)
	_, err := scrapeMetrics(t, "127.0.0.1:"+port)
	require.NoError(t, err, "the listener answers on the new address")
}

// refuseListen returns a listen hook that refuses the first refusals[addr]
// binds of each listed address and hands every other bind to net.Listen.
func refuseListen(refusals map[string]int) listenFunc {
	left := make(map[string]int, len(refusals))
	for addr, n := range refusals {
		left[addr] = n
	}
	var mu sync.Mutex
	return func(network, addr string) (net.Listener, error) {
		mu.Lock()
		defer mu.Unlock()
		if left[addr] > 0 {
			left[addr]--
			return nil, fmt.Errorf("listen %s %s: refused by the test", network, addr)
		}
		return net.Listen(network, addr)
	}
}

func TestAFailedMoveOnTheSamePortTakesTheListenerBack(t *testing.T) {
	t.Parallel()
	p, _ := newPluginWithFakes(t, nil)
	port := freePort(t)
	require.NoError(t, configureMetricsAddr(p, "127.0.0.1:"+port))
	t.Cleanup(func() { shutdownAll(p.metrics) })
	cfg, primary, _, metrics := p.snapshotState()

	p.hooks.listen = refuseListen(map[string]int{"localhost:" + port: 1})
	err := configureMetricsAddr(p, "localhost:"+port)
	require.Equal(t, codes.InvalidArgument, status.Code(err), "err=%v", err)
	require.ErrorContains(t, err, "start metrics listener: listen tcp localhost:"+port+": refused by the test")

	cfgAfter, primaryAfter, _, metricsAfter := p.snapshotState()
	require.Same(t, cfg, cfgAfter, "the configuration in use is unchanged")
	require.Same(t, primary, primaryAfter, "the Horizon client in use is unchanged")
	require.Same(t, metrics, metricsAfter, "the metrics server in use is unchanged")
	require.Equal(t, "127.0.0.1:"+port, metricsAfter.addr(), "the listener is back on its address")
	_, err = scrapeMetrics(t, "127.0.0.1:"+port)
	require.NoError(t, err, "the listener taken back answers")
}

func TestAMetricsListenerLostByAFailedMoveComesBackOnTheNextReconfigure(t *testing.T) {
	t.Parallel()
	p, _ := newPluginWithFakes(t, nil)
	var logs bytes.Buffer
	p.SetLogger(hclog.New(&hclog.LoggerOptions{Output: &logs, Level: hclog.Error}))
	port := freePort(t)
	require.NoError(t, configureMetricsAddr(p, "127.0.0.1:"+port))
	t.Cleanup(func() { shutdownAll(p.metrics) })

	// The new address and then the old one cannot be bound.
	p.hooks.listen = refuseListen(map[string]int{"localhost:" + port: 1, "127.0.0.1:" + port: 1})
	err := configureMetricsAddr(p, "localhost:"+port)
	require.Equal(t, codes.InvalidArgument, status.Code(err), "err=%v", err)
	require.Contains(t, logs.String(), "[ERROR] metrics listener lost: its address could not be bound again")
	_, err = scrapeMetrics(t, "127.0.0.1:"+port)
	require.Error(t, err, "nothing listens any more")

	// The configuration in use still says 127.0.0.1: a reconfigure with it
	// must bind the listener again rather than keep the lost one.
	require.NoError(t, configureMetricsAddr(p, "127.0.0.1:"+port))
	_, err = scrapeMetrics(t, "127.0.0.1:"+port)
	require.NoError(t, err, "the listener is back")
}

func TestConcurrentReconfiguresOntoTheSamePortTakeTurns(t *testing.T) {
	t.Parallel()
	p, _ := newPluginWithFakes(t, nil)
	port := freePort(t)
	require.NoError(t, configureMetricsAddr(p, "127.0.0.1:"+port))
	t.Cleanup(func() { shutdownAll(p.metrics) })

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, addr := range []string{"localhost:" + port, "0.0.0.0:" + port} {
		wg.Go(func() { errs <- configureMetricsAddr(p, addr) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	_, err := scrapeMetrics(t, "127.0.0.1:"+port)
	require.NoError(t, err, "the listener of whichever reconfigure came last answers")
}

func TestAReconfigureOntoTheSamePortThatFailsEarlierLeavesTheListenerAlone(t *testing.T) {
	t.Parallel()
	p, _ := newPluginWithFakes(t, nil)
	port := freePort(t)
	require.NoError(t, configureMetricsAddr(p, "127.0.0.1:"+port))
	t.Cleanup(func() { shutdownAll(p.metrics) })
	_, _, _, metrics := p.snapshotState()
	listener := metrics.listener

	p.hooks.newHorizonClient = func(*horizon.Configuration, *serviceAccountAuth, *retryPolicy, *metricsServer) (Client, error) {
		return nil, errors.New("client refused by the test")
	}
	err := configureMetricsAddr(p, "localhost:"+port)
	require.Equal(t, codes.Internal, status.Code(err), "err=%v", err)

	_, _, _, metricsAfter := p.snapshotState()
	require.Same(t, metrics, metricsAfter, "the metrics server in use is unchanged")
	require.NotNil(t, metricsAfter.listener, "the listener was never released")
	require.Same(t, listener, metricsAfter.listener, "the listener was never released")
	_, err = scrapeMetrics(t, "127.0.0.1:"+port)
	require.NoError(t, err)
}
