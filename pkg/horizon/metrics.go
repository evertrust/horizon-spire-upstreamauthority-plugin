// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// metricsServer wraps the optional Prometheus exposition listener plus the
// concrete instruments the plugin updates. When MetricsAddr is empty no
// listener is started and all instrument methods are no-ops.
type metricsServer struct {
	registry     *prometheus.Registry
	mintTotal    *prometheus.CounterVec
	mintDuration prometheus.Histogram
	requestTotal *prometheus.CounterVec

	srv      *http.Server
	listener net.Listener
}

// newMetricsServer registers instruments and, when addr is non-empty, starts
// an HTTP server exposing them at /metrics. The listener is created
// synchronously so a Configure failure surfaces an addr conflict immediately.
func newMetricsServer(addr string) (*metricsServer, error) {
	m := &metricsServer{
		registry: prometheus.NewRegistry(),
		mintTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "horizon_spire_mint_total",
				Help: "Number of MintX509CAAndSubscribe invocations grouped by outcome.",
			},
			[]string{"outcome"},
		),
		mintDuration: prometheus.NewHistogram(
			prometheus.HistogramOpts{
				Name:    "horizon_spire_mint_duration_seconds",
				Help:    "End-to-end MintX509CAAndSubscribe duration including the Horizon submit and chain fetch.",
				Buckets: prometheus.DefBuckets,
			},
		),
		requestTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "horizon_spire_horizon_request_total",
				Help: "Number of HTTP requests issued to Horizon, grouped by API path and HTTP status.",
			},
			[]string{"path", "status"},
		),
	}
	m.registry.MustRegister(m.mintTotal, m.mintDuration, m.requestTotal)

	if addr == "" {
		return m, nil
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{}))
	m.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	m.listener = listener
	go func() {
		_ = m.srv.Serve(listener)
	}()
	return m, nil
}

// observeMint records the outcome and duration of a MintX509CAAndSubscribe
// call. outcome should be a small enumeration string ("success",
// "permission_denied", "horizon_error", "csr_invalid", ...).
func (m *metricsServer) observeMint(outcome string, d time.Duration) {
	if m == nil {
		return
	}
	m.mintTotal.WithLabelValues(outcome).Inc()
	m.mintDuration.Observe(d.Seconds())
}

// observeHorizonRequest records an outbound Horizon HTTP call labelled by API
// path and HTTP status code. status="error" is used when the request never
// produced a response.
func (m *metricsServer) observeHorizonRequest(path, status string) {
	if m == nil {
		return
	}
	m.requestTotal.WithLabelValues(path, status).Inc()
}

// shutdown stops the HTTP server and releases the listener. Safe to call
// multiple times. Safe to call when the server was never started.
func (m *metricsServer) shutdown(ctx context.Context) error {
	if m == nil || m.srv == nil {
		return nil
	}
	err := m.srv.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// addr returns the actual address the metrics listener is bound to. Useful in
// tests when the configured port is "0" and we need the kernel-assigned one.
func (m *metricsServer) addr() string {
	if m == nil || m.listener == nil {
		return ""
	}
	return m.listener.Addr().String()
}

// shutdownTimeout caps the metricsServer.shutdown call from Configure /
// teardown to prevent a stuck listener from blocking the host.
var shutdownTimeout = 5 * time.Second

// shutdownAll is a small helper that takes a metricsServer pointer and
// triggers an asynchronous shutdown bounded by shutdownTimeout. Errors are
// swallowed; a stuck shutdown is logged by the caller, not by the helper.
func shutdownAll(m *metricsServer, wg *sync.WaitGroup) {
	if m == nil {
		return
	}
	if wg != nil {
		wg.Add(1)
	}
	go func() {
		if wg != nil {
			defer wg.Done()
		}
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = m.shutdown(ctx)
	}()
}
