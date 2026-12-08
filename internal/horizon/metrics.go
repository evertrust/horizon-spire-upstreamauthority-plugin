// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// mintDurationBuckets is sized to the latency profile of a real Horizon
// WebRA enroll plus chain fetch (typically 200 ms - 5 s). DefBuckets'
// .005-.5s tail is wasted for that workload.
var mintDurationBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0}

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
	// configuredAddr is metrics_addr as configured ("" for no listener), so
	// a reconfigure can tell whether the listener has to move.
	configuredAddr string
}

// listenFunc binds a listener: net.Listen in production, a seam in tests.
type listenFunc func(network, address string) (net.Listener, error)

// newMetrics registers the instruments for metrics_addr addr ("" for no
// listener) without binding anything: Configure binds the listener last, with
// serve, once nothing else can fail.
func newMetrics(addr string) *metricsServer {
	m := &metricsServer{
		configuredAddr: addr,
		registry:       prometheus.NewRegistry(),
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
				Buckets: mintDurationBuckets,
			},
		),
		requestTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "horizon_spire_horizon_request_total",
				Help: "Number of HTTP requests issued to Horizon, grouped by API route (path template) and HTTP status.",
			},
			[]string{"path", "status"},
		),
	}
	m.registry.MustRegister(m.mintTotal, m.mintDuration, m.requestTotal)
	return m
}

// serve binds addr synchronously, so a conflict surfaces to the caller, and
// exposes the registry at /metrics on it. Each call builds a new HTTP server:
// one that was shut down never serves again, and a reconfigure that has to
// take a released listener back calls serve a second time on the same
// metrics server. The supplied logger receives any non-graceful Serve error
// after startup so crashes do not vanish silently. A nil logger is replaced
// with a null one.
func (m *metricsServer) serve(addr string, listen listenFunc, logger hclog.Logger) error {
	if logger == nil {
		logger = hclog.NewNullLogger()
	}
	listener, err := listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{}))
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	m.srv = srv
	m.listener = listener
	go func() {
		err := srv.Serve(listener)
		// Serve always returns a non-nil error; ErrServerClosed is the
		// expected outcome on shutdown and must not be logged as a failure.
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics listener stopped unexpectedly", "error", err, "addr", addr)
		}
	}()
	return nil
}

// serves reports whether m can stay in place for metrics_addr addr: it was
// configured with addr and, unless addr is empty, its listener is bound. A
// listener lost by a failed reconfigure is not kept, so the next reconfigure
// binds it again.
func (m *metricsServer) serves(addr string) bool {
	return m != nil && m.configuredAddr == addr && (addr == "" || m.listener != nil)
}

// holdsPortOf reports whether m's listener is bound to the port of addr, in
// which case addr cannot be bound until m lets go of it. Port 0 asks the
// kernel for a free port and never collides.
func (m *metricsServer) holdsPortOf(addr string) bool {
	if m == nil || m.listener == nil {
		return false
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n == 0 {
		return false
	}
	bound, ok := m.listener.Addr().(*net.TCPAddr)
	return ok && bound.Port == n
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
	// Shutdown closes only the listeners Serve has picked up. Right after
	// newMetricsServer the Serve goroutine may not have run yet, and the
	// port would stay bound after the shutdown (a failed reconfigure then
	// kept it until the process exited). Close the listener as well; a
	// second Close only reports net.ErrClosed.
	if cerr := m.listener.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) && err == nil {
		err = cerr
	}
	m.srv, m.listener = nil, nil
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

// shutdownAll synchronously stops the metrics server, bounded by
// shutdownTimeout, and discards the result. Synchronous semantics keep the
// listener lifecycle deterministic across reconfigure.
func shutdownAll(m *metricsServer) {
	if m == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	_ = m.shutdown(ctx)
}
