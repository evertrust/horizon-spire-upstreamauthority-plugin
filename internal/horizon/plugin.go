// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

// Package horizon implements the SPIRE Server UpstreamAuthority plugin that
// delegates X.509 SVID intermediate CA issuance to Evertrust Horizon.
package horizon

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/hashicorp/go-hclog"
	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Plugin implements the SPIRE Server UpstreamAuthority plugin contract.
type Plugin struct {
	upstreamauthorityv1.UnimplementedUpstreamAuthorityServer
	configv1.UnimplementedConfigServer

	// configureMtx serialises Configure, which releases and binds again the
	// metrics listener of the configuration in use.
	configureMtx sync.Mutex

	mtx     sync.RWMutex
	logger  hclog.Logger
	version string
	config  *Config
	primary Client
	metrics *metricsServer
	breaker *mintBreaker

	hooks struct {
		getEnv           func(string) string
		readFile         readFileFunc
		newHorizonClient func(cfg *horizon.Configuration, serviceAccount *serviceAccountAuth, retry *retryPolicy, metrics *metricsServer) (Client, error)
		listen           listenFunc
	}
}

// Compile-time assertion: Plugin must satisfy pluginsdk.NeedsLogger so that
// SPIRE Server can wire up its logger.
var _ pluginsdk.NeedsLogger = (*Plugin)(nil)

// New returns a Plugin with default hooks wired to the real OS and
// horizon-go/v2 client factory. Tests substitute the hooks directly.
func New() *Plugin {
	p := &Plugin{breaker: newMintBreaker(time.Now)}
	p.hooks.getEnv = os.Getenv
	p.hooks.readFile = os.ReadFile
	p.hooks.newHorizonClient = newHorizonAPIClientWithObservability
	p.hooks.listen = net.Listen
	return p
}

// SetLogger satisfies pluginsdk.NeedsLogger and is invoked by SPIRE Server
// when the plugin is loaded.
func (p *Plugin) SetLogger(logger hclog.Logger) {
	p.mtx.Lock()
	defer p.mtx.Unlock()
	p.logger = logger
}

// SetVersion records the build version so it can be surfaced in labels and
// log fields. Called from main during plugin startup.
func (p *Plugin) SetVersion(v string) {
	p.mtx.Lock()
	defer p.mtx.Unlock()
	p.version = v
}

// Configure parses the HCL configuration, builds the Horizon clients, and
// swaps them atomically into the running plugin.
func (p *Plugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	p.configureMtx.Lock()
	defer p.configureMtx.Unlock()

	cfg, diags := parseConfig(req.GetHclConfiguration(), p.hooks.getEnv)
	if cfg == nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid plugin_data: %s", firstFatalErrorString(diags))
	}

	p.emitWarnings(diags)

	// Everything that can fail is built before the running state is touched,
	// so a failed reconfigure leaves the plugin exactly as it was: same
	// configuration, same Horizon client, same metrics listener. The one
	// exception is a new metrics_addr on the port the current listener
	// holds, which startMetricsListener has to release first and binds again
	// if the new address cannot be bound.
	primaryHC, serviceAccount, err := buildPrimaryAuth(cfg, p.hooks.readFile)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "build primary auth: %v", err)
	}

	// The metrics server is kept when metrics_addr does not change and its
	// listener is up (the common reconfigure, rotating credentials): no
	// rebind, and the series carry on. Otherwise a new one is made now and
	// its listener bound last, once nothing else can fail; the old one is
	// shut down after the swap.
	p.mtx.RLock()
	previousMetrics := p.metrics
	p.mtx.RUnlock()
	metrics := previousMetrics
	if !previousMetrics.serves(cfg.MetricsAddr) {
		metrics = newMetrics(cfg.MetricsAddr)
	}

	retry := defaultRetryPolicy(cfg)
	primaryClient, err := p.hooks.newHorizonClient(primaryHC, serviceAccount, retry, metrics)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "build primary horizon client: %v", err)
	}

	if metrics != previousMetrics {
		if err := p.startMetricsListener(previousMetrics, metrics); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "start metrics listener: %v", err)
		}
	}

	p.mtx.Lock()
	p.config = cfg
	p.primary = primaryClient
	p.metrics = metrics
	p.mtx.Unlock()
	if metrics != previousMetrics {
		shutdownAll(previousMetrics)
	}
	// A reconfigure is the operator acting on the problem: let the next mint
	// reach Horizon without waiting.
	p.breaker.reset()

	if l := p.snapshotLogger(); l != nil {
		l.Info(
			"horizon upstreamauthority plugin configured",
			"endpoint", cfg.Endpoint,
			"profile", cfg.Profile,
			"primary_auth", primaryAuthLabel(cfg),
		)
	}

	return &configv1.ConfigureResponse{}, nil
}

// startMetricsListener binds the metrics_addr of next, the metrics server a
// reconfigure is about to swap in. A new address on the port previous
// listens on cannot be bound while previous is open: the same socket spelled
// another way collides everywhere, and on Linux so does another host on that
// port. previous is then released first and, if the new address still cannot
// be bound, bound again on the address it had, so the reconfigure fails with
// the metrics listener still in place.
func (p *Plugin) startMetricsListener(previous, next *metricsServer) error {
	addr := next.configuredAddr
	if addr == "" {
		return nil
	}
	logger := p.snapshotLogger()
	if !previous.holdsPortOf(addr) {
		return next.serve(addr, p.hooks.listen, logger)
	}
	previousAddr := previous.addr()
	shutdownAll(previous)
	err := next.serve(addr, p.hooks.listen, logger)
	if err == nil {
		return nil
	}
	if rerr := previous.serve(previousAddr, p.hooks.listen, logger); rerr != nil {
		logger.Error("metrics listener lost: its address could not be bound again; the next reconfigure binds metrics_addr",
			"addr", previousAddr, "error", rerr)
	}
	return err
}

// Validate parses the HCL configuration without mutating live state and
// returns diagnostics as ValidateResponse notes. Fatal diagnostics also flip
// the Valid flag to false.
func (p *Plugin) Validate(_ context.Context, req *configv1.ValidateRequest) (*configv1.ValidateResponse, error) {
	_, diags := parseConfig(req.GetHclConfiguration(), p.hooks.getEnv)

	notes := make([]string, 0, len(diags))
	valid := true
	for _, d := range diags {
		notes = append(notes, d.String())
		if d.Fatal {
			valid = false
		}
	}

	return &configv1.ValidateResponse{
		Valid: valid,
		Notes: notes,
	}, nil
}

func (p *Plugin) snapshotState() (*Config, Client, string, *metricsServer) {
	p.mtx.RLock()
	defer p.mtx.RUnlock()
	return p.config, p.primary, p.version, p.metrics
}

// PublishJWTKeyAndSubscribe is intentionally not supported; SPIRE JWT signing
// is delegated to a different plugin chain.
func (p *Plugin) PublishJWTKeyAndSubscribe(*upstreamauthorityv1.PublishJWTKeyRequest, upstreamauthorityv1.UpstreamAuthority_PublishJWTKeyAndSubscribeServer) error {
	return status.Error(codes.Unimplemented, "publishing JWT signing keys is not in scope for the horizon plugin")
}

// SubscribeToLocalBundle is intentionally not supported; the plugin does not
// maintain a local trust bundle.
func (p *Plugin) SubscribeToLocalBundle(*upstreamauthorityv1.SubscribeToLocalBundleRequest, upstreamauthorityv1.UpstreamAuthority_SubscribeToLocalBundleServer) error {
	return status.Error(codes.Unimplemented, "the horizon plugin does not maintain a local trust bundle")
}

// snapshotLogger returns the current logger under a read lock so callers do
// not race with SetLogger during startup. A null logger is returned when
// SetLogger has not been called yet so direct callers (tests, fuzzers, future
// embedded uses) cannot panic on a nil logger.
func (p *Plugin) snapshotLogger() hclog.Logger {
	p.mtx.RLock()
	defer p.mtx.RUnlock()
	if p.logger == nil {
		return hclog.NewNullLogger()
	}
	return p.logger
}

// emitWarnings logs each non-fatal diagnostic produced by parseConfig.
func (p *Plugin) emitWarnings(diags []Diagnostic) {
	logger := p.snapshotLogger()
	if logger == nil {
		return
	}
	for _, d := range diags {
		if !d.Fatal {
			logger.Warn("plugin configuration warning", "message", d.Message)
		}
	}
}

func firstFatalErrorString(diags []Diagnostic) string {
	if err := firstFatalError(diags); err != nil {
		return err.Error()
	}
	// parseConfig only returns a nil *Config when at least one fatal
	// diagnostic is present, so this fallback is defensive only.
	return "configuration failed without diagnostics"
}

func primaryAuthLabel(cfg *Config) string {
	switch {
	case cfg.PasswordAuth != nil:
		return "password"
	case cfg.CertAuth != nil:
		return "cert"
	case cfg.ServiceAccountAuth != nil:
		return "service_account"
	default:
		return "none"
	}
}
