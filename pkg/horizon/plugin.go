// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

// Package horizon implements the SPIRE Server UpstreamAuthority plugin that
// delegates X.509 SVID intermediate CA issuance to Evertrust Horizon.
package horizon

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"reflect"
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

	mtx            sync.RWMutex
	logger         hclog.Logger
	version        string
	config         *Config
	primary        Client
	revoke         Client
	previousCertID string
	metrics        *metricsServer

	hooks struct {
		getEnv           func(string) string
		readFile         readFileFunc
		newHorizonClient func(cfg *horizon.Configuration) (Client, error)
	}
}

// Compile-time assertion: Plugin must satisfy pluginsdk.NeedsLogger so that
// SPIRE Server can wire up its logger.
var _ pluginsdk.NeedsLogger = (*Plugin)(nil)

// New returns a Plugin with default hooks wired to the real OS and
// horizon-go/v2 client factory. Tests substitute the hooks directly.
func New() *Plugin {
	p := &Plugin{}
	p.hooks.getEnv = os.Getenv
	p.hooks.readFile = os.ReadFile
	p.hooks.newHorizonClient = newHorizonAPIClient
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
	cfg, diags := parseConfig(req.GetHclConfiguration(), p.hooks.getEnv)
	if cfg == nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid plugin_data: %s", firstFatalErrorString(diags))
	}

	p.emitWarnings(diags)

	metrics, err := newMetricsServer(cfg.MetricsAddr)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "start metrics listener: %v", err)
	}

	primaryHC, err := buildPrimaryAuth(cfg, p.hooks.readFile)
	if err != nil {
		shutdownAll(metrics, nil)
		return nil, status.Errorf(codes.InvalidArgument, "build primary auth: %v", err)
	}
	primaryClient, err := p.buildClientWithObservability(primaryHC, cfg, metrics)
	if err != nil {
		shutdownAll(metrics, nil)
		return nil, status.Errorf(codes.Internal, "build primary horizon client: %v", err)
	}

	revokeHC, err := buildRevocationAuth(cfg, p.hooks.readFile)
	if err != nil {
		shutdownAll(metrics, nil)
		return nil, status.Errorf(codes.InvalidArgument, "build revocation auth: %v", err)
	}
	revokeClient := primaryClient
	if revokeHC != nil {
		revokeClient, err = p.buildClientWithObservability(revokeHC, cfg, metrics)
		if err != nil {
			shutdownAll(metrics, nil)
			return nil, status.Errorf(codes.Internal, "build revocation horizon client: %v", err)
		}
	}

	p.mtx.Lock()
	previousMetrics := p.metrics
	// Reset previousCertID on every Configure so a stale ID accumulated while
	// revoke-on-rotate was disabled cannot be revoked the first time the
	// feature is enabled.
	p.previousCertID = ""
	p.config = cfg
	p.primary = primaryClient
	p.revoke = revokeClient
	p.metrics = metrics
	p.mtx.Unlock()

	// Stop the previous metrics listener (if any) outside the lock so
	// shutdown does not hold the plugin mutex.
	shutdownAll(previousMetrics, nil)

	if l := p.snapshotLogger(); l != nil {
		l.Info(
			"horizon upstreamauthority plugin configured",
			"endpoint", cfg.Endpoint,
			"profile", cfg.Profile,
			"primary_auth", primaryAuthLabel(cfg),
			"revoke_previous_on_rotate", cfg.RevokePreviousOnRotate,
			"revocation_auth_mode", cfg.RevocationAuthMode,
		)
	}

	return &configv1.ConfigureResponse{}, nil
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

// MintX509CAAndSubscribe issues a fresh X.509 intermediate CA for SPIRE by
// submitting the supplied CSR to Horizon's WebRA enroll workflow. Behaviour:
//
//  1. Validate CSR (parse + signature + optional trust domain allowlist).
//  2. Build the WebRA enroll payload from the validated config.
//  3. Submit through the primary Horizon client.
//  4. Decode the leaf and the trust chain; split into [leaf+intermediates]
//     and [root].
//  5. Send a single MintX509CAResponse on the stream.
//  6. If revoke_previous_on_rotate is enabled and a prior cert ID was
//     recorded, fire a best-effort revoke against it.
//  7. Hold the stream open until SPIRE cancels the request context.
func (p *Plugin) MintX509CAAndSubscribe(req *upstreamauthorityv1.MintX509CARequest, stream upstreamauthorityv1.UpstreamAuthority_MintX509CAAndSubscribeServer) error {
	cfg, primary, revoke, version, metrics := p.snapshotState()
	if cfg == nil || primary == nil {
		return status.Error(codes.FailedPrecondition, "plugin is not configured")
	}

	requestID := newRequestID()
	startedAt := time.Now()
	logger := p.snapshotLogger().Named("MintX509CA").With("request_id", requestID)

	var outcome string
	defer func() {
		metrics.observeMint(outcome, time.Since(startedAt))
	}()

	csr, err := x509.ParseCertificateRequest(req.GetCsr())
	if err != nil {
		outcome = "csr_invalid"
		return status.Errorf(codes.InvalidArgument, "parse CSR: %v", err)
	}
	trustDomain, err := validateCSR(csr, cfg.AllowedTrustDomains)
	if err != nil {
		// Allowlist failure surfaces as PermissionDenied; signature failures
		// and other validation issues surface as InvalidArgument.
		if errors.Is(err, errTrustDomainNotAllowed) {
			outcome = "trust_domain_denied"
			return status.Errorf(codes.PermissionDenied, "%v", err)
		}
		outcome = "csr_invalid"
		return status.Errorf(codes.InvalidArgument, "%v", err)
	}
	logger = logger.With("trust_domain", trustDomain)

	csrPEM := pemFromCSRBytes(req.GetCsr())
	enroll, err := buildEnrollRequest(cfg, csr, csrPEM, version)
	if err != nil {
		outcome = "enroll_build_failed"
		return status.Errorf(codes.InvalidArgument, "build enroll request: %v", err)
	}

	ctx := withRequestID(stream.Context(), requestID)

	result, err := primary.SubmitEnroll(ctx, enroll)
	if err != nil {
		outcome = "horizon_error"
		logger.Error("Horizon enroll submit failed", "error", err)
		return status.Errorf(codes.Internal, "submit enroll: %v", err)
	}

	switch result.Status {
	case "approved", "completed":
		// proceed
	case "pending":
		outcome = "horizon_pending"
		return status.Error(codes.FailedPrecondition,
			"Horizon profile returned status=pending; configure the profile to auto-approve SPIRE enrollment requests")
	case "denied":
		outcome = "horizon_denied"
		return status.Error(codes.PermissionDenied, "Horizon denied the enrollment request")
	default:
		outcome = "horizon_error"
		return status.Errorf(codes.Internal, "Horizon returned unexpected request status %q", result.Status)
	}

	leaf, caChain, root, err := parseChain(result.CertificatePEM, result.ChainPEM)
	if err != nil {
		outcome = "chain_decode_failed"
		return status.Errorf(codes.Internal, "decode chain: %v", err)
	}
	logger.Info(
		"Horizon issued SPIRE intermediate",
		"cert_id", result.CertificateID,
		"leaf_dn", leaf.Subject.String(),
		"chain_len", len(caChain),
	)

	resp := &upstreamauthorityv1.MintX509CAResponse{
		X509CaChain:       toPluginCerts(caChain),
		UpstreamX509Roots: toPluginCerts([]*x509.Certificate{root}),
	}

	// Update previousCertID before stream.Send so a transient send failure
	// does not strand the new certificate's ID outside the revoke ledger.
	p.handleRevokeOnRotate(ctx, cfg, revoke, result.CertificateID, logger)

	if err := stream.Send(resp); err != nil {
		outcome = "stream_send_failed"
		return status.Errorf(codes.Internal, "stream send: %v", err)
	}
	outcome = "success"

	// Hold the stream open until SPIRE cancels. SPIRE expects the
	// MintX509CAAndSubscribe stream to remain open for trust bundle updates;
	// since Horizon does not push events, we wait until the request context
	// is cancelled and return without sending further messages.
	<-ctx.Done()
	return nil
}

// handleRevokeOnRotate fires a best-effort revoke against the previously
// minted certificate ID when the operator opted in. Failure is logged but
// never propagated to SPIRE. The revoke runs against a context detached from
// the SPIRE stream so a SPIRE-side cancel cannot abort the revoke window.
func (p *Plugin) handleRevokeOnRotate(parent context.Context, cfg *Config, revoke Client, newCertID string, logger hclog.Logger) {
	if !cfg.RevokePreviousOnRotate {
		p.setPreviousCertID(newCertID)
		return
	}
	previous := p.swapPreviousCertID(newCertID)
	if previous == "" || revoke == nil {
		return
	}
	// Detach from the stream context: the revoke is best-effort and must not
	// be cancelled by SPIRE tearing the stream down. The configured timeout
	// still bounds the call via the HTTP client.
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	defer cancel()

	err := revoke.SubmitRevoke(ctx, RevokeRequest{
		CertificateID: previous,
		Reason:        cfg.RevocationReason,
	})
	if err != nil {
		if logger != nil {
			logger.Warn("revoke-on-rotate failed; continuing", "previous_cert_id", previous, "error", err)
		}
		return
	}
	if logger != nil {
		logger.Info(
			"revoked previous SPIRE intermediate",
			"previous_cert_id", previous,
			"reason", cfg.RevocationReason,
		)
	}
}

func (p *Plugin) snapshotState() (*Config, Client, Client, string, *metricsServer) {
	p.mtx.RLock()
	defer p.mtx.RUnlock()
	return p.config, p.primary, p.revoke, p.version, p.metrics
}

func (p *Plugin) setPreviousCertID(id string) {
	p.mtx.Lock()
	p.previousCertID = id
	p.mtx.Unlock()
}

func (p *Plugin) swapPreviousCertID(newID string) string {
	p.mtx.Lock()
	defer p.mtx.Unlock()
	prev := p.previousCertID
	p.previousCertID = newID
	return prev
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

// buildClientWithObservability composes the test-friendly hook
// (newHorizonClient) with the production observability layer. When the hook
// is the default (newHorizonAPIClient), it is upgraded to the
// retry-and-metrics-aware constructor so the production HTTP path observes
// retries and Prometheus counters. Tests that substitute hooks.newHorizonClient
// retain full control and observe nothing.
func (p *Plugin) buildClientWithObservability(hcfg *horizon.Configuration, cfg *Config, metrics *metricsServer) (Client, error) {
	hookFn := p.hooks.newHorizonClient
	// Address comparison: when the hook still points at the default factory,
	// upgrade it to the observability-aware variant.
	defaultPtr := reflect.ValueOf(newHorizonAPIClient).Pointer()
	hookPtr := reflect.ValueOf(hookFn).Pointer()
	if hookPtr == defaultPtr {
		return newHorizonAPIClientWithObservability(hcfg, defaultRetryPolicy(cfg), metrics)
	}
	return hookFn(hcfg)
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
	default:
		return "none"
	}
}
