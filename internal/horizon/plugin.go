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

	// Everything that can fail is built before the running state is touched,
	// so a failed reconfigure leaves the plugin exactly as it was: same
	// configuration, same Horizon client, same metrics listener.
	primaryHC, serviceAccount, err := buildPrimaryAuth(cfg, p.hooks.readFile)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "build primary auth: %v", err)
	}

	// The metrics server is kept when metrics_addr does not change (the
	// common reconfigure, rotating credentials): no rebind, and the series
	// carry on. Otherwise a new one is started now and the old one is shut
	// down only after the swap.
	p.mtx.RLock()
	previousMetrics := p.metrics
	p.mtx.RUnlock()
	metrics := previousMetrics
	if previousMetrics == nil || previousMetrics.configuredAddr != cfg.MetricsAddr {
		metrics, err = newMetricsServer(cfg.MetricsAddr, p.snapshotLogger())
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "start metrics listener: %v", err)
		}
	}

	retry := defaultRetryPolicy(cfg)
	primaryClient, err := p.hooks.newHorizonClient(primaryHC, serviceAccount, retry, metrics)
	if err != nil {
		if metrics != previousMetrics {
			shutdownAll(metrics)
		}
		return nil, status.Errorf(codes.Internal, "build primary horizon client: %v", err)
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
//  6. Hold the stream open until SPIRE cancels the request context.
func (p *Plugin) MintX509CAAndSubscribe(req *upstreamauthorityv1.MintX509CARequest, stream upstreamauthorityv1.UpstreamAuthority_MintX509CAAndSubscribeServer) error {
	cfg, primary, version, metrics := p.snapshotState()
	if cfg == nil || primary == nil {
		return status.Error(codes.FailedPrecondition, "plugin is not configured")
	}

	requestID := newRequestID()
	startedAt := time.Now()
	logger := p.snapshotLogger().Named("MintX509CA").With("request_id", requestID)

	// The mint is recorded once: on return for a failure, and as soon as the
	// response is sent for a success, since the stream then stays open for
	// a whole CA rotation and that wait is not part of the mint.
	var outcome string
	recorded := false
	record := func() {
		if !recorded {
			recorded = true
			metrics.observeMint(outcome, time.Since(startedAt))
		}
	}
	defer record()

	csr, trustDomain, outcome, err := checkMintCSR(req.GetCsr(), cfg.AllowedTrustDomains)
	if err != nil {
		return err
	}
	logger = logger.With("trust_domain", trustDomain)

	if ok, retryAt, cause := p.breaker.admit(); !ok {
		outcome = "circuit_open"
		return status.Errorf(codes.Unavailable,
			"not submitting to Horizon before %s: the last mint failed after Horizon acted on its request (%s); fix the cause, then restart SPIRE Server or reconfigure the plugin to try again now",
			retryAt.UTC().Format(time.RFC3339), cause)
	}

	ctx := withRequestID(stream.Context(), requestID)
	result, outcome, err := enrollWithHorizon(ctx, primary, cfg, csr, req.GetCsr(), version, logger)
	if err != nil {
		p.recordMintFailure(outcome, "", logger)
		return err
	}

	resp, outcome, err := mintResponse(result, csr, logger)
	if err != nil {
		p.recordMintFailure(outcome, result.CertificateID, logger)
		return err
	}
	p.breaker.succeeded()

	if err := stream.Send(resp); err != nil {
		outcome = "stream_send_failed"
		return status.Errorf(codes.Internal, "stream send: %v", err)
	}
	outcome = "success"
	record()

	// Hold the stream open until SPIRE cancels. SPIRE expects the
	// MintX509CAAndSubscribe stream to remain open for trust bundle updates;
	// since Horizon does not push events, we wait until the request context
	// is cancelled and return without sending further messages.
	<-ctx.Done()
	return nil
}

// checkMintCSR is mint step 1: parse the CSR SPIRE sent and check its
// signature and the trust-domain allowlist. On failure it returns the metrics
// outcome and the gRPC status to send back.
func checkMintCSR(der []byte, allowedTrustDomains []string) (*x509.CertificateRequest, string, string, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, "", "csr_invalid", status.Errorf(codes.InvalidArgument, "parse CSR: %v", err)
	}
	trustDomain, err := validateCSR(csr, allowedTrustDomains)
	if err != nil {
		// Allowlist failure surfaces as PermissionDenied; signature failures
		// and other validation issues surface as InvalidArgument.
		if errors.Is(err, errTrustDomainNotAllowed) {
			return nil, "", "trust_domain_denied", status.Errorf(codes.PermissionDenied, "%v", err)
		}
		return nil, "", "csr_invalid", status.Errorf(codes.InvalidArgument, "%v", err)
	}
	return csr, trustDomain, "", nil
}

// enrollWithHorizon is mint steps 2 and 3: build the WebRA enroll request,
// submit it, and accept only an approved or completed request. On failure it
// returns the metrics outcome and the gRPC status to send back.
func enrollWithHorizon(ctx context.Context, primary Client, cfg *Config, csr *x509.CertificateRequest, csrDER []byte, version string, logger hclog.Logger) (*EnrollResult, string, error) {
	enroll, err := buildEnrollRequest(cfg, csr, pemFromCSRBytes(csrDER), version)
	if err != nil {
		return nil, "enroll_build_failed", status.Errorf(codes.InvalidArgument, "build enroll request: %v", err)
	}

	result, err := primary.SubmitEnroll(ctx, enroll)
	if err != nil {
		logger.Error("Horizon enroll submit failed", "error", err)
		// SubmitEnroll already prefixes its error with "submit enroll:";
		// re-wrapping here would produce "submit enroll: submit enroll: ..."
		// in SPIRE Server logs.
		return nil, submitFailureOutcome(err), status.Errorf(codes.Internal, "%v", err)
	}
	if result.Lenient {
		logger.Warn("Horizon response did not match the horizon-go model; read only the fields the plugin needs",
			"cert_id", result.CertificateID, "status", result.Status)
	}

	switch result.Status {
	case "approved", "completed":
		return result, "", nil
	case "pending":
		return nil, "horizon_pending", status.Error(codes.FailedPrecondition,
			"Horizon profile returned status=pending; configure the profile to auto-approve SPIRE enrollment requests")
	case "denied":
		return nil, "horizon_denied", status.Error(codes.PermissionDenied, "Horizon denied the enrollment request")
	default:
		return nil, "horizon_error", status.Errorf(codes.Internal, "Horizon returned unexpected request status %q", sanitizeField(result.Status))
	}
}

// mintResponse is mint step 4: check what Horizon issued and split it into
// SPIRE's CA chain and upstream root. On failure it returns the metrics
// outcome and the gRPC status to send back.
func mintResponse(result *EnrollResult, csr *x509.CertificateRequest, logger hclog.Logger) (*upstreamauthorityv1.MintX509CAResponse, string, error) {
	leaf, caChain, root, err := parseChain(result.CertificatePEM, result.ChainPEM, csr.PublicKey)
	if err != nil {
		// Horizon has issued by now, and the plugin holds no revoke
		// permission: name the certificate so the operator can find it.
		logger.Error("Horizon issued a certificate SPIRE cannot use; it stays in Horizon",
			"cert_id", result.CertificateID, "error", err)
		if isChainRejection(err) {
			return nil, "chain_rejected", status.Errorf(codes.Internal, "verify Horizon chain: %v", err)
		}
		return nil, "chain_decode_failed", status.Errorf(codes.Internal, "decode chain: %v", err)
	}
	logger.Info(
		"Horizon issued SPIRE intermediate",
		"cert_id", result.CertificateID,
		"leaf_dn", leaf.Subject.String(),
		"chain_len", len(caChain),
	)
	return &upstreamauthorityv1.MintX509CAResponse{
		X509CaChain:       toPluginCerts(caChain),
		UpstreamX509Roots: toPluginCerts([]*x509.Certificate{root}),
	}, "", nil
}

// recordMintFailure opens the mint breaker when Horizon acted on the request
// that failed, so SPIRE's 10-second retries stop creating certificates or
// requests in Horizon.
func (p *Plugin) recordMintFailure(outcome, certID string, logger hclog.Logger) {
	if !breakerOutcomes[outcome] {
		return
	}
	cause := outcome
	if certID != "" {
		cause += ", certificate " + certID
	}
	p.breaker.failedAfterHorizonActed(cause)
	_, retryAt, _ := p.breaker.admit()
	logger.Error("Mint failed after Horizon acted on the request; not submitting again until the wait is over",
		"outcome", outcome, "cert_id", certID, "retry_at", retryAt.UTC().Format(time.RFC3339))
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
