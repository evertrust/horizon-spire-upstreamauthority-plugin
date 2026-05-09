// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

// Package horizon implements the SPIRE Server UpstreamAuthority plugin that
// delegates X.509 SVID intermediate CA issuance to Evertrust Horizon.
package horizon

import (
	"context"
	"os"
	"sync"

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
	revoke  Client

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

	primaryHC, err := buildPrimaryAuth(cfg, p.hooks.readFile)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "build primary auth: %v", err)
	}
	primaryClient, err := p.hooks.newHorizonClient(primaryHC)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "build primary horizon client: %v", err)
	}

	revokeHC, err := buildRevocationAuth(cfg, p.hooks.readFile)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "build revocation auth: %v", err)
	}
	revokeClient := primaryClient
	if revokeHC != nil {
		revokeClient, err = p.hooks.newHorizonClient(revokeHC)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "build revocation horizon client: %v", err)
		}
	}

	p.mtx.Lock()
	p.config = cfg
	p.primary = primaryClient
	p.revoke = revokeClient
	p.mtx.Unlock()

	if l := p.snapshotLogger(); l != nil {
		l.Info("horizon upstreamauthority plugin configured",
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

// MintX509CAAndSubscribe is implemented in a subsequent issue. Until then, the
// stream returns FailedPrecondition so SPIRE surfaces a clear error.
func (p *Plugin) MintX509CAAndSubscribe(_ *upstreamauthorityv1.MintX509CARequest, _ upstreamauthorityv1.UpstreamAuthority_MintX509CAAndSubscribeServer) error {
	return status.Error(codes.Unimplemented, "MintX509CAAndSubscribe is not yet implemented in this build")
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
// not race with SetLogger during startup.
func (p *Plugin) snapshotLogger() hclog.Logger {
	p.mtx.RLock()
	defer p.mtx.RUnlock()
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
