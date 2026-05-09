// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	horizon "github.com/evertrust/horizon-go/v2"
)

// readFileFunc abstracts os.ReadFile so tests can inject in-memory bytes.
type readFileFunc func(string) ([]byte, error)

// buildPrimaryAuth produces a horizon-go *Configuration carrying the issuance
// identity. Exactly one of cfg.PasswordAuth or cfg.CertAuth must be non-nil;
// parseConfig enforces this invariant before this function is called.
func buildPrimaryAuth(cfg *Config, readFile readFileFunc) (*horizon.Configuration, error) {
	hcfg, err := newHorizonConfiguration(cfg, readFile)
	if err != nil {
		return nil, err
	}

	switch {
	case cfg.PasswordAuth != nil:
		hcfg.SetPasswordAuth(cfg.PasswordAuth.APIID, cfg.PasswordAuth.APIKey)
	case cfg.CertAuth != nil:
		tlsCert, err := loadKeyPair(cfg.CertAuth.ClientCertPath, cfg.CertAuth.ClientKeyPath, readFile)
		if err != nil {
			return nil, fmt.Errorf("primary cert_auth: %w", err)
		}
		hcfg.SetCertAuth(tlsCert)
	default:
		// parseConfig already rejects this; defense in depth.
		return nil, errors.New("primary auth: neither password_auth nor cert_auth is set")
	}

	return hcfg, nil
}

// buildRevocationAuth produces a horizon-go *Configuration for the revocation
// channel. When revocation_auth_mode is "primary" this returns nil to signal
// that the caller should reuse the primary configuration; in jwt_pop mode it
// returns a separate configuration carrying the JWT-PoP credentials.
//
// The actual JWT-PoP HTTP signing wrapper is wired by the issue that lights
// up revocation; the loaded certificate is attached to the returned
// configuration so the signer can read it from a single place.
func buildRevocationAuth(cfg *Config, readFile readFileFunc) (*horizon.Configuration, error) {
	if !cfg.RevokePreviousOnRotate {
		return nil, nil
	}
	if cfg.RevocationAuthMode == revocationAuthModePrimary {
		return nil, nil
	}
	if cfg.RevocationAuthMode != revocationAuthModeJwtPop {
		return nil, fmt.Errorf("unsupported revocation_auth_mode %q", cfg.RevocationAuthMode)
	}
	if cfg.RevocationJwtAuth == nil {
		return nil, errors.New("revocation_jwt_auth is required for jwt_pop mode")
	}

	tlsCert, err := loadKeyPair(cfg.RevocationJwtAuth.ClientCertPath, cfg.RevocationJwtAuth.ClientKeyPath, readFile)
	if err != nil {
		return nil, fmt.Errorf("revocation_jwt_auth: %w", err)
	}

	hcfg, err := newHorizonConfiguration(cfg, readFile)
	if err != nil {
		return nil, err
	}
	// Attach the loaded JWT-PoP cert so the revocation HTTP signer added in a
	// follow-up issue can pick it up from the configuration; without this the
	// loaded credential would be silently discarded. SetCertAuth writes the
	// certificate slice on the same *tls.Config that backs the transport this
	// function installed in newHorizonConfiguration.
	hcfg.SetCertAuth(tlsCert)
	return hcfg, nil
}

// newHorizonConfiguration creates a base horizon-go Configuration and applies
// the transport-level settings (timeout, TLS, proxy) shared across primary and
// revocation channels. All TLS attributes are written directly on the local
// *tls.Config before it is installed on the transport, so callers do not
// depend on horizon-go.GetTlsConfig() returning the same pointer.
//
// parseConfig is the only valid producer of *Config: callers must not invoke
// this function with an unvalidated configuration. The url.Parse fallback
// below is defensive only.
func newHorizonConfiguration(cfg *Config, readFile readFileFunc) (*horizon.Configuration, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}

	// Pin ServerName explicitly from the configured endpoint so TLS
	// verification uses the operator-declared host rather than relying on
	// per-request URL extraction; this makes hostname mismatches surface as a
	// clear error. parseConfig has already validated cfg.Endpoint so the parse
	// must succeed; the guarded fallback is defensive only.
	if u, err := url.Parse(cfg.Endpoint); err == nil && u.Hostname() != "" {
		tlsCfg.ServerName = u.Hostname()
	}

	if cfg.CABundlePath != "" {
		bundle, err := readFile(cfg.CABundlePath)
		if err != nil {
			return nil, fmt.Errorf("read ca_bundle_path: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(bundle) {
			return nil, fmt.Errorf("ca_bundle_path %q contains no PEM certificates", cfg.CABundlePath)
		}
		tlsCfg.RootCAs = pool
	}

	if cfg.AllowInsecureEndpoint {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // explicit operator opt-in, also surfaced via Validate diagnostics
	}

	transport := &http.Transport{TLSClientConfig: tlsCfg}
	if cfg.ProxyURL != "" {
		// parseConfig has already validated the URL (scheme, host); ignoring
		// the error here would be safe but the second parse is wasteful, so
		// reuse the previously validated string with url.Parse and propagate
		// any unexpected error as an internal failure.
		u, err := url.Parse(cfg.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("internal: proxy_url failed second parse after validation: %w", err)
		}
		transport.Proxy = http.ProxyURL(u)
	}

	hcfg := horizon.NewConfiguration()
	// horizon.NewConfiguration defaults HTTPClient to http.DefaultClient, which
	// would alias transport state across plugin instances and cause data races
	// in concurrent tests. Give each configuration its own client and transport
	// and bound the configured request timeout.
	hcfg.HTTPClient = &http.Client{
		Transport: transport,
		Timeout:   cfg.Timeout,
	}
	hcfg.Servers = horizon.ServerConfigurations{
		horizon.ServerConfiguration{URL: cfg.Endpoint},
	}

	return hcfg, nil
}

// loadKeyPair reads a PEM-encoded certificate and key from disk and parses
// them into a tls.Certificate.
func loadKeyPair(certPath, keyPath string, readFile readFileFunc) (tls.Certificate, error) {
	if certPath == "" || keyPath == "" {
		return tls.Certificate{}, errors.New("client_cert_path and client_key_path are both required")
	}
	certBytes, err := readFile(certPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read client cert %q: %w", certPath, err)
	}
	keyBytes, err := readFile(keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read client key %q: %w", keyPath, err)
	}
	pair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse client key pair: %w", err)
	}
	return pair, nil
}
