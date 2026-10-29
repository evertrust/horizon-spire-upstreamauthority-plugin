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
	"strings"

	horizon "github.com/evertrust/horizon-go/v2"
)

// readFileFunc abstracts os.ReadFile so tests can inject in-memory bytes.
type readFileFunc func(string) ([]byte, error)

// Headers of a Horizon JWKS service account (Horizon 2.10 and later). The
// token goes in X-API-TOKEN rather than "Authorization: Bearer": Horizon
// applies its CSRF check to any non-GET request that carries an Authorization
// header, and an enrollment is a POST.
const (
	serviceAccountHeader      = "X-API-SVA"
	serviceAccountTokenHeader = "X-API-TOKEN" // #nosec G101 -- header name, not a credential
)

// serviceAccountAuth presents a Horizon service account and the JWT an
// identity provider issued for it. Horizon verifies the JWT against the JWKS
// configured on the account and opens no session, so the token goes on every
// request. The file is read on every request: a token rotated in place, such
// as a Kubernetes projected service-account token, is picked up without
// reconfiguring the plugin.
type serviceAccountAuth struct {
	name      string
	tokenPath string
	readFile  readFileFunc
}

// token returns the current JWT from tokenPath without surrounding
// whitespace. Errors name the path, never the token. The read error is
// formatted, not wrapped: os.ReadFile's error unwraps to a syscall.Errno,
// which satisfies net.Error, and shouldRetry would retry a missing file.
func (s *serviceAccountAuth) token() (string, error) {
	b, err := s.readFile(s.tokenPath)
	if err != nil {
		return "", fmt.Errorf("read service account token: %v", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", fmt.Errorf("service account token file %q is empty", s.tokenPath)
	}
	// A compact JWT never contains whitespace or control characters. Refusing
	// them here gives a clear error instead of the transport rejecting the
	// header value.
	if strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return "", fmt.Errorf("service account token file %q does not hold a single compact JWT", s.tokenPath)
	}
	return token, nil
}

// buildPrimaryAuth produces a horizon-go *Configuration carrying the issuance
// identity, plus the service-account token source when service_account_auth
// is set (nil otherwise). Exactly one of cfg.PasswordAuth, cfg.CertAuth or
// cfg.ServiceAccountAuth must be non-nil; parseConfig enforces this invariant
// before this function is called.
func buildPrimaryAuth(cfg *Config, readFile readFileFunc) (*horizon.Configuration, *serviceAccountAuth, error) {
	hcfg, err := newHorizonConfiguration(cfg, readFile)
	if err != nil {
		return nil, nil, err
	}

	switch {
	case cfg.PasswordAuth != nil:
		hcfg.SetPasswordAuth(cfg.PasswordAuth.APIID, cfg.PasswordAuth.APIKey)
	case cfg.CertAuth != nil:
		tlsCert, err := loadKeyPair(cfg.CertAuth.ClientCertPath, cfg.CertAuth.ClientKeyPath, readFile)
		if err != nil {
			return nil, nil, fmt.Errorf("cert_auth: %w", err)
		}
		hcfg.SetCertAuth(tlsCert)
	case cfg.ServiceAccountAuth != nil:
		sa := &serviceAccountAuth{
			name:      cfg.ServiceAccountAuth.Name,
			tokenPath: cfg.ServiceAccountAuth.TokenPath,
			readFile:  readFile,
		}
		// Read once so a missing or malformed token fails Configure rather
		// than the first mint.
		if _, err := sa.token(); err != nil {
			return nil, nil, fmt.Errorf("service_account_auth: %w", err)
		}
		return hcfg, sa, nil
	default:
		// parseConfig already rejects this; defense in depth.
		return nil, nil, errors.New("none of password_auth, cert_auth or service_account_auth is set")
	}

	return hcfg, nil, nil
}

// newHorizonConfiguration creates a base horizon-go Configuration and applies
// the transport-level settings (timeout, TLS, proxy) used for every Horizon
// call. All TLS attributes are written directly on the local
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
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- explicit operator opt-in, also surfaced via Validate diagnostics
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
