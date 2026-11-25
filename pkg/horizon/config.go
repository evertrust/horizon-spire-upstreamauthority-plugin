// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/hcl"
)

const (
	// PluginName is the name SPIRE Server uses to refer to this plugin.
	PluginName = "horizon"

	defaultTimeout      = 30 * time.Second
	defaultMaxRetries   = 3
	defaultRetryBackoff = time.Second

	dnStrategyCN  = "cn"
	dnStrategyDNS = "dns"
	dnStrategyURI = "uri"
	dnStrategyIP  = "ip"
)

// rawConfig mirrors the HCL plugin_data block. Fields are decoded from HCL
// before being normalised into a Config.
type rawConfig struct {
	Endpoint              string                 `hcl:"endpoint"`
	AllowInsecureEndpoint bool                   `hcl:"allow_insecure_endpoint"`
	PasswordAuth          *rawPasswordAuth       `hcl:"password_auth"`
	CertAuth              *rawCertAuth           `hcl:"cert_auth"`
	ServiceAccountAuth    *rawServiceAccountAuth `hcl:"service_account_auth"`
	CABundlePath          string                 `hcl:"ca_bundle_path"`
	ProxyURL              string                 `hcl:"proxy_url"`
	Profile               string                 `hcl:"profile"`
	Owner                 string                 `hcl:"owner"`
	Team                  string                 `hcl:"team"`
	ContactEmail          string                 `hcl:"contact_email"`
	DNStrategy            string                 `hcl:"dn_strategy"`
	DNTemplate            string                 `hcl:"dn_template"`
	Labels                map[string]string      `hcl:"labels"`
	AllowedTrustDomains   []string               `hcl:"allowed_trust_domains"`
	Timeout               string                 `hcl:"timeout"`
	MaxRetries            *int                   `hcl:"max_retries"`
	RetryBackoff          string                 `hcl:"retry_backoff"`
	MetricsAddr           string                 `hcl:"metrics_addr"`
}

type rawPasswordAuth struct {
	APIID  string `hcl:"api_id"`
	APIKey string `hcl:"api_key"`
}

type rawCertAuth struct {
	ClientCertPath string `hcl:"client_cert_path"`
	ClientKeyPath  string `hcl:"client_key_path"`
}

type rawServiceAccountAuth struct {
	Name      string `hcl:"name"`
	TokenPath string `hcl:"token_path"`
}

// PasswordAuthConfig carries primary identity credentials for header-based auth.
type PasswordAuthConfig struct {
	APIID  string
	APIKey string
}

// CertAuthConfig carries primary identity credentials for mTLS auth. Paths
// only; inline PEM is intentionally not accepted.
type CertAuthConfig struct {
	ClientCertPath string
	ClientKeyPath  string
}

// ServiceAccountAuthConfig carries primary identity credentials for a Horizon
// JWKS service account: the account name and the path of the JWT an identity
// provider issued for it. Path only: the plugin re-reads the file on every
// request and never renews the token itself, so a literal token would expire.
type ServiceAccountAuthConfig struct {
	Name      string
	TokenPath string
}

// Config is the validated, normalised plugin configuration produced from the
// HCL plugin_data block plus environment overrides.
type Config struct {
	Endpoint              string
	AllowInsecureEndpoint bool

	PasswordAuth       *PasswordAuthConfig
	CertAuth           *CertAuthConfig
	ServiceAccountAuth *ServiceAccountAuthConfig

	CABundlePath string
	ProxyURL     string

	Profile      string
	Owner        string
	Team         string
	ContactEmail string

	DNStrategy string
	DNTemplate string

	Labels              map[string]string
	AllowedTrustDomains []string

	Timeout      time.Duration
	MaxRetries   int
	RetryBackoff time.Duration

	// MetricsAddr is the optional listen address (host:port) for the
	// Prometheus exposition endpoint. When empty the plugin does not start
	// a metrics listener.
	MetricsAddr string
}

// Diagnostic is a single issue surfaced by Validate. Fatal diagnostics block
// Configure; non-fatal ones surface as warnings.
type Diagnostic struct {
	Message string
	Fatal   bool
}

// String renders the diagnostic suitable for inclusion in ValidateResponse.Notes.
func (d Diagnostic) String() string {
	if d.Fatal {
		return "error: " + d.Message
	}
	return "warning: " + d.Message
}

// parseConfig decodes raw HCL plus the env lookup function into a validated
// *Config and a slice of diagnostics. When any fatal diagnostic is present the
// returned *Config is nil.
func parseConfig(hclText string, getEnv func(string) string) (*Config, []Diagnostic) {
	var diags []Diagnostic
	addFatal := func(format string, args ...any) {
		diags = append(diags, Diagnostic{Message: fmt.Sprintf(format, args...), Fatal: true})
	}
	addWarn := func(format string, args ...any) {
		diags = append(diags, Diagnostic{Message: fmt.Sprintf(format, args...), Fatal: false})
	}

	if getEnv == nil {
		getEnv = func(string) string { return "" }
	}

	raw := &rawConfig{}
	if err := hcl.Decode(raw, hclText); err != nil {
		// Avoid echoing the offending HCL fragment from err.Error(): a
		// mistyped block could surface a credential value into the gRPC
		// status text. Only the type of failure is reported here.
		_ = err
		addFatal("failed to decode plugin_data HCL block")
		return nil, diags
	}

	cfg := &Config{
		Endpoint:              raw.Endpoint,
		AllowInsecureEndpoint: raw.AllowInsecureEndpoint,
		CABundlePath:          firstNonEmpty(raw.CABundlePath, getEnv("HORIZON_CA_BUNDLE_PATH")),
		ProxyURL:              raw.ProxyURL,
		Profile:               raw.Profile,
		Owner:                 raw.Owner,
		Team:                  raw.Team,
		ContactEmail:          raw.ContactEmail,
		DNStrategy:            strings.TrimSpace(raw.DNStrategy),
		DNTemplate:            raw.DNTemplate,
		Labels:                raw.Labels,
		AllowedTrustDomains:   raw.AllowedTrustDomains,
		MetricsAddr:           strings.TrimSpace(raw.MetricsAddr),
	}

	// endpoint
	if cfg.Endpoint == "" {
		addFatal("endpoint is required")
	} else {
		u, err := url.Parse(cfg.Endpoint)
		switch {
		case err != nil:
			addFatal("endpoint is not a valid URL: %v", err)
		case u.Host == "":
			addFatal("endpoint must include a host")
		case u.User != nil:
			addFatal("endpoint must not embed userinfo (use password_auth instead)")
		case u.Scheme != "https" && !cfg.AllowInsecureEndpoint:
			addFatal("endpoint must use https (or set allow_insecure_endpoint = true)")
		case u.Scheme != "https" && cfg.AllowInsecureEndpoint:
			addWarn("endpoint scheme is %q; TLS verification disabled by allow_insecure_endpoint", u.Scheme)
		}
	}

	// allow_insecure_endpoint always warrants a warning, regardless of endpoint
	// scheme. With an https endpoint the flag still flips InsecureSkipVerify on
	// the HTTP transport, so operators must see the diagnostic.
	if cfg.AllowInsecureEndpoint {
		addWarn("allow_insecure_endpoint = true: TLS certificate verification is disabled for all Horizon traffic")
	}

	// primary auth: exactly one of password_auth, cert_auth or
	// service_account_auth
	authBlocks := 0
	for _, set := range []bool{raw.PasswordAuth != nil, raw.CertAuth != nil, raw.ServiceAccountAuth != nil} {
		if set {
			authBlocks++
		}
	}
	switch {
	case authBlocks > 1:
		addFatal("password_auth, cert_auth and service_account_auth are mutually exclusive")
	case raw.PasswordAuth != nil:
		cfg.PasswordAuth = &PasswordAuthConfig{
			APIID:  firstNonEmpty(raw.PasswordAuth.APIID, getEnv("HORIZON_API_ID")),
			APIKey: firstNonEmpty(raw.PasswordAuth.APIKey, getEnv("HORIZON_API_KEY")),
		}
		if cfg.PasswordAuth.APIID == "" {
			addFatal("password_auth.api_id (or HORIZON_API_ID) is required")
		}
		if cfg.PasswordAuth.APIKey == "" {
			addFatal("password_auth.api_key (or HORIZON_API_KEY) is required")
		}
	case raw.CertAuth != nil:
		cfg.CertAuth = &CertAuthConfig{
			ClientCertPath: firstNonEmpty(raw.CertAuth.ClientCertPath, getEnv("HORIZON_CLIENT_CERT_PATH")),
			ClientKeyPath:  firstNonEmpty(raw.CertAuth.ClientKeyPath, getEnv("HORIZON_CLIENT_KEY_PATH")),
		}
		if cfg.CertAuth.ClientCertPath == "" {
			addFatal("cert_auth.client_cert_path (or HORIZON_CLIENT_CERT_PATH) is required")
		}
		if cfg.CertAuth.ClientKeyPath == "" {
			addFatal("cert_auth.client_key_path (or HORIZON_CLIENT_KEY_PATH) is required")
		}
	case raw.ServiceAccountAuth != nil:
		cfg.ServiceAccountAuth = &ServiceAccountAuthConfig{
			Name:      firstNonEmpty(raw.ServiceAccountAuth.Name, getEnv("HORIZON_SERVICE_ACCOUNT")),
			TokenPath: firstNonEmpty(raw.ServiceAccountAuth.TokenPath, getEnv("HORIZON_SERVICE_ACCOUNT_TOKEN_PATH")),
		}
		if cfg.ServiceAccountAuth.Name == "" {
			addFatal("service_account_auth.name (or HORIZON_SERVICE_ACCOUNT) is required")
		}
		if cfg.ServiceAccountAuth.TokenPath == "" {
			addFatal("service_account_auth.token_path (or HORIZON_SERVICE_ACCOUNT_TOKEN_PATH) is required")
		}
	default:
		addFatal("one of password_auth, cert_auth or service_account_auth is required")
	}

	// profile
	if cfg.Profile == "" {
		addFatal("profile is required")
	}

	// dn_strategy
	if cfg.DNStrategy == "" {
		cfg.DNStrategy = dnStrategyURI
	}
	if cfg.DNTemplate != "" && !isStandardDNStrategy(cfg.DNStrategy) {
		// custom literal in dn_strategy combined with dn_template is ambiguous
		addFatal("dn_strategy %q cannot be combined with a non-empty dn_template", cfg.DNStrategy)
	}
	if cfg.DNTemplate != "" {
		// Parsed again at each mint; parsing here fails Configure instead.
		if _, err := parseDNTemplate(cfg.DNTemplate); err != nil {
			addFatal("%v", err)
		}
	}

	// timeouts and retries
	if raw.Timeout == "" {
		cfg.Timeout = defaultTimeout
	} else {
		d, err := time.ParseDuration(raw.Timeout)
		if err != nil {
			addFatal("timeout is not a valid duration: %v", err)
		} else if d <= 0 {
			addFatal("timeout must be positive")
		} else {
			cfg.Timeout = d
		}
	}

	if raw.MaxRetries == nil {
		cfg.MaxRetries = defaultMaxRetries
	} else if *raw.MaxRetries < 0 {
		addFatal("max_retries must be >= 0")
	} else {
		cfg.MaxRetries = *raw.MaxRetries
	}

	if raw.RetryBackoff == "" {
		cfg.RetryBackoff = defaultRetryBackoff
	} else {
		d, err := time.ParseDuration(raw.RetryBackoff)
		if err != nil {
			addFatal("retry_backoff is not a valid duration: %v", err)
		} else if d <= 0 {
			addFatal("retry_backoff must be positive")
		} else if d > maxRetryDelay {
			addFatal("retry_backoff must not exceed %s", maxRetryDelay)
		} else {
			cfg.RetryBackoff = d
		}
	}

	// proxy URL
	if cfg.ProxyURL != "" {
		u, err := url.Parse(cfg.ProxyURL)
		switch {
		case err != nil:
			addFatal("proxy_url is not a valid URL: %v", err)
		case u.Scheme != "http" && u.Scheme != "https":
			addFatal("proxy_url must use http or https scheme (got %q)", u.Scheme)
		case u.Host == "":
			addFatal("proxy_url must include a host")
		}
	}

	// metrics_addr: optional listen address; we only sanity-check that the
	// host:port form is parseable. The listener itself is created on Configure.
	if cfg.MetricsAddr != "" {
		if !looksLikeListenAddr(cfg.MetricsAddr) {
			addFatal("metrics_addr %q is not a valid host:port listen address", cfg.MetricsAddr)
		}
	}

	if hasFatal(diags) {
		return nil, diags
	}
	return cfg, diags
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// isStandardDNStrategy matches case-insensitively, as pickDNValue does.
func isStandardDNStrategy(s string) bool {
	switch strings.ToLower(s) {
	case dnStrategyCN, dnStrategyDNS, dnStrategyURI, dnStrategyIP:
		return true
	}
	return false
}

func hasFatal(diags []Diagnostic) bool {
	for _, d := range diags {
		if d.Fatal {
			return true
		}
	}
	return false
}

// looksLikeListenAddr returns true when the address has a parseable host:port
// pair with a numeric port. The host may be empty (binds all interfaces).
func looksLikeListenAddr(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return false
	}
	return true
}

// firstFatalError returns the first fatal diagnostic from the slice as an error,
// or nil when no fatal diagnostic is present.
func firstFatalError(diags []Diagnostic) error {
	for _, d := range diags {
		if d.Fatal {
			return errors.New(d.Message)
		}
	}
	return nil
}
