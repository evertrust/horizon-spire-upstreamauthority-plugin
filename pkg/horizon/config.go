// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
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

// diagnostics accumulates Configure and Validate findings in the order they
// are found.
type diagnostics []Diagnostic

func (d *diagnostics) fatal(format string, args ...any) {
	*d = append(*d, Diagnostic{Message: fmt.Sprintf(format, args...), Fatal: true})
}

func (d *diagnostics) warn(format string, args ...any) {
	*d = append(*d, Diagnostic{Message: fmt.Sprintf(format, args...), Fatal: false})
}

// parseConfig decodes raw HCL plus the env lookup function into a validated
// *Config and a slice of diagnostics. When any fatal diagnostic is present the
// returned *Config is nil.
func parseConfig(hclText string, getEnv func(string) string) (*Config, []Diagnostic) {
	var diags diagnostics
	if getEnv == nil {
		getEnv = func(string) string { return "" }
	}

	raw, ok := decodePluginData(hclText, &diags)
	if !ok {
		return nil, diags
	}

	cfg := configFromRaw(raw, getEnv)
	checkEndpoint(cfg, &diags)
	applyAuth(cfg, raw, getEnv, &diags)
	if cfg.Profile == "" {
		diags.fatal("profile is required")
	}
	applyDN(cfg, &diags)
	applyTimeoutsAndRetries(cfg, raw, &diags)
	checkProxyURL(cfg.ProxyURL, &diags)
	checkMetricsAddr(cfg.MetricsAddr, &diags)

	if hasFatal(diags) {
		return nil, diags
	}
	return cfg, diags
}

// decodePluginData decodes plugin_data strictly. HCL v1 silently ignores a
// key it has no field for, so a mistyped setting used to vanish: a misspelt
// allowed_trust_domains left the allowlist empty, which permits every trust
// domain. Every key is therefore checked against rawConfig before decoding:
// unknown, repeated or wrongly shaped settings are fatal. The shape check
// also keeps HCL v1 from panicking on input such as `endpoint{}`; any other
// panic in the decoder is still turned into a diagnostic.
func decodePluginData(hclText string, diags *diagnostics) (raw *rawConfig, ok bool) {
	// Never echo the HCL parser's error: a mistyped block could surface a
	// credential value into the gRPC status text.
	const decodeFailed = "failed to decode plugin_data HCL block"
	defer func() {
		if recover() != nil {
			raw, ok = nil, false
			diags.fatal(decodeFailed)
		}
	}()

	file, err := hcl.ParseString(hclText)
	if err != nil {
		diags.fatal(decodeFailed)
		return nil, false
	}
	list, isList := file.Node.(*ast.ObjectList)
	if !isList {
		diags.fatal(decodeFailed)
		return nil, false
	}
	before := len(*diags)
	checkKeys(list, reflect.TypeFor[rawConfig](), "plugin_data", diags)
	if len(*diags) > before {
		return nil, false
	}

	raw = &rawConfig{}
	if err := hcl.DecodeObject(raw, file.Node); err != nil {
		diags.fatal(decodeFailed)
		return nil, false
	}
	return raw, true
}

// checkKeys checks each key of list against the hcl tags of the struct type
// st: a key must be known, set once, and have the shape of its field (a
// single value, a list, a block, or a map of labels). Blocks are checked
// recursively; the keys of a map are free.
func checkKeys(list *ast.ObjectList, st reflect.Type, where string, diags *diagnostics) {
	fields := hclFields(st)
	seen := map[string]bool{}
	for _, item := range list.Items {
		name := strings.Trim(item.Keys[0].Token.Text, `"`)
		field, known := fields[name]
		if !known {
			diags.fatal("unknown setting %q in %s", name, where)
			continue
		}
		if seen[name] {
			diags.fatal("%q is set more than once in %s", name, where)
			continue
		}
		seen[name] = true
		checkShape(item, name, field, diags)
	}
}

func checkShape(item *ast.ObjectItem, name string, field reflect.Type, diags *diagnostics) {
	obj, isObject := item.Val.(*ast.ObjectType)
	_, isList := item.Val.(*ast.ListType)
	switch {
	case field.Kind() == reflect.Pointer && field.Elem().Kind() == reflect.Struct:
		switch {
		case !isObject:
			diags.fatal("%q must be a block", name)
		case len(item.Keys) > 1:
			diags.fatal("%q must be a block without a label", name)
		default:
			checkKeys(obj.List, field.Elem(), name, diags)
		}
	case field.Kind() == reflect.Map:
		if !isObject || len(item.Keys) > 1 {
			diags.fatal("%q must be a block of key = value pairs", name)
		}
	case field.Kind() == reflect.Slice:
		if !isList {
			diags.fatal("%q must be a list", name)
		}
	default:
		if isObject || isList || len(item.Keys) > 1 {
			diags.fatal("%q must be a single value", name)
		}
	}
}

// hclFields maps the hcl tag of each field of st to the field's type.
func hclFields(st reflect.Type) map[string]reflect.Type {
	fields := make(map[string]reflect.Type, st.NumField())
	for f := range st.Fields() {
		if tag, _, _ := strings.Cut(f.Tag.Get("hcl"), ","); tag != "" {
			fields[tag] = f.Type
		}
	}
	return fields
}

// configFromRaw copies the fields that need no validation of their own.
func configFromRaw(raw *rawConfig, getEnv func(string) string) *Config {
	return &Config{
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
}

func checkEndpoint(cfg *Config, diags *diagnostics) {
	if cfg.Endpoint == "" {
		diags.fatal("endpoint is required")
	} else {
		u, err := url.Parse(cfg.Endpoint)
		switch {
		case err != nil:
			// url.Parse quotes the whole URL in its error, userinfo
			// included, so the error is not echoed.
			diags.fatal("endpoint is not a valid URL")
		case u.Host == "":
			diags.fatal("endpoint must include a host")
		case u.User != nil:
			diags.fatal("endpoint must not embed userinfo (use password_auth instead)")
		case u.Scheme != "https" && !cfg.AllowInsecureEndpoint:
			diags.fatal("endpoint must use https (or set allow_insecure_endpoint = true)")
		case u.Scheme != "https" && cfg.AllowInsecureEndpoint:
			diags.warn("endpoint scheme is %q; TLS verification disabled by allow_insecure_endpoint", u.Scheme)
		}
	}

	// allow_insecure_endpoint always warrants a warning, regardless of endpoint
	// scheme. With an https endpoint the flag still flips InsecureSkipVerify on
	// the HTTP transport, so operators must see the diagnostic.
	if cfg.AllowInsecureEndpoint {
		diags.warn("allow_insecure_endpoint = true: TLS certificate verification is disabled for all Horizon traffic")
	}
}

// applyAuth requires exactly one of password_auth, cert_auth or
// service_account_auth and fills it in, each field falling back to its
// environment variable when the HCL value is empty.
func applyAuth(cfg *Config, raw *rawConfig, getEnv func(string) string, diags *diagnostics) {
	authBlocks := 0
	for _, set := range []bool{raw.PasswordAuth != nil, raw.CertAuth != nil, raw.ServiceAccountAuth != nil} {
		if set {
			authBlocks++
		}
	}
	switch {
	case authBlocks > 1:
		diags.fatal("password_auth, cert_auth and service_account_auth are mutually exclusive")
	case raw.PasswordAuth != nil:
		cfg.PasswordAuth = passwordAuthFromRaw(raw.PasswordAuth, getEnv, diags)
	case raw.CertAuth != nil:
		cfg.CertAuth = certAuthFromRaw(raw.CertAuth, getEnv, diags)
	case raw.ServiceAccountAuth != nil:
		cfg.ServiceAccountAuth = serviceAccountAuthFromRaw(raw.ServiceAccountAuth, getEnv, diags)
	default:
		diags.fatal("one of password_auth, cert_auth or service_account_auth is required")
	}
}

func passwordAuthFromRaw(raw *rawPasswordAuth, getEnv func(string) string, diags *diagnostics) *PasswordAuthConfig {
	auth := &PasswordAuthConfig{
		APIID:  firstNonEmpty(raw.APIID, getEnv("HORIZON_API_ID")),
		APIKey: firstNonEmpty(raw.APIKey, getEnv("HORIZON_API_KEY")),
	}
	if auth.APIID == "" {
		diags.fatal("password_auth.api_id (or HORIZON_API_ID) is required")
	}
	if auth.APIKey == "" {
		diags.fatal("password_auth.api_key (or HORIZON_API_KEY) is required")
	}
	return auth
}

func certAuthFromRaw(raw *rawCertAuth, getEnv func(string) string, diags *diagnostics) *CertAuthConfig {
	auth := &CertAuthConfig{
		ClientCertPath: firstNonEmpty(raw.ClientCertPath, getEnv("HORIZON_CLIENT_CERT_PATH")),
		ClientKeyPath:  firstNonEmpty(raw.ClientKeyPath, getEnv("HORIZON_CLIENT_KEY_PATH")),
	}
	if auth.ClientCertPath == "" {
		diags.fatal("cert_auth.client_cert_path (or HORIZON_CLIENT_CERT_PATH) is required")
	}
	if auth.ClientKeyPath == "" {
		diags.fatal("cert_auth.client_key_path (or HORIZON_CLIENT_KEY_PATH) is required")
	}
	return auth
}

func serviceAccountAuthFromRaw(raw *rawServiceAccountAuth, getEnv func(string) string, diags *diagnostics) *ServiceAccountAuthConfig {
	auth := &ServiceAccountAuthConfig{
		Name:      firstNonEmpty(raw.Name, getEnv("HORIZON_SERVICE_ACCOUNT")),
		TokenPath: firstNonEmpty(raw.TokenPath, getEnv("HORIZON_SERVICE_ACCOUNT_TOKEN_PATH")),
	}
	if auth.Name == "" {
		diags.fatal("service_account_auth.name (or HORIZON_SERVICE_ACCOUNT) is required")
	}
	if auth.TokenPath == "" {
		diags.fatal("service_account_auth.token_path (or HORIZON_SERVICE_ACCOUNT_TOKEN_PATH) is required")
	}
	return auth
}

// applyDN defaults dn_strategy and checks dn_template at Configure, so a
// mistake fails there rather than at the first CA rotation.
func applyDN(cfg *Config, diags *diagnostics) {
	if cfg.DNStrategy == "" {
		cfg.DNStrategy = dnStrategyURI
	}
	if cfg.DNTemplate == "" {
		return
	}
	if !isStandardDNStrategy(cfg.DNStrategy) {
		// custom literal in dn_strategy combined with dn_template is ambiguous
		diags.fatal("dn_strategy %q cannot be combined with a non-empty dn_template", cfg.DNStrategy)
	}
	// Parsed again at each mint; parsing here fails Configure instead.
	if _, err := parseDNTemplate(cfg.DNTemplate); err != nil {
		diags.fatal("%v", err)
	}
}

func applyTimeoutsAndRetries(cfg *Config, raw *rawConfig, diags *diagnostics) {
	cfg.Timeout = parseDurationField("timeout", raw.Timeout, defaultTimeout, 0, diags)

	switch {
	case raw.MaxRetries == nil:
		cfg.MaxRetries = defaultMaxRetries
	case *raw.MaxRetries < 0:
		diags.fatal("max_retries must be >= 0")
	default:
		cfg.MaxRetries = *raw.MaxRetries
	}

	cfg.RetryBackoff = parseDurationField("retry_backoff", raw.RetryBackoff, defaultRetryBackoff, maxRetryDelay, diags)
}

// parseDurationField reads an optional, positive duration setting: empty
// yields def, and limit, when not zero, is an upper bound. On a fatal
// diagnostic it returns zero.
func parseDurationField(name, value string, def, limit time.Duration, diags *diagnostics) time.Duration {
	if value == "" {
		return def
	}
	d, err := time.ParseDuration(value)
	switch {
	case err != nil:
		diags.fatal("%s is not a valid duration: %v", name, err)
	case d <= 0:
		diags.fatal("%s must be positive", name)
	case limit > 0 && d > limit:
		diags.fatal("%s must not exceed %s", name, limit)
	default:
		return d
	}
	return 0
}

func checkProxyURL(proxyURL string, diags *diagnostics) {
	if proxyURL == "" {
		return
	}
	u, err := url.Parse(proxyURL)
	switch {
	case err != nil:
		// url.Parse quotes the whole URL in its error, userinfo included,
		// so the error is not echoed.
		diags.fatal("proxy_url is not a valid URL")
	case u.Scheme != "http" && u.Scheme != "https":
		diags.fatal("proxy_url must use http or https scheme (got %q)", u.Scheme)
	case u.Host == "":
		diags.fatal("proxy_url must include a host")
	}
}

// checkMetricsAddr only sanity-checks that the optional listen address has
// the host:port form. The listener itself is created on Configure.
func checkMetricsAddr(addr string, diags *diagnostics) {
	if addr != "" && !looksLikeListenAddr(addr) {
		diags.fatal("metrics_addr %q is not a valid host:port listen address", addr)
	}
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
