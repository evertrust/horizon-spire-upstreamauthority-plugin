// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParseConfig(t *testing.T) {
	t.Parallel()

	const baseHCL = `
endpoint = "https://horizon.example.com"
profile  = "spire-intermediate-ca"
password_auth {
  api_id  = "spire-server"
  api_key = "secret"
}
`

	tests := []struct {
		name        string
		hcl         string
		env         map[string]string
		expectFatal bool
		fatalSub    string
		warnSub     string
		assertCfg   func(t *testing.T, cfg *Config)
	}{
		{
			name: "valid password auth defaults",
			hcl:  baseHCL,
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, "https://horizon.example.com", cfg.Endpoint)
				require.Equal(t, "spire-intermediate-ca", cfg.Profile)
				require.NotNil(t, cfg.PasswordAuth)
				require.Equal(t, "spire-server", cfg.PasswordAuth.APIID)
				require.Equal(t, "secret", cfg.PasswordAuth.APIKey)
				require.Nil(t, cfg.CertAuth)
				require.Equal(t, dnStrategyURI, cfg.DNStrategy)
				require.Equal(t, defaultTimeout, cfg.Timeout)
				require.Equal(t, defaultMaxRetries, cfg.MaxRetries)
				require.Equal(t, defaultRetryBackoff, cfg.RetryBackoff)
			},
		},
		{
			name: "valid cert auth",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
cert_auth {
  client_cert_path = "/etc/horizon/client.crt"
  client_key_path  = "/etc/horizon/client.key"
}
`,
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Nil(t, cfg.PasswordAuth)
				require.NotNil(t, cfg.CertAuth)
				require.Equal(t, "/etc/horizon/client.crt", cfg.CertAuth.ClientCertPath)
				require.Equal(t, "/etc/horizon/client.key", cfg.CertAuth.ClientKeyPath)
			},
		},
		{
			name: "missing endpoint is fatal",
			hcl: `
profile = "p"
password_auth { api_id = "id" api_key = "key" }
`,
			expectFatal: true,
			fatalSub:    "endpoint is required",
		},
		{
			name: "http endpoint without override is fatal",
			hcl: `
endpoint = "http://horizon.example.com"
profile  = "p"
password_auth { api_id = "id" api_key = "key" }
`,
			expectFatal: true,
			fatalSub:    "endpoint must use https",
		},
		{
			name: "http endpoint with override warns but parses",
			hcl: `
endpoint                 = "http://horizon.example.com"
allow_insecure_endpoint  = true
profile                  = "p"
password_auth { api_id = "id" api_key = "key" }
`,
			warnSub: "TLS verification disabled",
			assertCfg: func(t *testing.T, cfg *Config) {
				require.True(t, cfg.AllowInsecureEndpoint)
			},
		},
		{
			name: "missing profile is fatal",
			hcl: `
endpoint = "https://horizon.example.com"
password_auth { api_id = "id" api_key = "key" }
`,
			expectFatal: true,
			fatalSub:    "profile is required",
		},
		{
			name: "no auth is fatal",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
`,
			expectFatal: true,
			fatalSub:    "one of password_auth, cert_auth or service_account_auth is required",
		},
		{
			name: "both auth blocks is fatal",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
password_auth { api_id = "id" api_key = "key" }
cert_auth     { client_cert_path = "/c" client_key_path = "/k" }
`,
			expectFatal: true,
			fatalSub:    "mutually exclusive",
		},
		{
			name: "service account and password auth is fatal",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
password_auth        { api_id = "id" api_key = "key" }
service_account_auth { name = "spire" token_path = "/t" }
`,
			expectFatal: true,
			fatalSub:    "mutually exclusive",
		},
		{
			name: "password auth missing api_id is fatal",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
password_auth { api_key = "key" }
`,
			expectFatal: true,
			fatalSub:    "api_id",
		},
		{
			name: "password auth missing api_key is fatal",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
password_auth { api_id = "id" }
`,
			expectFatal: true,
			fatalSub:    "api_key",
		},
		{
			name: "password auth from env",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
password_auth {}
`,
			env: map[string]string{
				"HORIZON_API_ID":  "envid",
				"HORIZON_API_KEY": "envkey",
			},
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, "envid", cfg.PasswordAuth.APIID)
				require.Equal(t, "envkey", cfg.PasswordAuth.APIKey)
			},
		},
		{
			name: "cert auth missing cert path is fatal",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
cert_auth { client_key_path = "/k" }
`,
			expectFatal: true,
			fatalSub:    "client_cert_path",
		},
		{
			name: "cert auth missing key path is fatal",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
cert_auth { client_cert_path = "/c" }
`,
			expectFatal: true,
			fatalSub:    "client_key_path",
		},
		{
			name: "cert auth paths from env",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
cert_auth {}
`,
			env: map[string]string{
				"HORIZON_CLIENT_CERT_PATH": "/env/cert",
				"HORIZON_CLIENT_KEY_PATH":  "/env/key",
			},
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, "/env/cert", cfg.CertAuth.ClientCertPath)
				require.Equal(t, "/env/key", cfg.CertAuth.ClientKeyPath)
			},
		},
		{
			name: "valid service account auth",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
service_account_auth {
  name       = "spire-server"
  token_path = "/var/run/secrets/horizon/token"
}
`,
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Nil(t, cfg.PasswordAuth)
				require.Nil(t, cfg.CertAuth)
				require.NotNil(t, cfg.ServiceAccountAuth)
				require.Equal(t, "spire-server", cfg.ServiceAccountAuth.Name)
				require.Equal(t, "/var/run/secrets/horizon/token", cfg.ServiceAccountAuth.TokenPath)
			},
		},
		{
			name: "service account auth missing name is fatal",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
service_account_auth { token_path = "/t" }
`,
			expectFatal: true,
			fatalSub:    "service_account_auth.name",
		},
		{
			name: "service account auth missing token path is fatal",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
service_account_auth { name = "spire" }
`,
			expectFatal: true,
			fatalSub:    "service_account_auth.token_path",
		},
		{
			name: "service account auth from env",
			hcl: `
endpoint = "https://horizon.example.com"
profile  = "p"
service_account_auth {}
`,
			env: map[string]string{
				"HORIZON_SERVICE_ACCOUNT":            "env-account",
				"HORIZON_SERVICE_ACCOUNT_TOKEN_PATH": "/env/token",
			},
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, "env-account", cfg.ServiceAccountAuth.Name)
				require.Equal(t, "/env/token", cfg.ServiceAccountAuth.TokenPath)
			},
		},
		{
			name: "ca_bundle_path from env",
			hcl:  baseHCL,
			env: map[string]string{
				"HORIZON_CA_BUNDLE_PATH": "/etc/ca.pem",
			},
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, "/etc/ca.pem", cfg.CABundlePath)
			},
		},
		{
			name: "invalid timeout is fatal",
			hcl: baseHCL + `
timeout = "not-a-duration"
`,
			expectFatal: true,
			fatalSub:    "timeout is not a valid duration",
		},
		{
			name: "negative max_retries is fatal",
			hcl: baseHCL + `
max_retries = -1
`,
			expectFatal: true,
			fatalSub:    "max_retries must be >= 0",
		},
		{
			name: "custom durations override defaults",
			hcl: baseHCL + `
timeout       = "10s"
max_retries   = 5
retry_backoff = "500ms"
`,
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, 10*time.Second, cfg.Timeout)
				require.Equal(t, 5, cfg.MaxRetries)
				require.Equal(t, 500*time.Millisecond, cfg.RetryBackoff)
			},
		},
		{
			name: "labels and trust domains pass through",
			hcl: baseHCL + `
labels = {
  environment = "production"
  managed_by  = "spire"
}
allowed_trust_domains = ["example.com", "internal.example.com"]
`,
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, "production", cfg.Labels["environment"])
				require.Equal(t, []string{"example.com", "internal.example.com"}, cfg.AllowedTrustDomains)
			},
		},
		{
			name: "literal dn_strategy with dn_template is fatal",
			hcl: baseHCL + `
dn_strategy = "spiffe://example.com"
dn_template = "CN={cn},O=Evertrust"
`,
			expectFatal: true,
			fatalSub:    "cannot be combined with a non-empty dn_template",
		},
		{
			name: "dn_template with an attribute Horizon does not know is fatal",
			hcl: baseHCL + `
dn_template = "CN=spire,OU1=Platform"
`,
			expectFatal: true,
			fatalSub:    `dn_template attribute "OU1" is not one Horizon accepts`,
		},
		{
			name: "dn_template with an unfinished escape is fatal",
			hcl: baseHCL + `
dn_template = "CN=spire\\"
`,
			expectFatal: true,
			fatalSub:    "unfinished backslash escape",
		},
		{
			// docs/usage.md shows this line: HCL resolves its own escapes
			// before the DN parser sees the value, so the DN escape "\," is
			// written "\\," in server.conf.
			name: "dn_template comma escape is written with a doubled backslash in HCL",
			hcl: baseHCL + `
dn_template = "CN=Acme\\, Inc.,O=Acme"
`,
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, `CN=Acme\, Inc.,O=Acme`, cfg.DNTemplate)
				elements, err := parseDNTemplate(cfg.DNTemplate)
				require.NoError(t, err)
				require.Equal(t, []SubjectElement{
					{Element: "cn.1", Value: "Acme, Inc."},
					{Element: "o.1", Value: "Acme"},
				}, elements)
			},
		},
		{
			name: "dn_template comma escape with a single backslash is not valid HCL",
			hcl: baseHCL + `
dn_template = "CN=Acme\, Inc.,O=Acme"
`,
			expectFatal: true,
			fatalSub:    "failed to decode plugin_data HCL block",
		},
		{
			name: "upper-case standard dn_strategy combines with dn_template",
			hcl: baseHCL + `
dn_strategy = "URI"
dn_template = "CN=spire,serialNumber=FR-001"
`,
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, "CN=spire,serialNumber=FR-001", cfg.DNTemplate)
			},
		},
		{
			name: "retry_backoff above the delay cap is fatal",
			hcl: baseHCL + `
retry_backoff = "2m"
`,
			expectFatal: true,
			fatalSub:    "retry_backoff must not exceed 1m0s",
		},
		{
			name:        "garbage HCL is fatal",
			hcl:         `this is not valid hcl {{`,
			expectFatal: true,
			fatalSub:    "failed to decode plugin_data HCL block",
		},
		{
			name: "invalid proxy URL is fatal",
			hcl: baseHCL + `
proxy_url = "://broken"
`,
			expectFatal: true,
			fatalSub:    "proxy_url",
		},
		{
			name: "proxy URL with non-http scheme is fatal",
			hcl: baseHCL + `
proxy_url = "socks5://proxy:1080"
`,
			expectFatal: true,
			fatalSub:    "proxy_url must use http or https scheme",
		},
		{
			name: "proxy URL without host is fatal",
			hcl: baseHCL + `
proxy_url = "https://"
`,
			expectFatal: true,
			fatalSub:    "proxy_url must include a host",
		},
		{
			name: "endpoint with userinfo is fatal",
			hcl: `
endpoint = "https://user:pass@horizon.example.com"
profile  = "p"
password_auth { api_id = "id" api_key = "key" }
`,
			expectFatal: true,
			fatalSub:    "must not embed userinfo",
		},
		{
			name: "endpoint without host is fatal",
			hcl: `
endpoint = "https://"
profile  = "p"
password_auth { api_id = "id" api_key = "key" }
`,
			expectFatal: true,
			fatalSub:    "endpoint must include a host",
		},
		{
			name: "valid metrics_addr",
			hcl: baseHCL + `
metrics_addr = "127.0.0.1:9090"
`,
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, "127.0.0.1:9090", cfg.MetricsAddr)
			},
		},
		{
			name: "metrics_addr empty host is valid (binds all interfaces)",
			hcl: baseHCL + `
metrics_addr = ":9090"
`,
			assertCfg: func(t *testing.T, cfg *Config) {
				require.Equal(t, ":9090", cfg.MetricsAddr)
			},
		},
		{
			name: "metrics_addr without port is fatal",
			hcl: baseHCL + `
metrics_addr = "127.0.0.1"
`,
			expectFatal: true,
			fatalSub:    "metrics_addr",
		},
		{
			name: "metrics_addr with non-numeric port is fatal",
			hcl: baseHCL + `
metrics_addr = "127.0.0.1:prometheus"
`,
			expectFatal: true,
			fatalSub:    "metrics_addr",
		},
		{
			name: "metrics_addr with out-of-range port is fatal",
			hcl: baseHCL + `
metrics_addr = "127.0.0.1:65536"
`,
			expectFatal: true,
			fatalSub:    "metrics_addr",
		},
		{
			name: "allow_insecure_endpoint with https warns",
			hcl: `
endpoint                = "https://horizon.example.com"
allow_insecure_endpoint = true
profile                 = "p"
password_auth { api_id = "id" api_key = "key" }
`,
			warnSub: "TLS certificate verification is disabled",
			assertCfg: func(t *testing.T, cfg *Config) {
				require.True(t, cfg.AllowInsecureEndpoint)
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			env := func(key string) string { return tt.env[key] }
			cfg, diags := parseConfig(tt.hcl, env)

			if tt.expectFatal {
				require.Nil(t, cfg, "expected fatal diagnostics to suppress config")
				if tt.fatalSub != "" {
					require.True(t, diagsContain(diags, tt.fatalSub, true), "fatal diagnostics %v missing %q", diags, tt.fatalSub)
				}
				return
			}

			require.NotNil(t, cfg, "diags=%v", diags)
			if tt.warnSub != "" {
				require.True(t, diagsContain(diags, tt.warnSub, false), "warning diagnostics %v missing %q", diags, tt.warnSub)
			}
			if tt.assertCfg != nil {
				tt.assertCfg(t, cfg)
			}
		})
	}
}

func diagsContain(diags []Diagnostic, substring string, fatal bool) bool {
	for _, d := range diags {
		if d.Fatal == fatal && strings.Contains(d.Message, substring) {
			return true
		}
	}
	return false
}
