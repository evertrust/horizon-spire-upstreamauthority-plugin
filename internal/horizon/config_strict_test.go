// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// HCL v1 ignores a key it has no field for. A mistyped optional setting
// therefore vanished: `allowed_trust_domain` (singular) left the allowlist
// empty, which permits every trust domain, and Configure succeeded. plugin_data
// is now checked key by key before it is decoded.

const strictBase = `
endpoint = "https://horizon.example.com"
profile  = "spire-intermediate-ca"
`

const strictAuth = `
password_auth {
  api_id  = "id"
  api_key = "key"
}
`

func requireFatal(t *testing.T, hclText, want string) {
	t.Helper()
	cfg, diags := parseConfig(hclText, nil)
	require.Nil(t, cfg, "configuration must be refused")
	var msgs []string
	for _, d := range diags {
		if d.Fatal {
			msgs = append(msgs, d.Message)
		}
	}
	require.Contains(t, strings.Join(msgs, "\n"), want)
}

func TestStrictConfigRefusesAnUnknownSetting(t *testing.T) {
	t.Parallel()
	requireFatal(t, strictBase+strictAuth+`allowed_trust_domain = ["example.org"]`,
		`unknown setting "allowed_trust_domain" in plugin_data`)
}

func TestStrictConfigRefusesAnUnknownSettingInABlock(t *testing.T) {
	t.Parallel()
	requireFatal(t, strictBase+`
password_auth {
  api_id     = "id"
  api_key    = "key"
  api_secret = "oops"
}
`, `unknown setting "api_secret" in password_auth`)
}

func TestStrictConfigRefusesARepeatedSetting(t *testing.T) {
	t.Parallel()
	requireFatal(t, strictBase+strictAuth+strictAuth, `"password_auth" is set more than once`)
	requireFatal(t, strictBase+strictAuth+`profile = "other"`, `"profile" is set more than once`)
	requireFatal(t, strictBase+`
password_auth {
  api_id = "id"
  api_id = "other"
  api_key = "key"
}
`, `"api_id" is set more than once in password_auth`)
}

func TestStrictConfigRefusesTheWrongShape(t *testing.T) {
	t.Parallel()
	// HCL v1 panics decoding a block into a single value (index out of range
	// in hcl/ast.ObjectList.Pos); it must be refused, not crash the plugin.
	requireFatal(t, `endpoint{}`, `"endpoint" must be a single value`)
	requireFatal(t, strictBase+strictAuth+`timeout = ["30s"]`, `"timeout" must be a single value`)
	requireFatal(t, strictBase+strictAuth+`allowed_trust_domains = "example.org"`, `"allowed_trust_domains" must be a list`)
	requireFatal(t, strictBase+`password_auth = "id:key"`, `"password_auth" must be a block`)
	requireFatal(t, strictBase+`password_auth "primary" {
  api_id  = "id"
  api_key = "key"
}`, `"password_auth" must be a block without a label`)
	requireFatal(t, strictBase+strictAuth+`labels = "env=prod"`, `"labels" must be a block`)
}

func TestStrictConfigAcceptsEveryDocumentedSetting(t *testing.T) {
	t.Parallel()
	cfg, diags := parseConfig(`
"endpoint"              = "https://horizon.example.com"
profile                 = "spire-intermediate-ca"
password_auth {
  api_id  = "id"
  api_key = "key"
}
ca_bundle_path          = "/etc/spire/horizon-ca.pem"
proxy_url               = "http://proxy.example.com:3128"
owner                   = "o"
team                    = "t"
contact_email           = "e@example.com"
dn_strategy             = "uri"
labels                  = { environment = "prod", "any key" = "${spire.trust_domain}" }
allowed_trust_domains   = ["example.org"]
timeout                 = "15s"
max_retries             = 2
retry_backoff           = "2s"
metrics_addr            = "127.0.0.1:9090"
`, nil)
	require.NotNil(t, cfg, "diags=%v", diags)
	require.Equal(t, map[string]string{"environment": "prod", "any key": "${spire.trust_domain}"}, cfg.Labels)
	require.Equal(t, []string{"example.org"}, cfg.AllowedTrustDomains)
}

// FuzzParseConfigNeverPanics feeds arbitrary plugin_data to parseConfig:
// it must answer with diagnostics, never panic.
func FuzzParseConfigNeverPanics(f *testing.F) {
	for _, s := range []string{``, `endpoint{}`, `{`, `a{b{c{}}}`, strictBase + strictAuth, `labels{a{}}`, `password_auth{api_id{}}`} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, hclText string) {
		_, _ = parseConfig(hclText, nil)
	})
}
