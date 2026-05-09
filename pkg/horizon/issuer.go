// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// pluginLabelPrefix is applied to every Horizon label and metadata entry
// produced by the plugin so operators can filter SPIRE-issued certificates in
// the Horizon UI.
const pluginLabelPrefix = "spire."

// builtinLabel keys.
const (
	labelTrustDomain   = pluginLabelPrefix + "trust_domain"
	labelSpireRole     = pluginLabelPrefix + "spire_role"
	labelIssuedBy      = pluginLabelPrefix + "issued_by"
	labelPluginVersion = pluginLabelPrefix + "plugin_version"

	roleIntermediateCA = "intermediate-ca"
	issuedByPlugin     = "horizon-spire-upstreamauthority-plugin"
)

// errNoTrustDomain is returned when the CSR has no SPIFFE-style URI SAN and
// the configured `dn_strategy` cannot extract one for the labels.
var errNoTrustDomain = errors.New("CSR has no SPIFFE URI SAN to derive a trust domain")

// extractTrustDomain returns the trust domain extracted from the first SPIFFE
// URI SAN on the CSR. The empty string and a nil error are returned when the
// CSR carries no spiffe:// URI; callers decide whether that is fatal.
func extractTrustDomain(csr *x509.CertificateRequest) string {
	for _, u := range csr.URIs {
		if u != nil && u.Scheme == "spiffe" && u.Host != "" {
			return u.Host
		}
	}
	return ""
}

// trustDomainAllowed reports whether the trust domain extracted from the CSR
// passes the operator allowlist. An empty allowlist allows any trust domain.
func trustDomainAllowed(allowlist []string, trustDomain string) bool {
	if len(allowlist) == 0 {
		return true
	}
	for _, td := range allowlist {
		if td == trustDomain {
			return true
		}
	}
	return false
}

// buildEnrollRequest synthesises an internal EnrollRequest from a parsed CSR
// and the validated plugin configuration. The result is consumed by
// Client.SubmitEnroll.
func buildEnrollRequest(cfg *Config, csr *x509.CertificateRequest, csrPEM, pluginVersion string) (EnrollRequest, error) {
	if cfg == nil {
		return EnrollRequest{}, errors.New("nil config")
	}
	if csr == nil {
		return EnrollRequest{}, errors.New("nil CSR")
	}

	subject, err := buildSubject(cfg, csr)
	if err != nil {
		return EnrollRequest{}, err
	}

	trustDomain := extractTrustDomain(csr)
	labels := mergeLabels(cfg, trustDomain, pluginVersion)

	return EnrollRequest{
		Profile:      cfg.Profile,
		CSRPEM:       csrPEM,
		Subject:      subject,
		Owner:        cfg.Owner,
		Team:         cfg.Team,
		ContactEmail: cfg.ContactEmail,
		Labels:       labels,
	}, nil
}

// buildSubject derives the Horizon Subject DN elements from cfg.dn_strategy or
// cfg.dn_template. When dn_template is non-empty it wins outright; otherwise
// the strategy enum picks one CN-equivalent value from the CSR.
func buildSubject(cfg *Config, csr *x509.CertificateRequest) ([]SubjectElement, error) {
	if cfg.DNTemplate != "" {
		return parseDNTemplate(cfg.DNTemplate)
	}

	value, err := pickDNValue(cfg.DNStrategy, csr)
	if err != nil {
		return nil, err
	}
	if value == "" {
		// No DN element to populate; let Horizon's profile decide.
		return nil, nil
	}
	return []SubjectElement{{Element: "cn.1", Type: "CN", Value: value}}, nil
}

// pickDNValue extracts a single string from the CSR according to the given
// strategy. Custom literals (anything not in {cn,dns,uri,ip}) are returned
// verbatim.
func pickDNValue(strategy string, csr *x509.CertificateRequest) (string, error) {
	switch strings.ToLower(strategy) {
	case dnStrategyCN, "":
		return csr.Subject.CommonName, nil
	case dnStrategyDNS:
		if len(csr.DNSNames) == 0 {
			return "", fmt.Errorf("dn_strategy %q but CSR has no DNS SANs", strategy)
		}
		return csr.DNSNames[0], nil
	case dnStrategyURI:
		if len(csr.URIs) == 0 {
			return "", fmt.Errorf("dn_strategy %q but CSR has no URI SANs", strategy)
		}
		return csr.URIs[0].String(), nil
	case dnStrategyIP:
		if len(csr.IPAddresses) == 0 {
			return "", fmt.Errorf("dn_strategy %q but CSR has no IP SANs", strategy)
		}
		return csr.IPAddresses[0].String(), nil
	default:
		// Custom literal; use as-is.
		return strategy, nil
	}
}

// parseDNTemplate decodes a comma-separated RFC 4514-ish DN template into the
// element list Horizon's WebRA enrollment expects. Indexing is implicit (each
// occurrence increments the trailing `.N`).
func parseDNTemplate(tpl string) ([]SubjectElement, error) {
	var (
		out    []SubjectElement
		counts = map[string]int{}
	)
	for _, raw := range splitDNFields(tpl) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		eq := strings.IndexByte(raw, '=')
		if eq <= 0 || eq == len(raw)-1 {
			return nil, fmt.Errorf("dn_template entry %q is not in TYPE=VALUE form", raw)
		}
		typ := strings.ToUpper(strings.TrimSpace(raw[:eq]))
		val := strings.TrimSpace(raw[eq+1:])
		counts[typ]++
		out = append(out, SubjectElement{
			Element: fmt.Sprintf("%s.%d", strings.ToLower(typ), counts[typ]),
			Type:    typ,
			Value:   val,
		})
	}
	if len(out) == 0 {
		return nil, errors.New("dn_template did not yield any subject elements")
	}
	return out, nil
}

// splitDNFields splits an RFC 4514 DN string by unescaped commas. Backslashes
// before commas mark literal commas inside a single value.
func splitDNFields(in string) []string {
	var (
		fields []string
		cur    strings.Builder
		escape bool
	)
	for _, r := range in {
		switch {
		case escape:
			cur.WriteRune(r)
			escape = false
		case r == '\\':
			escape = true
			cur.WriteRune(r)
		case r == ',':
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		fields = append(fields, cur.String())
	}
	return fields
}

// mergeLabels combines operator-supplied labels with the plugin's built-in
// SPIRE labels. Built-ins take precedence when the operator collides with a
// reserved key.
func mergeLabels(cfg *Config, trustDomain, pluginVersion string) map[string]string {
	out := make(map[string]string, len(cfg.Labels)+4)
	for k, v := range cfg.Labels {
		out[k] = v
	}
	if trustDomain != "" {
		out[labelTrustDomain] = trustDomain
	}
	out[labelSpireRole] = roleIntermediateCA
	out[labelIssuedBy] = issuedByPlugin
	if pluginVersion != "" {
		out[labelPluginVersion] = pluginVersion
	}
	return out
}

// pemFromCSRBytes wraps raw DER CSR bytes as a PEM block. The mint flow needs
// the PEM form to populate Horizon's enroll template.
func pemFromCSRBytes(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// validateCSR returns nil only when the CSR parses, its signature verifies,
// and (when an allowlist is configured) its trust domain is permitted. The
// returned trust domain is informational; callers may use it for logging.
func validateCSR(csr *x509.CertificateRequest, allowlist []string) (string, error) {
	if csr == nil {
		return "", errors.New("nil CSR")
	}
	if err := csr.CheckSignature(); err != nil {
		return "", fmt.Errorf("CSR signature verification failed: %w", err)
	}
	td := extractTrustDomain(csr)
	if !trustDomainAllowed(allowlist, td) {
		return td, fmt.Errorf("trust domain %q is not permitted by allowed_trust_domains", td)
	}
	return td, nil
}

// safeURLString returns a non-nil-safe stringification for *url.URL fields so
// log lines do not panic on malformed CSR contents.
func safeURLString(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.String()
}
