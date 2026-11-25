// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// SPIRE variable keys exposed to operator label templates as ${spire.<key>}.
// Operators wire them into Horizon labels via the labels = {} configuration
// block; the plugin no longer injects any built-in labels of its own.
const (
	varTrustDomain   = "spire.trust_domain"
	varSpireRole     = "spire.spire_role"
	varIssuedBy      = "spire.issued_by"
	varPluginVersion = "spire.plugin_version"

	roleIntermediateCA = "intermediate-ca"
	issuedByPlugin     = "horizon-spire-upstreamauthority-plugin"
)

// labelRefRE matches ${name} references inside operator-supplied label values.
// Resolution is performed by expandLabels.
var labelRefRE = regexp.MustCompile(`\$\{([^}]+)\}`)

// errTrustDomainNotAllowed is returned by validateCSR when the CSR's trust
// domain is not in the operator-supplied allowlist. Callers use errors.Is to
// distinguish this category from other validation failures so the gRPC status
// mapping does not depend on string matching.
var errTrustDomainNotAllowed = errors.New("trust domain not permitted by allowed_trust_domains")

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
	vars := spireValues(trustDomain, pluginVersion)
	labels, err := expandLabels(cfg.Labels, vars)
	if err != nil {
		return EnrollRequest{}, err
	}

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
	return []SubjectElement{{Element: "cn.1", Value: value}}, nil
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

// horizonDNAttributes are the subject attributes Horizon's WebRA enrollment
// accepts, spelled as Horizon spells them in subject element names (the
// IndexedDNElement names of the Horizon API, the table horizon-cli uses).
var horizonDNAttributes = []string{
	"cn", "e", "ou", "st", "l", "o", "c", "dc", "uid",
	"serialNumber", "surname", "givenName", "unstructuredAddress", "unstructuredName",
	"organizationIdentifier", "uniqueIdentifier", "street", "description", "t",
}

// horizonDNAttribute maps a lowercased dn_template attribute to Horizon's
// spelling of it.
var horizonDNAttribute = func() map[string]string {
	m := make(map[string]string, len(horizonDNAttributes))
	for _, a := range horizonDNAttributes {
		m[strings.ToLower(a)] = a
	}
	return m
}()

// parseDNTemplate decodes a comma-separated RFC 4514-ish DN template into the
// element list Horizon's WebRA enrollment expects. Attributes are matched in
// any case and sent in Horizon's spelling (serialNumber=1 becomes
// serialNumber.1); an attribute Horizon does not know is an error. Indexing
// is implicit (each occurrence increments the trailing `.N`), and backslash
// escapes in values are resolved.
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
		typ := strings.TrimSpace(raw[:eq])
		attr, ok := horizonDNAttribute[strings.ToLower(typ)]
		if !ok {
			return nil, fmt.Errorf("dn_template attribute %q is not one Horizon accepts (%s)", typ, strings.Join(horizonDNAttributes, ", "))
		}
		val, err := unescapeDNValue(strings.TrimSpace(raw[eq+1:]))
		if err != nil {
			return nil, fmt.Errorf("dn_template entry %q: %w", raw, err)
		}
		counts[attr]++
		out = append(out, SubjectElement{
			Element: fmt.Sprintf("%s.%d", attr, counts[attr]),
			Value:   val,
		})
	}
	if len(out) == 0 {
		return nil, errors.New("dn_template did not yield any subject elements")
	}
	return out, nil
}

// unescapeDNValue resolves backslash escapes in a dn_template value: `\,`
// becomes `,` and `\\` becomes `\`. A value ending in a lone backslash is
// an error.
func unescapeDNValue(v string) (string, error) {
	if !strings.ContainsRune(v, '\\') {
		return v, nil
	}
	var (
		b      strings.Builder
		escape bool
	)
	for _, r := range v {
		if !escape && r == '\\' {
			escape = true
			continue
		}
		escape = false
		b.WriteRune(r)
	}
	if escape {
		return "", errors.New("value ends with an unfinished backslash escape")
	}
	return b.String(), nil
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

// spireValues builds the runtime dictionary of plugin-supplied values that
// operator label templates can reference via ${spire.<key>}. Empty values are
// omitted so a reference to a missing variable surfaces as a fatal error in
// expandLabels rather than producing a silently empty label.
func spireValues(trustDomain, pluginVersion string) map[string]string {
	out := map[string]string{
		varSpireRole: roleIntermediateCA,
		varIssuedBy:  issuedByPlugin,
	}
	if trustDomain != "" {
		out[varTrustDomain] = trustDomain
	}
	if pluginVersion != "" {
		out[varPluginVersion] = pluginVersion
	}
	return out
}

// expandLabels copies operator-supplied labels with ${name} references in
// values resolved against vars. Unknown references are reported as a single
// error so misconfigured templates fail fast instead of silently producing
// empty label values.
func expandLabels(in, vars map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(in))
	var unknown []string
	for k, v := range in {
		out[k] = labelRefRE.ReplaceAllStringFunc(v, func(match string) string {
			ref := match[2 : len(match)-1]
			if val, ok := vars[ref]; ok {
				return val
			}
			unknown = append(unknown, ref)
			return match
		})
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("unknown label reference(s): %s", strings.Join(unknown, ", "))
	}
	return out, nil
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
		return td, fmt.Errorf("%w: trust domain %q", errTrustDomainNotAllowed, td)
	}
	return td, nil
}
