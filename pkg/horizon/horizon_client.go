// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	horizon "github.com/evertrust/horizon-go/v2"
)

// maxHorizonResponseBytes caps the size of any Horizon HTTP response we will
// read into memory. Large responses are truncated with an explicit error so a
// runaway server cannot exhaust plugin memory.
const maxHorizonResponseBytes = 4 << 20 // 4 MiB

// horizonErrorBodyFieldMax caps the length of each field copied out of a
// Horizon JSON error envelope into an httpStatusError. The cap keeps log
// lines bounded even if a misbehaving Horizon instance returns very long
// values.
const horizonErrorBodyFieldMax = 512

// horizonErrorEnvelope is the structured error shape Horizon returns on
// 4xx/5xx for WebRA endpoints, for example:
//
//	{"error":"REQ-002","message":"Invalid Request","title":"Invalid Request",
//	 "detail":"SAN Element: 'URI' must have at least 1 value(s), found 0",
//	 "status":400}
//
// Only these named fields are extracted; the raw body is never copied
// verbatim into errors or logs.
type horizonErrorEnvelope struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	Title   string `json:"title"`
	Detail  string `json:"detail"`
}

// httpStatusError carries the HTTP status code from a non-2xx Horizon
// response plus, when Horizon returns a recognised JSON error envelope,
// the structured fields from it. The raw response body is never retained;
// only the known envelope fields are copied, each truncated at
// horizonErrorBodyFieldMax bytes.
type httpStatusError struct {
	method    string
	path      string
	code      int
	errorCode string
	message   string
	title     string
	detail    string
}

func (e *httpStatusError) Error() string {
	base := fmt.Sprintf("horizon %s %s returned HTTP %d", e.method, e.path, e.code)
	suffix := e.envelopeSuffix()
	if suffix == "" {
		return base
	}
	return base + ": " + suffix
}

// envelopeSuffix returns the human-readable portion of the structured
// Horizon error fields. Empty when no envelope was parsed.
func (e *httpStatusError) envelopeSuffix() string {
	var parts []string
	if e.errorCode != "" {
		parts = append(parts, e.errorCode)
	}
	switch {
	case e.detail != "":
		parts = append(parts, e.detail)
	case e.message != "":
		parts = append(parts, e.message)
	case e.title != "":
		parts = append(parts, e.title)
	}
	return strings.Join(parts, ": ")
}

// parseHorizonErrorEnvelope attempts to decode the body as a Horizon JSON
// error envelope and copy the named fields onto e, each truncated at
// horizonErrorBodyFieldMax bytes. Bodies that are not JSON, that exceed
// 64 KiB, or that decode but contain none of the expected fields leave e
// unchanged so the error degrades to "HTTP <code>" only.
func (e *httpStatusError) parseHorizonErrorEnvelope(body []byte) {
	const maxJSONBytes = 64 << 10
	if len(body) == 0 || len(body) > maxJSONBytes {
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return
	}
	var env horizonErrorEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return
	}
	e.errorCode = sanitizeField(env.Error)
	e.message = sanitizeField(env.Message)
	e.title = sanitizeField(env.Title)
	e.detail = sanitizeField(env.Detail)
}

// sanitizeField makes an envelope field value safe to embed in operator-facing
// log lines. It strips ASCII control characters (which would let an upstream
// inject newlines or ANSI escapes), enforces valid UTF-8, and caps the result
// at horizonErrorBodyFieldMax bytes without splitting a multi-byte rune.
func sanitizeField(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Replace ASCII control characters (0x00-0x1f and 0x7f) with a space so a
	// malicious or misconfigured upstream cannot smuggle newlines, carriage
	// returns, or ANSI escape sequences into SPIRE logs through this channel.
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	// Drop any byte that is not part of a valid UTF-8 sequence so log sinks
	// and SIEM parsers do not have to cope with mojibake.
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	if len(s) <= horizonErrorBodyFieldMax {
		return s
	}
	// Truncate on a rune boundary so the result remains valid UTF-8.
	cut := horizonErrorBodyFieldMax
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...(truncated)"
}

// EnrollRequest is the plugin-internal request shape for issuing a SPIRE
// intermediate CA through Horizon WebRA. It is intentionally decoupled from
// the horizon-go model types so tests can build requests without depending on
// the SDK.
type EnrollRequest struct {
	Profile      string
	CSRPEM       string
	Subject      []SubjectElement
	Owner        string
	Team         string
	ContactEmail string
	Labels       map[string]string
}

// SubjectElement is one entry of a Horizon Subject DN template.
type SubjectElement struct {
	Element string
	Type    string
	Value   string
}

// EnrollResult carries the certificate and chain returned by Horizon for a
// successful enroll, plus the Horizon certificate identifier used for later
// lifecycle operations.
type EnrollResult struct {
	CertificateID  string
	CertificatePEM string
	ChainPEM       []string
	Status         string // approved, pending, denied, ...
}

// RevokeRequest carries the inputs for a WebRA revoke submission.
type RevokeRequest struct {
	CertificateID  string
	CertificatePEM string
	Reason         string
}

// Client is the surface the plugin uses to talk to Horizon. It is small on
// purpose: fakes used in unit tests only need to satisfy these three methods.
type Client interface {
	// SubmitEnroll submits a WebRA enroll request and returns the issued
	// certificate plus its chain. The chain is fetched from
	// /api/v1/rfc5280/tc using the leaf PEM.
	SubmitEnroll(ctx context.Context, req EnrollRequest) (*EnrollResult, error)

	// GetRequest fetches a Horizon request by ID. Used to surface async
	// states.
	GetRequest(ctx context.Context, id string) (*EnrollResult, error)

	// SubmitRevoke submits a WebRA revoke request for a previously issued
	// certificate identified by Horizon ID.
	SubmitRevoke(ctx context.Context, req RevokeRequest) error
}

// horizonAPIClient is the adapter implementing Client on top of the
// horizon-go/v2 generated configuration. We only need the configured HTTP
// client and base URL plus the default headers, so we issue raw requests
// rather than depending on the OpenAPI-generated request wrappers.
type horizonAPIClient struct {
	hc      *http.Client
	baseURL string
	headers map[string]string

	// Optional resilience and observability: when nil, do() falls back to a
	// no-retry, no-metrics behaviour so unit tests bypassing the plugin do
	// not need to wire these up.
	retry   *retryPolicy
	metrics *metricsServer
}

// newHorizonAPIClientWithObservability is the production constructor used by
// Plugin.Configure. retry and metrics may be nil to disable each feature.
func newHorizonAPIClientWithObservability(cfg *horizon.Configuration, retry *retryPolicy, metrics *metricsServer) (Client, error) {
	if cfg == nil {
		return nil, errors.New("horizon configuration is nil")
	}
	if cfg.HTTPClient == nil {
		return nil, errors.New("horizon configuration has no HTTPClient")
	}
	if len(cfg.Servers) == 0 {
		return nil, errors.New("horizon configuration has no server URL")
	}
	headers := make(map[string]string, len(cfg.DefaultHeader))
	for k, v := range cfg.DefaultHeader {
		headers[k] = v
	}
	return &horizonAPIClient{
		hc:      cfg.HTTPClient,
		baseURL: strings.TrimRight(cfg.Servers[0].URL, "/"),
		headers: headers,
		retry:   retry,
		metrics: metrics,
	}, nil
}

// SubmitEnroll submits an enroll request and fetches the trust chain.
//
// Retry semantics: WebRA has no idempotency key, so the submission goes
// through submit and is never resent once it reached Horizon; only failures
// before that (DNS, dial, TLS handshake) are retried. A failure after Horizon
// may have issued (an error status, a timeout or dropped connection while
// waiting for the response, an unreadable response, a failed trust-chain
// fetch) returns an error without the certificate, and SPIRE's next mint
// attempt submits a new request. The plugin never resubmits a CSR itself, but
// each failed SPIRE attempt can still leave one issued certificate in Horizon.
func (c *horizonAPIClient) SubmitEnroll(ctx context.Context, req EnrollRequest) (*EnrollResult, error) {
	body, err := json.Marshal(buildSubmitEnrollPayload(req))
	if err != nil {
		return nil, fmt.Errorf("marshal enroll request: %w", err)
	}

	respBytes, err := c.submit(ctx, "/api/v1/requests/submit", body)
	if err != nil {
		return nil, fmt.Errorf("submit enroll: %w", err)
	}

	parsed, err := decodeEnrollResponse(respBytes)
	if err != nil {
		return nil, err
	}

	if parsed.Status == "approved" || parsed.Status == "completed" {
		chain, err := c.fetchChain(ctx, parsed.CertificatePEM)
		if err != nil {
			return nil, fmt.Errorf("fetch trust chain: %w", err)
		}
		parsed.ChainPEM = chain
	}
	return parsed, nil
}

// GetRequest fetches a request by its Horizon ID and returns the same
// EnrollResult shape used by SubmitEnroll.
func (c *horizonAPIClient) GetRequest(ctx context.Context, id string) (*EnrollResult, error) {
	if id == "" {
		return nil, errors.New("request id is empty")
	}
	respBytes, err := c.do(ctx, http.MethodGet, "/api/v1/requests/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, fmt.Errorf("get request: %w", err)
	}
	return decodeEnrollResponse(respBytes)
}

// SubmitRevoke submits a WebRA revoke request for the certificate identified
// in req. A non-2xx HTTP status from Horizon is returned as an error so the
// caller can decide whether to ignore or surface it.
func (c *horizonAPIClient) SubmitRevoke(ctx context.Context, req RevokeRequest) error {
	if req.CertificateID == "" && req.CertificatePEM == "" {
		return errors.New("revoke request must carry a certificate ID or PEM")
	}
	payload := map[string]any{
		"module":   "webra",
		"workflow": "revoke",
		"template": map[string]any{
			"revocationReason": req.Reason,
		},
	}
	if req.CertificateID != "" {
		payload["certificateId"] = req.CertificateID
	}
	if req.CertificatePEM != "" {
		payload["certificatePem"] = req.CertificatePEM
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal revoke request: %w", err)
	}
	if _, err := c.do(ctx, http.MethodPost, "/api/v1/requests/submit", body); err != nil {
		return fmt.Errorf("submit revoke: %w", err)
	}
	return nil
}

func (c *horizonAPIClient) fetchChain(ctx context.Context, leafPEM string) ([]string, error) {
	if leafPEM == "" {
		return nil, errors.New("empty leaf PEM")
	}
	// Horizon's POST /api/v1/rfc5280/tc expects multipart/form-data with the
	// leaf PEM under an "x509" form field. The path-parameter GET form
	// remains available as a fallback when the multipart upload route is
	// blocked (404 or 405) on a stripped-down deployment.
	body, contentType, err := buildTrustChainMultipart(leafPEM)
	if err != nil {
		return nil, fmt.Errorf("build trust chain request: %w", err)
	}
	respBytes, err := c.doWithType(ctx, http.MethodPost, "/api/v1/rfc5280/tc", body, contentType)
	if err != nil {
		var hse *httpStatusError
		if !errors.As(err, &hse) || (hse.code != http.StatusNotFound && hse.code != http.StatusMethodNotAllowed) {
			return nil, err
		}
		// GET fallback embeds the URL-encoded PEM in the request line. Cap
		// at maxChainGETPathBytes so a large leaf certificate cannot produce
		// a request that proxies (or Horizon itself) silently truncate or
		// reject with 414. Typical leaf PEMs are well under this bound.
		escaped := url.PathEscape(leafPEM)
		if len(escaped) > maxChainGETPathBytes {
			return nil, fmt.Errorf("trust chain GET fallback path %d bytes exceeds %d byte limit; multipart POST returned %w", len(escaped), maxChainGETPathBytes, err)
		}
		respBytes, err = c.do(ctx, http.MethodGet, "/api/v1/rfc5280/tc/"+escaped, nil)
		if err != nil {
			return nil, err
		}
	}
	return decodeChainResponse(respBytes)
}

// maxChainGETPathBytes bounds the URL-encoded PEM length on the GET fallback
// path. 6 KiB sits comfortably below the typical 8 KiB request-line limit on
// nginx and similar reverse proxies while leaving room for the route prefix.
const maxChainGETPathBytes = 6 * 1024

// buildTrustChainMultipart returns the multipart/form-data body and matching
// Content-Type header (with boundary) for a Horizon /rfc5280/tc upload. The
// PEM is sent under the "x509" field per the horizon-go SDK contract.
func buildTrustChainMultipart(leafPEM string) ([]byte, string, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	w, err := mw.CreateFormFile("x509", "leaf.pem")
	if err != nil {
		return nil, "", err
	}
	if _, err := w.Write([]byte(leafPEM)); err != nil {
		return nil, "", err
	}
	if err := mw.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), mw.FormDataContentType(), nil
}

// do issues an HTTP request, applies default headers, returns the response
// body, and converts non-2xx status codes into errors. When a retry policy is
// configured, transient failures are retried with jittered backoff before the
// error is returned. The body is sent with Content-Type application/json
// when non-empty; callers needing a different Content-Type use doWithType.
// Requests Horizon must not process twice go through submit instead.
func (c *horizonAPIClient) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	return c.doWithType(ctx, method, path, body, "application/json")
}

// doWithType is the variant of do that lets the caller pin the Content-Type
// header (used for multipart/form-data uploads such as /rfc5280/tc).
func (c *horizonAPIClient) doWithType(ctx context.Context, method, path string, body []byte, contentType string) ([]byte, error) {
	return c.withRetry(ctx, func(ctx context.Context) ([]byte, error) {
		return c.doOnce(ctx, method, path, body, contentType)
	})
}

// submit POSTs a request Horizon must not process twice, such as a WebRA
// enroll submission. A failure is retried only while the request has not
// reached the wire (DNS, dial, TLS handshake, proxy CONNECT). Once the
// transport has written the request headers, a failure is wrapped in
// requestSentError and returned as is, because Horizon may already have acted
// on it. WroteHeaders fires when the headers are handed to the connection's
// buffered writer, possibly before they are flushed, so the check errs
// towards treating a request as sent.
func (c *horizonAPIClient) submit(ctx context.Context, path string, body []byte) ([]byte, error) {
	return c.withRetry(ctx, func(ctx context.Context) ([]byte, error) {
		// Declared per attempt so a retry never inherits an earlier
		// attempt's flag. The transport calls the hook from its own
		// goroutine.
		var sent atomic.Bool
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			WroteHeaders: func() { sent.Store(true) },
		})
		respBody, err := c.doOnce(ctx, http.MethodPost, path, body, "application/json")
		if err != nil && sent.Load() {
			return nil, &requestSentError{err: err}
		}
		return respBody, err
	})
}

// withRetry runs attempt under the retry policy when one is configured and
// returns the response body of the last attempt.
func (c *horizonAPIClient) withRetry(ctx context.Context, attempt func(context.Context) ([]byte, error)) ([]byte, error) {
	var respBody []byte
	op := func(ctx context.Context) error {
		var err error
		respBody, err = attempt(ctx)
		return err
	}
	var err error
	if c.retry != nil {
		err = c.retry.run(ctx, op)
	} else {
		err = op(ctx)
	}
	return respBody, err
}

// doOnce performs a single HTTP attempt without retries. The metrics layer is
// updated regardless of retries so each individual attempt is counted.
func (c *horizonAPIClient) doOnce(ctx context.Context, method, path string, body []byte, contentType string) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		c.observeRequest(path, "error")
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if rid := requestIDFromContext(ctx); rid != "" {
		req.Header.Set(requestIDHeader, rid)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.observeRequest(path, "error")
		return nil, err
	}
	defer resp.Body.Close()

	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxHorizonResponseBytes+1))
	if readErr != nil {
		c.observeRequest(path, "error")
		return nil, fmt.Errorf("read response body: %w", readErr)
	}
	if int64(len(respBody)) > maxHorizonResponseBytes {
		c.observeRequest(path, "oversize")
		return nil, fmt.Errorf("horizon %s %s response exceeds %d bytes", method, path, maxHorizonResponseBytes)
	}
	c.observeRequest(path, statusLabel(resp.StatusCode))
	if resp.StatusCode >= 400 {
		// Surface a structured error carrying the HTTP status code plus,
		// when Horizon returned a recognised JSON error envelope, only its
		// named fields (error/message/title/detail). The raw body is never
		// copied verbatim; each field is truncated so an upstream cannot
		// flood SPIRE logs through this channel.
		hse := &httpStatusError{method: method, path: path, code: resp.StatusCode}
		hse.parseHorizonErrorEnvelope(respBody)
		return nil, hse
	}
	return respBody, nil
}

// observeRequest is a nil-safe metrics increment helper.
func (c *horizonAPIClient) observeRequest(path, status string) {
	if c.metrics != nil {
		c.metrics.observeHorizonRequest(path, status)
	}
}

// statusLabel converts an HTTP status code into a coarse Prometheus label.
// Cardinality is bounded to a handful of buckets so the metric series count
// does not explode under attack.
func statusLabel(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "2xx"
	case code >= 300 && code < 400:
		return "3xx"
	case code >= 400 && code < 500:
		return "4xx"
	case code >= 500 && code < 600:
		return "5xx"
	default:
		return "other"
	}
}

// contextKey is the unexported type used for request-scoped values in this
// package, following the std-lib convention.
type contextKey int

const (
	contextKeyRequestID contextKey = iota
)

// withRequestID returns a context that carries the supplied correlation ID.
// Adapter callers retrieve it via requestIDFromContext to set the
// X-Request-Id header on outbound HTTP requests.
func withRequestID(parent context.Context, id string) context.Context {
	if id == "" {
		return parent
	}
	return context.WithValue(parent, contextKeyRequestID, id)
}

func requestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(contextKeyRequestID).(string); ok {
		return v
	}
	return ""
}

// buildSubmitEnrollPayload converts the internal EnrollRequest into the JSON
// shape Horizon's /requests/submit expects for a WebRA enroll workflow.
func buildSubmitEnrollPayload(req EnrollRequest) map[string]any {
	template := map[string]any{
		"csr": req.CSRPEM,
	}
	if len(req.Subject) > 0 {
		subject := make([]map[string]any, 0, len(req.Subject))
		for _, s := range req.Subject {
			subject = append(subject, map[string]any{
				"element": s.Element,
				"type":    s.Type,
				"value":   s.Value,
			})
		}
		template["subject"] = subject
	}
	if req.Owner != "" {
		template["owner"] = map[string]any{"value": req.Owner}
	}
	if req.Team != "" {
		template["team"] = map[string]any{"value": req.Team}
	}
	if req.ContactEmail != "" {
		template["contactEmail"] = map[string]any{"value": req.ContactEmail}
	}
	if len(req.Labels) > 0 {
		labels := make([]map[string]any, 0, len(req.Labels))
		for k, v := range req.Labels {
			labels = append(labels, map[string]any{"label": k, "value": v})
		}
		template["labels"] = labels
	}

	return map[string]any{
		"module":   "webra",
		"workflow": "enroll",
		"profile":  req.Profile,
		"template": template,
	}
}

// decodeEnrollResponse parses the small subset of Horizon's request response
// the plugin cares about (id, status, certificate PEM, certificate id).
func decodeEnrollResponse(body []byte) (*EnrollResult, error) {
	var raw struct {
		ID          string `json:"_id"`
		Status      string `json:"status"`
		Certificate *struct {
			ID          string `json:"_id"`
			Certificate string `json:"certificate"`
		} `json:"certificate"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode enroll response: %w", err)
	}
	res := &EnrollResult{Status: raw.Status}
	if raw.Certificate != nil {
		res.CertificateID = raw.Certificate.ID
		res.CertificatePEM = raw.Certificate.Certificate
	}
	return res, nil
}

// decodeChainResponse extracts the chain PEMs returned by /rfc5280/tc.
// Horizon's response is an array of objects each with a `pem` field.
func decodeChainResponse(body []byte) ([]string, error) {
	var entries []struct {
		PEM string `json:"pem"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("decode chain response: %w", err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.PEM != "" {
			out = append(out, e.PEM)
		}
	}
	return out, nil
}
