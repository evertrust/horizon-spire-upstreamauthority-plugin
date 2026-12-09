// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/horizon-go/v2/utils"
)

// Route labels of the Horizon operations the plugin calls. Metrics and error
// messages name the operation, never the concrete path: the trust-chain GET
// carries the whole leaf PEM in its path.
const (
	routeRequestSubmit = "/api/v1/requests/submit"
	routeTrustChain    = "/api/v1/rfc5280/tc"
	routeTrustChainPEM = "/api/v1/rfc5280/tc/{pem}"
)

// userAgent identifies the plugin to Horizon in place of horizon-go's
// generator default.
const userAgent = "horizon-spire-upstreamauthority-plugin"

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

// SubjectElement is one entry of a Horizon Subject DN template. Element names
// the DN attribute and its 1-based index, such as "cn.1" or "ou.2".
type SubjectElement struct {
	Element string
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

	// Lenient is set when a Horizon response did not match its horizon-go
	// model and the plugin read only the fields it needs from it instead.
	// The enrollment is not failed for it, because Horizon has already
	// issued by then; the plugin logs it so the mismatch gets noticed.
	Lenient bool
}

// Client is the surface the plugin uses to talk to Horizon. It is small on
// purpose: fakes used in unit tests only need to satisfy this method.
type Client interface {
	// SubmitEnroll submits a WebRA enroll request and returns the issued
	// certificate plus its chain, fetched from /api/v1/rfc5280/tc.
	SubmitEnroll(ctx context.Context, req EnrollRequest) (*EnrollResult, error)
}

// horizonAPIClient implements Client on the horizon-go generated API client.
// It adds what the generated client does not do: retries that never resend
// an enrollment, a bound on response size, metrics, correlation IDs, and
// error messages that keep only sanitised fields of a Horizon error body.
type horizonAPIClient struct {
	api *horizon.APIClient

	// serviceAccount is set with service_account_auth. horizon-go reads its
	// token through the request context on every request.
	serviceAccount *serviceAccountAuth

	// Optional resilience and observability: when nil, calls fall back to a
	// no-retry, no-metrics behaviour so unit tests bypassing the plugin do
	// not need to wire these up.
	retry   *retryPolicy
	metrics *metricsServer
}

// operation runs one horizon-go call and returns its HTTP response and
// error. The decoded value, if any, is captured by the closure.
type operation func(ctx context.Context) (*http.Response, error)

// newHorizonAPIClientWithObservability is the production constructor used by
// Plugin.Configure. cfg carries the transport and authentication built by
// buildPrimaryAuth and is not modified. serviceAccount is nil unless
// service_account_auth is set; retry and metrics may be nil to disable each
// feature.
func newHorizonAPIClientWithObservability(cfg *horizon.Configuration, serviceAccount *serviceAccountAuth, retry *retryPolicy, metrics *metricsServer) (Client, error) {
	if cfg == nil {
		return nil, errors.New("horizon configuration is nil")
	}
	if cfg.HTTPClient == nil {
		return nil, errors.New("horizon configuration has no HTTPClient")
	}
	if len(cfg.Servers) == 0 {
		return nil, errors.New("horizon configuration has no server URL")
	}
	if cfg.Debug {
		// horizon-go dumps every request and response to the standard
		// logger in debug mode, credentials included.
		return nil, errors.New("horizon configuration has Debug set, which would log credentials")
	}

	// Wrap the transport last: horizon-go's SetCertAuth, applied by
	// buildPrimaryAuth, expects HTTPClient.Transport to be an *http.Transport.
	base := cfg.HTTPClient.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	hc := *cfg.HTTPClient
	hc.Transport = &horizonTransport{base: base}
	// Never follow a redirect. The credentials ride in X-API-* headers,
	// which net/http forwards to whatever host a redirect names, from https
	// to plain http included; a client certificate would be offered there
	// too. The 3xx comes back as an httpStatusError and is not retried.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	apiCfg := *cfg
	apiCfg.HTTPClient = &hc
	apiCfg.UserAgent = userAgent
	// The configured endpoint is authoritative: horizon-go's Scheme and Host
	// would otherwise override its scheme and host on every request, and
	// NewConfiguration defaults Scheme to "https".
	apiCfg.Scheme = ""
	apiCfg.Host = ""
	apiCfg.Servers = horizon.ServerConfigurations{{URL: strings.TrimRight(cfg.Servers[0].URL, "/")}}

	return &horizonAPIClient{
		api:            horizon.NewAPIClient(&apiCfg),
		serviceAccount: serviceAccount,
		retry:          retry,
		metrics:        metrics,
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
// each failed SPIRE attempt can still leave one issued certificate in Horizon;
// the errors that mean so (chainFetchError, unreadableResponseError,
// requestSentError) open the mint breaker, which bounds those attempts.
// For the same reason a response the horizon-go model rejects is read
// leniently rather than failed: see enrollResult.
func (c *horizonAPIClient) SubmitEnroll(ctx context.Context, req EnrollRequest) (*EnrollResult, error) {
	ctx = c.withAuth(ctx)
	body := models.WebRAEnrollRequestOnSubmitAsRequestSubmitRequest(buildSubmitEnrollRequest(req))

	var typed *models.RequestSubmit201Response
	undecoded, err := c.submit(ctx, routeRequestSubmit, func(ctx context.Context) (*http.Response, error) {
		v, resp, err := c.api.RequestAPI.RequestSubmit(ctx).RequestSubmitRequest(body).Execute()
		typed = v
		return resp, err
	})
	if err != nil {
		return nil, fmt.Errorf("submit enroll: %w", err)
	}

	result, err := enrollResult(typed, undecoded)
	if err != nil {
		return nil, &unreadableResponseError{err: err}
	}

	if result.Status == "approved" || result.Status == "completed" {
		chain, lenient, err := c.fetchChain(ctx, result.CertificatePEM)
		if err != nil {
			return nil, &chainFetchError{certID: result.CertificateID, err: err}
		}
		result.ChainPEM = chain
		result.Lenient = result.Lenient || lenient
	}
	return result, nil
}

// withAuth attaches the service account, when configured, to ctx. horizon-go
// reads the token for each request it prepares, so a token rotated in place
// is picked up, and a token that cannot be read fails the attempt before
// anything is sent.
func (c *horizonAPIClient) withAuth(ctx context.Context) context.Context {
	if c.serviceAccount == nil {
		return ctx
	}
	return horizon.WithServiceAccount(ctx, c.serviceAccount.name, c.serviceAccount.token)
}

// fetchChain returns the trust chain of leafPEM and whether it had to be read
// leniently.
func (c *horizonAPIClient) fetchChain(ctx context.Context, leafPEM string) ([]string, bool, error) {
	if leafPEM == "" {
		return nil, false, errors.New("empty leaf PEM")
	}
	// Horizon's POST /api/v1/rfc5280/tc expects multipart/form-data with the
	// leaf PEM under an "x509" form field. The path-parameter GET form
	// remains available as a fallback when the multipart upload route is
	// blocked (404 or 405) on a stripped-down deployment.
	var typed []models.CFCertificateResponse
	undecoded, err := c.do(ctx, http.MethodPost, routeTrustChain, func(ctx context.Context) (*http.Response, error) {
		v, resp, err := c.api.Rfc5280API.Rfc5280TcFile(ctx).X509([]byte(leafPEM)).Order(trustChainOrder).Execute()
		typed = v
		return resp, err
	})
	if err != nil {
		var hse *httpStatusError
		if !errors.As(err, &hse) || (hse.code != http.StatusNotFound && hse.code != http.StatusMethodNotAllowed) {
			return nil, false, err
		}
		// GET fallback embeds the URL-encoded PEM in the request line. Cap
		// at maxChainGETPathBytes so a large leaf certificate cannot produce
		// a request that proxies (or Horizon itself) silently truncate or
		// reject with 414. Typical leaf PEMs are well under this bound.
		// horizon-go escapes the path parameter the same way.
		if n := len(url.PathEscape(leafPEM)); n > maxChainGETPathBytes {
			return nil, false, fmt.Errorf("trust chain GET fallback path %d bytes exceeds %d byte limit; multipart POST returned %w", n, maxChainGETPathBytes, err)
		}
		undecoded, err = c.do(ctx, http.MethodGet, routeTrustChainPEM, func(ctx context.Context) (*http.Response, error) {
			v, resp, err := c.api.Rfc5280API.Rfc5280TcPem(ctx, leafPEM).Order(trustChainOrder).Execute()
			typed = v
			return resp, err
		})
		if err != nil {
			return nil, false, err
		}
	}
	return chainResult(typed, undecoded)
}

// trustChainOrder asks Horizon for the issuers of the leaf only, from its
// issuer up to the root. Horizon's default order, "ltr", starts the chain
// with the leaf itself (read in 2.7.0 and in the latest patch of every minor
// from 2.7 to 2.11), which SPIRE would then receive twice.
const trustChainOrder = "iltr"

// maxChainGETPathBytes bounds the URL-encoded PEM length on the GET fallback
// path. 6 KiB sits comfortably below the typical 8 KiB request-line limit on
// nginx and similar reverse proxies while leaving room for the route prefix.
const maxChainGETPathBytes = 6 * 1024

// do runs a read-only operation under the retry policy. Transient failures
// are retried with jittered backoff before the error is returned. Requests
// Horizon must not process twice go through submit instead.
func (c *horizonAPIClient) do(ctx context.Context, method, route string, op operation) ([]byte, error) {
	var undecoded []byte
	err := c.withRetry(ctx, func(ctx context.Context) error {
		var err error
		undecoded, err = c.call(ctx, method, route, op)
		return err
	})
	return undecoded, err
}

// submit runs a POST Horizon must not process twice, such as a WebRA enroll
// submission. A failure is retried only while the request has not reached
// the wire (DNS, dial, TLS handshake, proxy CONNECT). Once the transport has
// written the request headers, a failure is wrapped in requestSentError and
// returned as is, because Horizon may already have acted on it. WroteHeaders
// fires when the headers are handed to the connection's buffered writer,
// possibly before they are flushed, so the check errs towards treating a
// request as sent. horizon-go attaches the context to the request it builds,
// so the trace reaches the transport.
func (c *horizonAPIClient) submit(ctx context.Context, route string, op operation) ([]byte, error) {
	var undecoded []byte
	err := c.withRetry(ctx, func(ctx context.Context) error {
		// Declared per attempt so a retry never inherits an earlier
		// attempt's flag. The transport calls the hook from its own
		// goroutine.
		var sent atomic.Bool
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			WroteHeaders: func() { sent.Store(true) },
		})
		var err error
		undecoded, err = c.call(ctx, http.MethodPost, route, op)
		if err != nil && sent.Load() {
			return &requestSentError{err: err}
		}
		return err
	})
	return undecoded, err
}

// withRetry runs attempt under the retry policy when one is configured.
func (c *horizonAPIClient) withRetry(ctx context.Context, attempt func(context.Context) error) error {
	if c.retry != nil {
		return c.retry.run(ctx, attempt)
	}
	return attempt(ctx)
}

// call performs a single attempt of op and maps its outcome onto the
// plugin's errors. Every attempt is counted in the metrics under its route.
// An error status becomes an httpStatusError that keeps only the sanitised
// fields of a Horizon error envelope, never the raw body. When the exchange
// succeeded but horizon-go could not decode the body into its model, call
// returns the body so the caller can read it leniently.
func (c *horizonAPIClient) call(ctx context.Context, method, route string, op operation) ([]byte, error) {
	resp, err := op(ctx)
	if resp != nil {
		// horizon-go has already read and closed the body and left a
		// buffered copy in its place; closing that is harmless.
		defer resp.Body.Close()
	}
	if err == nil {
		c.observeRequest(route, statusLabel(resp.StatusCode))
		return nil, nil
	}
	if errors.Is(err, errResponseTooLarge) {
		c.observeRequest(route, "oversize")
		return nil, fmt.Errorf("horizon %s %s response exceeds %d bytes", method, route, maxHorizonResponseBytes)
	}
	var apiErr *horizon.GenericOpenAPIError
	if resp == nil || !errors.As(err, &apiErr) {
		// The request could not be prepared (such as a service-account
		// token that cannot be read), never got a response, or its body
		// could not be read. Transport errors keep their type so the retry
		// policy can classify them.
		c.observeRequest(route, "error")
		err = withRouteNotURL(err, route)
		if resp != nil {
			return nil, fmt.Errorf("read response body: %w", err)
		}
		return nil, err
	}
	c.observeRequest(route, statusLabel(resp.StatusCode))
	if resp.StatusCode >= http.StatusMultipleChoices {
		hse := &httpStatusError{method: method, path: route, code: resp.StatusCode}
		hse.parseHorizonErrorEnvelope(apiErr.Body())
		return nil, hse
	}
	if len(apiErr.Body()) == 0 {
		return nil, fmt.Errorf("horizon %s %s: %w", method, route, err)
	}
	return apiErr.Body(), nil
}

// withRouteNotURL replaces the request URL that net/http puts in a
// transport error (*url.Error) with the route template. The concrete URL can
// carry a certificate (the trust-chain GET fallback puts the leaf PEM in the
// path), and the route is enough to tell which call failed. The wrapped error
// is kept, so the retry policy still classifies timeouts and TLS failures.
func withRouteNotURL(err error, route string) error {
	if top, ok := err.(*url.Error); ok {
		return &url.Error{Op: top.Op, URL: route, Err: top.Err}
	}
	var nested *url.Error
	if errors.As(err, &nested) {
		nested.URL = route
	}
	return err
}

// observeRequest is a nil-safe metrics increment helper.
func (c *horizonAPIClient) observeRequest(route, status string) {
	if c.metrics != nil {
		c.metrics.observeHorizonRequest(route, status)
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
// horizonTransport reads it via requestIDFromContext to set the X-Request-Id
// header on outbound HTTP requests.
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

// buildSubmitEnrollRequest converts the internal EnrollRequest into the
// horizon-go model of a WebRA enroll submission. The models are filled field
// by field rather than through their constructors, which add defaults
// (asynchronous, dryRun) the plugin has never sent.
func buildSubmitEnrollRequest(req EnrollRequest) *models.WebRAEnrollRequestOnSubmit {
	template := models.WebRAEnrollRequestTemplate{}
	template.SetCsr(req.CSRPEM)
	if len(req.Subject) > 0 {
		subject := make([]models.IndexedDNElement, 0, len(req.Subject))
		for _, s := range req.Subject {
			subject = append(subject, models.IndexedDNElement{
				Element: s.Element,
				Value:   *utils.NewNullableString(utils.PtrString(s.Value)),
			})
		}
		template.SetSubject(subject)
	}
	if req.Owner != "" {
		template.SetOwner(models.CertificateOwnerElement{Value: *utils.NewNullableString(utils.PtrString(req.Owner))})
	}
	if req.Team != "" {
		template.SetTeam(models.CertificateTeamElement{Value: *utils.NewNullableString(utils.PtrString(req.Team))})
	}
	if req.ContactEmail != "" {
		template.SetContactEmail(models.CertificateContactEmailElement{Value: *utils.NewNullableString(utils.PtrString(req.ContactEmail))})
	}
	if len(req.Labels) > 0 {
		labels := make([]models.RequestLabelElement, 0, len(req.Labels))
		// Sorted so the request body does not depend on map order.
		for _, k := range slices.Sorted(maps.Keys(req.Labels)) {
			labels = append(labels, models.RequestLabelElement{
				Label: k,
				Value: *utils.NewNullableString(utils.PtrString(req.Labels[k])),
			})
		}
		template.SetLabels(labels)
	}

	return &models.WebRAEnrollRequestOnSubmit{
		Module:   "webra",
		Workflow: "enroll",
		Profile:  req.Profile,
		Template: template,
	}
}

// enrollResult reads the submit response. The horizon-go model is used when
// it decoded. When its decoder rejected the body (a field the model requires
// is missing, a status value it does not know), the plugin falls back to the
// few fields it needs: Horizon has already issued by then, and failing would
// make SPIRE submit a new request for a certificate that already exists.
func enrollResult(typed *models.RequestSubmit201Response, undecoded []byte) (*EnrollResult, error) {
	if undecoded != nil {
		res, err := decodeEnrollResponse(undecoded)
		if err != nil {
			return nil, err
		}
		res.Lenient = true
		return res, nil
	}
	if typed == nil {
		return nil, errors.New("decode enroll response: empty response body")
	}
	r := typed.WebRAEnrollRequestOnSubmitResponse
	if r == nil {
		return nil, errors.New("decode enroll response: Horizon did not answer with a WebRA enroll request")
	}
	res := &EnrollResult{Status: string(r.Status)}
	if cert := r.Certificate.Get(); cert != nil {
		res.CertificateID = cert.Id
		res.CertificatePEM = cert.Certificate
	}
	return res, nil
}

// chainResult reads the trust-chain response, leniently when the horizon-go
// model rejected it, for the same reason as enrollResult.
func chainResult(typed []models.CFCertificateResponse, undecoded []byte) ([]string, bool, error) {
	if undecoded != nil {
		chain, err := decodeChainResponse(undecoded)
		return chain, true, err
	}
	if typed == nil {
		return nil, false, errors.New("decode chain response: empty response body")
	}
	out := make([]string, 0, len(typed))
	for _, e := range typed {
		if e.Pem != "" {
			out = append(out, e.Pem)
		}
	}
	return out, false, nil
}

// decodeEnrollResponse parses the small subset of Horizon's request response
// the plugin cares about (id, status, certificate PEM, certificate id). It is
// the lenient fallback of enrollResult.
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

// decodeChainResponse extracts the chain PEMs returned by /rfc5280/tc. It is
// the lenient fallback of chainResult. Horizon's response is an array of
// objects each with a `pem` field.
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
