// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/stretchr/testify/require"

	"github.com/evertrust/horizon-spire-upstreamauthority-plugin/internal/testutil"
)

func TestHTTPStatusErrorWithoutEnvelope(t *testing.T) {
	e := &httpStatusError{method: "POST", path: "/api/v1/requests/submit", code: 500}
	got := e.Error()
	want := "horizon POST /api/v1/requests/submit returned HTTP 500"
	if got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

func TestParseHorizonErrorEnvelopeFullPayload(t *testing.T) {
	body := []byte(`{"error":"REQ-002","message":"Invalid Request","title":"Invalid Request","detail":"SAN Element: 'URI' must have at least 1 value(s), found 0","status":400}`)
	e := &httpStatusError{method: "POST", path: "/api/v1/requests/submit", code: 400}
	e.parseHorizonErrorEnvelope(body)

	if e.errorCode != "REQ-002" {
		t.Errorf("errorCode = %q, want REQ-002", e.errorCode)
	}
	if e.detail != "SAN Element: 'URI' must have at least 1 value(s), found 0" {
		t.Errorf("detail = %q", e.detail)
	}

	got := e.Error()
	if !strings.Contains(got, "REQ-002") {
		t.Errorf("Error() missing error code: %q", got)
	}
	if !strings.Contains(got, "SAN Element") {
		t.Errorf("Error() missing detail: %q", got)
	}
	if !strings.Contains(got, "HTTP 400") {
		t.Errorf("Error() missing status code: %q", got)
	}
}

func TestParseHorizonErrorEnvelopePrefersDetailOverMessage(t *testing.T) {
	body := []byte(`{"error":"E","message":"M","title":"T","detail":"D"}`)
	e := &httpStatusError{code: 400}
	e.parseHorizonErrorEnvelope(body)
	if !strings.HasSuffix(e.Error(), "E: D") {
		t.Errorf("expected suffix \"E: D\", got %q", e.Error())
	}
}

func TestParseHorizonErrorEnvelopeFallsBackToMessage(t *testing.T) {
	body := []byte(`{"error":"E","message":"M","title":"T"}`)
	e := &httpStatusError{code: 400}
	e.parseHorizonErrorEnvelope(body)
	if !strings.HasSuffix(e.Error(), "E: M") {
		t.Errorf("expected suffix \"E: M\", got %q", e.Error())
	}
}

func TestParseHorizonErrorEnvelopeFallsBackToTitle(t *testing.T) {
	body := []byte(`{"error":"E","title":"T"}`)
	e := &httpStatusError{code: 400}
	e.parseHorizonErrorEnvelope(body)
	if !strings.HasSuffix(e.Error(), "E: T") {
		t.Errorf("expected suffix \"E: T\", got %q", e.Error())
	}
}

func TestParseHorizonErrorEnvelopeNonJSON(t *testing.T) {
	body := []byte("plain text error from a reverse proxy")
	e := &httpStatusError{method: "GET", path: "/x", code: 502}
	e.parseHorizonErrorEnvelope(body)
	if e.errorCode != "" || e.message != "" || e.detail != "" || e.title != "" {
		t.Errorf("expected no envelope fields populated, got %+v", e)
	}
	if e.Error() != "horizon GET /x returned HTTP 502" {
		t.Errorf("Error() leaked plain-text body: %q", e.Error())
	}
}

func TestParseHorizonErrorEnvelopeEmptyBody(t *testing.T) {
	e := &httpStatusError{method: "GET", path: "/x", code: 504}
	e.parseHorizonErrorEnvelope(nil)
	if e.Error() != "horizon GET /x returned HTTP 504" {
		t.Errorf("unexpected Error(): %q", e.Error())
	}
}

func TestParseHorizonErrorEnvelopeOversizeBodyIgnored(t *testing.T) {
	// 64 KiB cap; exceed it slightly with a syntactically valid envelope.
	huge := `{"error":"E","detail":"` + strings.Repeat("x", 64*1024) + `"}`
	e := &httpStatusError{code: 400}
	e.parseHorizonErrorEnvelope([]byte(huge))
	if e.detail != "" || e.errorCode != "" {
		t.Errorf("oversize body should be ignored, got %+v", e)
	}
}

func TestParseHorizonErrorEnvelopeTruncatesLongField(t *testing.T) {
	big := strings.Repeat("d", horizonErrorBodyFieldMax+50)
	body := []byte(`{"error":"E","detail":"` + big + `"}`)
	e := &httpStatusError{code: 400}
	e.parseHorizonErrorEnvelope(body)
	if !strings.HasSuffix(e.detail, "...(truncated)") {
		t.Errorf("expected detail to be truncated, got len=%d", len(e.detail))
	}
}

func TestParseHorizonErrorEnvelopeArrayBodyIgnored(t *testing.T) {
	body := []byte(`["not","an","object"]`)
	e := &httpStatusError{code: 400}
	e.parseHorizonErrorEnvelope(body)
	if e.errorCode != "" || e.detail != "" {
		t.Errorf("array body should not populate fields, got %+v", e)
	}
}

func TestEnvelopeSuffixCodeOnly(t *testing.T) {
	body := []byte(`{"error":"REQ-042"}`)
	e := &httpStatusError{method: "POST", path: "/x", code: 400}
	e.parseHorizonErrorEnvelope(body)
	if !strings.HasSuffix(e.Error(), "HTTP 400: REQ-042") {
		t.Errorf("expected suffix \"HTTP 400: REQ-042\", got %q", e.Error())
	}
}

func TestEnvelopeSuffixMessageOnlyNoCode(t *testing.T) {
	body := []byte(`{"message":"M"}`)
	e := &httpStatusError{method: "POST", path: "/x", code: 400}
	e.parseHorizonErrorEnvelope(body)
	if !strings.HasSuffix(e.Error(), "HTTP 400: M") {
		t.Errorf("expected suffix \"HTTP 400: M\", got %q", e.Error())
	}
}

func TestEnvelopeSuffixEmptyJSONObject(t *testing.T) {
	body := []byte(`{}`)
	e := &httpStatusError{method: "POST", path: "/x", code: 400}
	e.parseHorizonErrorEnvelope(body)
	if e.Error() != "horizon POST /x returned HTTP 400" {
		t.Errorf("empty object should produce no suffix, got %q", e.Error())
	}
}

func TestSanitizeFieldStripsControlChars(t *testing.T) {
	// Build a payload that carries real control characters inside the detail
	// field via json.Marshal so the JSON itself is always well-formed.
	hostile := "line1\nlevel=error msg=spoofed\x1b[31mred\x1b[0m\ttab"
	body, err := json.Marshal(map[string]string{"error": "E", "detail": hostile})
	if err != nil {
		t.Fatalf("marshal hostile payload: %v", err)
	}
	e := &httpStatusError{method: "POST", path: "/x", code: 400}
	e.parseHorizonErrorEnvelope(body)
	for _, bad := range []string{"\n", "\r", "\x1b", "\t"} {
		if strings.Contains(e.detail, bad) {
			t.Errorf("control character %q survived sanitization: %q", bad, e.detail)
		}
	}
	if !strings.Contains(e.detail, "line1") || !strings.Contains(e.detail, "tab") {
		t.Errorf("visible content lost in sanitization: %q", e.detail)
	}
	if strings.ContainsAny(e.Error(), "\r\n") {
		t.Errorf("Error() leaked newline into log line: %q", e.Error())
	}
}

func TestSanitizeFieldUTF8Truncation(t *testing.T) {
	// Use a multi-byte rune ("é" = 0xC3 0xA9, 2 bytes) so a naive byte slice
	// at the cap boundary could split it. Pad with enough bytes that the cut
	// lands inside a rune.
	prefix := strings.Repeat("a", horizonErrorBodyFieldMax-1)
	big := prefix + strings.Repeat("é", 50)
	body, err := json.Marshal(map[string]string{"detail": big})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	e := &httpStatusError{code: 400}
	e.parseHorizonErrorEnvelope(body)
	if !strings.HasSuffix(e.detail, "...(truncated)") {
		t.Fatalf("expected truncation marker, got %q", e.detail[len(e.detail)-32:])
	}
	if !utf8.ValidString(e.detail) {
		t.Errorf("truncation produced invalid UTF-8: %q", e.detail)
	}
}

func TestSanitizeFieldDropsInvalidUTF8(t *testing.T) {
	// JSON does not normally carry invalid UTF-8 (json.Unmarshal replaces
	// invalid bytes with U+FFFD), but exercise sanitizeField directly to
	// confirm its second line of defence.
	got := sanitizeField("ok\xff\xfe end")
	if !utf8.ValidString(got) {
		t.Errorf("sanitizeField returned invalid UTF-8: %q", got)
	}
}

// noSleepRetryPolicy allows maxRetries retries without sleeping for real.
func noSleepRetryPolicy(maxRetries int) *retryPolicy {
	clock := newFakeClock()
	return &retryPolicy{
		maxRetries: maxRetries,
		baseDelay:  time.Millisecond,
		now:        clock.now,
		sleep:      clock.sleep,
		jitter:     fixedJitter(0),
	}
}

// newTestClient builds the production client against baseURL on top of hc.
func newTestClient(t *testing.T, hc *http.Client, baseURL string, retry *retryPolicy, metrics *metricsServer) *horizonAPIClient {
	t.Helper()
	cfg := horizon.NewConfiguration()
	cfg.HTTPClient = hc
	cfg.Servers = horizon.ServerConfigurations{{URL: baseURL}}
	c, err := newHorizonAPIClientWithObservability(cfg, nil, retry, metrics)
	require.NoError(t, err)
	return c.(*horizonAPIClient)
}

// requestSeries returns the horizon_spire_horizon_request_total series of m,
// keyed by "route status".
func requestSeries(t *testing.T, m *metricsServer) map[string]float64 {
	t.Helper()
	families, err := m.registry.Gather()
	require.NoError(t, err)
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "horizon_spire_horizon_request_total" {
			continue
		}
		for _, metric := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range metric.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			out[labels["path"]+" "+labels["status"]] = metric.GetCounter().GetValue()
		}
	}
	return out
}

// requestCount returns the request counter of route and status.
func requestCount(t *testing.T, m *metricsServer, route, status string) float64 {
	t.Helper()
	return requestSeries(t, m)[route+" "+status]
}

// testEnrollRequest is an enrollment carrying a real CSR, which FakeHorizon
// signs.
func testEnrollRequest(t *testing.T) EnrollRequest {
	t.Helper()
	return EnrollRequest{Profile: "spire-intermediate-ca", CSRPEM: pemFromCSRBytes(mintCSR(t, "example.org"))}
}

// The blocker this guards: Horizon issues, the HTTP client times out waiting
// for the response, and a resent CSR would issue a second CA certificate.
func TestSubmitEnrollNotResentAfterClientTimeout(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		// Draining the body lets the server notice the client hanging up;
		// release bounds the wait if it does not.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // runs before srv.Close

	hc := srv.Client()
	hc.Timeout = 50 * time.Millisecond
	c := newTestClient(t, hc, srv.URL, noSleepRetryPolicy(3), nil)

	_, err := c.SubmitEnroll(context.Background(), EnrollRequest{})
	var sent *requestSentError
	require.ErrorAs(t, err, &sent)
	require.Equal(t, int32(1), hits.Load(), "a submission that reached Horizon must not be resent")
}

// A redirect from the endpoint is answered as an error, never followed: the
// credentials headers would go to the host it names.
func TestRedirectIsNotFollowed(t *testing.T) {
	t.Parallel()

	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	t.Cleanup(other.Close)
	var calls atomic.Int32
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirecting.Close)

	c := newTestClient(t, &http.Client{}, redirecting.URL, noSleepRetryPolicy(3), nil)
	_, err := c.SubmitEnroll(context.Background(), testEnrollRequest(t))

	var hse *httpStatusError
	require.ErrorAs(t, err, &hse)
	require.Equal(t, http.StatusTemporaryRedirect, hse.code)
	require.Zero(t, elsewhere.Load(), "the redirect target must never be contacted")
	require.Equal(t, int32(1), calls.Load(), "a redirect is not retried")
}

func TestSubmitEnrollRetriedWhenNeverSent(t *testing.T) {
	t.Parallel()

	var dials atomic.Int32
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
		},
	}}
	c := newTestClient(t, hc, "http://horizon.invalid", noSleepRetryPolicy(3), nil)

	_, err := c.SubmitEnroll(context.Background(), EnrollRequest{})
	require.Error(t, err)
	var sent *requestSentError
	require.False(t, errors.As(err, &sent))
	require.Equal(t, int32(4), dials.Load(), "a request that never left must be retried")
}

func TestTrustChainFetchRetriedOn5xx(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"pem":"chain"}]`))
	}))
	t.Cleanup(srv.Close)
	c := newTestClient(t, srv.Client(), srv.URL, noSleepRetryPolicy(3), nil)

	chain, _, err := c.fetchChain(context.Background(), "leaf")
	require.NoError(t, err)
	require.Equal(t, []string{"chain"}, chain)
	require.Equal(t, int32(2), hits.Load())
}

// A response complete per the horizon-go models is read through the models.
func TestSubmitEnrollReadsTypedResponses(t *testing.T) {
	t.Parallel()
	fh := testutil.NewFakeHorizon(t)
	c := newTestClient(t, &http.Client{}, fh.URL(), nil, nil)

	res, err := c.SubmitEnroll(context.Background(), testEnrollRequest(t))
	require.NoError(t, err)
	require.False(t, res.Lenient, "a spec-complete response must decode through the model")
	require.Equal(t, "approved", res.Status)
	require.Equal(t, "cert-1", res.CertificateID)
	require.Contains(t, res.CertificatePEM, "BEGIN CERTIFICATE")
	require.Equal(t, res.CertificatePEM, fh.LastTCLeaf, "the multipart upload must carry the leaf")
	require.Equal(t, "iltr", fh.LastTCOrder, "the default order would put the leaf in the chain")
	require.Equal(t, []string{testutil.EncodePEM(fh.Intermediate.Raw), testutil.EncodePEM(fh.Root.Raw)}, res.ChainPEM,
		"the chain holds the issuers only, leaf to root")
}

// By the time the submit response arrives Horizon has issued. A response the
// horizon-go model rejects must still yield the certificate, or SPIRE would
// submit again and Horizon would issue a duplicate.
func TestSubmitEnrollFallsBackWhenModelRejectsResponse(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		setup      func(*testutil.FakeHorizon)
		wantStatus string
		wantChain  bool
	}{
		{
			name:       "only the fields the plugin reads",
			setup:      func(fh *testutil.FakeHorizon) { fh.MinimalResponses = true },
			wantStatus: "approved",
			wantChain:  true,
		},
		{
			name:       "a field the model requires is missing",
			setup:      func(fh *testutil.FakeHorizon) { fh.OmitSubmitField = "registrationDate" },
			wantStatus: "approved",
			wantChain:  true,
		},
		{
			name:       "a status the model does not know",
			setup:      func(fh *testutil.FakeHorizon) { fh.SubmitStatus = "issued" },
			wantStatus: "issued",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fh := testutil.NewFakeHorizon(t)
			tc.setup(fh)
			c := newTestClient(t, &http.Client{}, fh.URL(), nil, nil)

			res, err := c.SubmitEnroll(context.Background(), testEnrollRequest(t))
			require.NoError(t, err)
			require.True(t, res.Lenient)
			require.Equal(t, tc.wantStatus, res.Status)
			require.Contains(t, res.CertificatePEM, "BEGIN CERTIFICATE")
			if tc.wantChain {
				require.Len(t, res.ChainPEM, 2)
			}
		})
	}
}

// The typed request must put on the wire exactly what the plugin sent before
// it used the horizon-go models, and nothing the models default (dryRun,
// asynchronous).
func TestSubmitEnrollRequestBody(t *testing.T) {
	t.Parallel()
	fh := testutil.NewFakeHorizon(t)
	c := newTestClient(t, &http.Client{}, fh.URL(), nil, nil)
	req := testEnrollRequest(t)
	req.Subject = []SubjectElement{{Element: "cn.1", Value: "spire-intermediate"}, {Element: "ou.1", Value: ""}}
	req.Owner = "owner-1"
	req.Team = "team-1"
	req.ContactEmail = "spire@example.org"
	req.Labels = map[string]string{"zeta": "2", "alpha": "1"}

	_, err := c.SubmitEnroll(context.Background(), req)
	require.NoError(t, err)

	want := map[string]any{
		"module":   "webra",
		"workflow": "enroll",
		"profile":  "spire-intermediate-ca",
		"template": map[string]any{
			"csr": req.CSRPEM,
			"subject": []any{
				map[string]any{"element": "cn.1", "value": "spire-intermediate"},
				map[string]any{"element": "ou.1", "value": ""},
			},
			"owner":        map[string]any{"value": "owner-1"},
			"team":         map[string]any{"value": "team-1"},
			"contactEmail": map[string]any{"value": "spire@example.org"},
			"labels": []any{
				map[string]any{"label": "alpha", "value": "1"},
				map[string]any{"label": "zeta", "value": "2"},
			},
		},
	}
	require.Equal(t, want, fh.LastSubmitBody)
}

// The GET fallback carries the leaf PEM in its path. Metrics and errors must
// name the route, or every new leaf would open a new metric series.
func TestTrustChainFallbackLabelsTheRoute(t *testing.T) {
	t.Parallel()
	fh := testutil.NewFakeHorizon(t)
	fh.TCPostStatusCode = http.StatusNotFound
	m, err := newMetricsServer("", nil)
	require.NoError(t, err)
	c := newTestClient(t, &http.Client{}, fh.URL(), nil, m)

	res, err := c.SubmitEnroll(context.Background(), testEnrollRequest(t))
	require.NoError(t, err)
	require.Equal(t, res.CertificatePEM, fh.LastTCLeaf, "the GET path must carry the leaf")
	require.Equal(t, "iltr", fh.LastTCOrder, "the default order would put the leaf in the chain")
	require.Equal(t, []string{testutil.EncodePEM(fh.Intermediate.Raw), testutil.EncodePEM(fh.Root.Raw)}, res.ChainPEM)

	require.InDelta(t, 1, requestCount(t, m, routeRequestSubmit, "2xx"), 0)
	require.InDelta(t, 1, requestCount(t, m, routeTrustChain, "4xx"), 0)
	require.InDelta(t, 1, requestCount(t, m, routeTrustChainPEM, "2xx"), 0)
	require.Equal(t, 3, len(requestSeries(t, m)), "no series may be labelled with a concrete path")
}

func TestTrustChainFallbackErrorOmitsThePEM(t *testing.T) {
	t.Parallel()
	fh := testutil.NewFakeHorizon(t)
	fh.TCStatusCode = http.StatusNotFound
	c := newTestClient(t, &http.Client{}, fh.URL(), nil, nil)

	_, err := c.SubmitEnroll(context.Background(), testEnrollRequest(t))
	require.ErrorContains(t, err, "horizon GET "+routeTrustChainPEM+" returned HTTP 404")
	require.NotContains(t, err.Error(), "BEGIN")
}

// An error status keeps only the sanitised envelope fields, never the rest
// of the body nor horizon-go's own rendering of it.
func TestSubmitEnrollErrorKeepsOnlyEnvelopeFields(t *testing.T) {
	t.Parallel()
	fh := testutil.NewFakeHorizon(t)
	fh.SubmitStatusCode = http.StatusBadRequest
	fh.SubmitErrorBody = []byte(`{"error":"REQ-002","detail":"bad\nvalue","status":400,"debug":"raw-body-marker"}`)
	c := newTestClient(t, &http.Client{}, fh.URL(), nil, nil)

	_, err := c.SubmitEnroll(context.Background(), testEnrollRequest(t))
	require.EqualError(t, err, "submit enroll: horizon POST /api/v1/requests/submit returned HTTP 400: REQ-002: bad value; not retried, the request had already reached Horizon")
}

func TestSubmitEnrollOversizeResponseFails(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(bytes.Repeat([]byte(" "), maxHorizonResponseBytes+1))
	}))
	t.Cleanup(srv.Close)
	m, err := newMetricsServer("", nil)
	require.NoError(t, err)
	c := newTestClient(t, srv.Client(), srv.URL, noSleepRetryPolicy(3), m)

	_, err = c.SubmitEnroll(context.Background(), testEnrollRequest(t))
	require.ErrorContains(t, err, "response exceeds")
	var sent *requestSentError
	require.ErrorAs(t, err, &sent, "an oversize answer to a submission is not retried")
	require.Equal(t, int32(1), hits.Load())
	require.InDelta(t, 1, requestCount(t, m, routeRequestSubmit, "oversize"), 0)
}

func TestCappedBodyLimit(t *testing.T) {
	t.Parallel()
	read := func(n int) error {
		b := &cappedBody{rc: io.NopCloser(bytes.NewReader(make([]byte, n))), remaining: 8}
		_, err := io.ReadAll(b)
		return err
	}
	require.NoError(t, read(8), "a body of exactly the limit is accepted")
	require.ErrorIs(t, read(9), errResponseTooLarge)
}

func TestRequestsCarryCorrelationIDAndUserAgent(t *testing.T) {
	t.Parallel()
	fh := testutil.NewFakeHorizon(t)
	c := newTestClient(t, &http.Client{}, fh.URL(), nil, nil)

	_, err := c.SubmitEnroll(withRequestID(context.Background(), "rid-1"), testEnrollRequest(t))
	require.NoError(t, err)
	reqs := fh.Requests()
	require.Len(t, reqs, 2)
	for _, r := range reqs {
		require.Equal(t, "rid-1", r.RequestID, r.Path)
		require.Equal(t, userAgent, r.UserAgent, r.Path)
	}
	require.True(t, strings.HasPrefix(reqs[1].ContentType, "multipart/form-data"), reqs[1].ContentType)
}

func TestEndpointTrailingSlashIsTrimmed(t *testing.T) {
	t.Parallel()
	fh := testutil.NewFakeHorizon(t)
	c := newTestClient(t, &http.Client{}, fh.URL()+"/", nil, nil)

	_, err := c.SubmitEnroll(context.Background(), testEnrollRequest(t))
	require.NoError(t, err)
	require.Equal(t, routeRequestSubmit, fh.Requests()[0].Path)
}

func TestClientRefusesDebugConfiguration(t *testing.T) {
	t.Parallel()
	cfg := horizon.NewConfiguration()
	cfg.HTTPClient = &http.Client{}
	cfg.Servers = horizon.ServerConfigurations{{URL: "https://horizon.example.com"}}
	cfg.Debug = true
	_, err := newHorizonAPIClientWithObservability(cfg, nil, nil, nil)
	require.ErrorContains(t, err, "Debug")
}
