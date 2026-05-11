// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"strings"
	"testing"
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
