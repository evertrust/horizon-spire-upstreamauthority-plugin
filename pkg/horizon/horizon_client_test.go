// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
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
