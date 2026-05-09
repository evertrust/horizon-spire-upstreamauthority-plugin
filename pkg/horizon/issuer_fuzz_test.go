// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import "testing"

// FuzzParseDNTemplate explores arbitrary DN template inputs to ensure
// parseDNTemplate either returns a valid SubjectElement slice or a clean
// error; in particular it must never panic on operator-supplied strings.
func FuzzParseDNTemplate(f *testing.F) {
	seeds := []string{
		"",
		"CN=spire-intermediate",
		"CN=spire,O=Evertrust",
		" CN=spire-intermediate, O=Evertrust, OU=R&D ",
		"CN=spire\\,intermediate",
		"=value",
		"key=",
		"=",
		",",
		"a,b,c",
		"CN=,",
		"CN==value",
		"CN=" + string(rune(0)),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, tpl string) {
		// parseDNTemplate must not panic on any input.
		_, _ = parseDNTemplate(tpl)
	})
}

// FuzzSplitDNFields explores the comma-splitting helper for behaviour under
// arbitrary input including stray escapes and unicode.
func FuzzSplitDNFields(f *testing.F) {
	seeds := []string{
		"",
		"a,b",
		"a\\,b",
		"\\",
		"a\\",
		"a,",
		",a",
		"é,è",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		fields := splitDNFields(in)
		// Concatenated fields plus separators must not exceed the input
		// length; this is a weak sanity check that catches duplicate
		// emission bugs without overconstraining the helper.
		total := 0
		for _, f := range fields {
			total += len(f)
		}
		// No rune is duplicated in the output: every byte in `in` is
		// either emitted into one field or consumed as a delimiter.
		if total > len(in) {
			t.Fatalf("splitDNFields produced more characters than input: in=%q fields=%v", in, fields)
		}
	})
}
