// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewRequestIDFormat(t *testing.T) {
	t.Parallel()
	id := newRequestID()
	require.Len(t, id, 36, "UUIDv4 string is 36 chars")
	require.Equal(t, "4", string(id[14]), "version nibble")
	v := id[19]
	require.Contains(t, "89ab", string(v), "variant nibble must be 8/9/a/b")
}

func TestWithRequestIDPropagation(t *testing.T) {
	t.Parallel()
	ctx := withRequestID(context.Background(), "abc-123")
	require.Equal(t, "abc-123", requestIDFromContext(ctx))
	require.Equal(t, "", requestIDFromContext(context.Background()))
	require.Equal(t, "", requestIDFromContext(withRequestID(context.Background(), "")))
}

func TestStatusLabel(t *testing.T) {
	t.Parallel()
	cases := map[int]string{
		200: "2xx", 204: "2xx",
		301: "3xx",
		400: "4xx", 404: "4xx",
		500: "5xx", 503: "5xx",
		100: "other", 700: "other",
	}
	for code, want := range cases {
		require.Equal(t, want, statusLabel(code), "code=%d", code)
	}
}

func TestMetricsServerStartsAndExposesSeries(t *testing.T) {
	t.Parallel()

	m, err := newMetricsServer("127.0.0.1:0", nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		shutdownAll(m)
	})

	require.NotEmpty(t, m.addr())

	m.observeMint("success", 0)
	m.observeHorizonRequest("/api/v1/requests/submit", "2xx")

	resp, err := http.Get("http://" + m.addr() + "/metrics")
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	out := string(body)
	require.Contains(t, out, "horizon_spire_mint_total")
	require.Contains(t, out, "horizon_spire_mint_duration_seconds")
	require.Contains(t, out, "horizon_spire_horizon_request_total")
	require.True(t, strings.Contains(out, `outcome="success"`))
}

func TestMetricsServerNilSafe(t *testing.T) {
	t.Parallel()
	var m *metricsServer
	require.NotPanics(t, func() {
		m.observeMint("success", 0)
		m.observeHorizonRequest("/x", "2xx")
		require.NoError(t, m.shutdown(context.Background()))
		require.Equal(t, "", m.addr())
	})
}

func TestMetricsServerEmptyAddrDoesNotListen(t *testing.T) {
	t.Parallel()
	m, err := newMetricsServer("", nil)
	require.NoError(t, err)
	require.Equal(t, "", m.addr())
	require.NoError(t, m.shutdown(context.Background()))
}
