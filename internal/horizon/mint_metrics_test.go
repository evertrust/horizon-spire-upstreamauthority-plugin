// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"testing"
	"time"

	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	"github.com/stretchr/testify/require"
)

// mintDurationSample returns the count and sum of the mint duration
// histogram.
func mintDurationSample(t *testing.T, m *metricsServer) (uint64, float64) {
	t.Helper()
	families, err := m.registry.Gather()
	require.NoError(t, err)
	for _, f := range families {
		if f.GetName() == "horizon_spire_mint_duration_seconds" {
			h := f.GetMetric()[0].GetHistogram()
			return h.GetSampleCount(), h.GetSampleSum()
		}
	}
	return 0, 0
}

// SPIRE keeps the mint stream open until its next mint, a whole CA
// rotation later. A successful mint is counted, and its duration measured,
// when the response has been sent, not when SPIRE closes the stream.
func TestMintIsMeasuredWhenItCompletesNotWhenTheStreamCloses(t *testing.T) {
	t.Parallel()
	p, _ := configurePluginWithFakeHorizon(t, "")
	_, _, _, m := p.snapshotState()

	ctx, cancel := context.WithCancel(context.Background())
	stream := newFakeStream(ctx)
	done := make(chan error, 1)
	go func() {
		done <- p.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: mintCSR(t, "example.org")}, stream)
	}()
	require.Eventually(t, func() bool { return len(stream.snapshotResponses()) == 1 }, 5*time.Second, 5*time.Millisecond)

	// The stream is still open: the mint is already counted.
	require.Eventually(t, func() bool { return mintOutcomeCount(t, m, "success") == 1 }, time.Second, 5*time.Millisecond)

	const hold = time.Second
	time.Sleep(hold)
	cancel()
	require.NoError(t, <-done)

	count, sum := mintDurationSample(t, m)
	require.Equal(t, uint64(1), count, "one mint, one duration sample")
	require.Less(t, sum, hold.Seconds(), "the duration must not include the time SPIRE held the stream open")
	require.InDelta(t, 1, mintOutcomeCount(t, m, "success"), 0, "closing the stream must not count the mint again")
}
