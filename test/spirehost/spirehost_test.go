// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

//go:build spire_host

// Package spirehost is a build-tagged sub-module that exercises the plugin
// inside SPIRE's plugin host harness (test/plugintest). It is hosted in a
// dedicated go.mod so the production module never pulls in the
// github.com/spiffe/spire dependency tree.
//
// Run with:
//
//	mise run spire-host
//
// or, from test/spirehost (a separate module),
//
//	go test -tags=spire_host ./...
//
// CI runs it on every pull request (the "SPIRE host" job).
package spirehost

import (
	"context"
	"testing"

	"github.com/spiffe/spire/pkg/server/plugin/upstreamauthority"
	"github.com/spiffe/spire/test/plugintest"
	"github.com/stretchr/testify/require"

	"github.com/evertrust/horizon-spire-upstreamauthority-plugin/internal/horizon"
)

// TestPluginLoadsUnderSPIREHost asserts the plugin satisfies SPIRE's catalog
// contract: it can be loaded by the SPIRE plugin harness and accepts a
// minimum HCL configuration without erroring. The test does not exercise
// MintX509CAAndSubscribe because that would require a real or fake Horizon;
// the production unit suite covers mint behaviour.
func TestPluginLoadsUnderSPIREHost(t *testing.T) {
	hcl := `
endpoint                = "https://horizon.example.com"
allow_insecure_endpoint = true
profile                 = "spire-intermediate-ca"
password_auth {
  api_id  = "spire-server"
  api_key = "key"
}
`
	var ua upstreamauthority.V1
	plugin := horizon.New()
	plugintest.Load(t, builtIn(plugin), &ua, plugintest.Configure(hcl))
	require.NotNil(t, plugin)

	// Defense-in-depth: a nil Configure request must be rejected with an
	// InvalidArgument-shaped error rather than panic.
	_, err := plugin.Configure(context.Background(), nil)
	if err == nil {
		t.Fatal("expected nil request to be rejected by Configure")
	}
}
