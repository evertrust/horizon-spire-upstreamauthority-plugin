// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

// Command horizon-spire-upstreamauthority-plugin runs the Horizon
// UpstreamAuthority plugin as an external SPIRE Server plugin process.
package main

import (
	"github.com/spiffe/spire-plugin-sdk/pluginmain"
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/evertrust/horizon-spire-upstreamauthority-plugin/internal/horizon"
)

// version is set at build time via -ldflags.
var version = "dev"

func main() {
	plugin := horizon.New()
	plugin.SetVersion(version)
	pluginmain.Serve(
		upstreamauthorityv1.UpstreamAuthorityPluginServer(plugin),
		configv1.ConfigServiceServer(plugin),
	)
}
