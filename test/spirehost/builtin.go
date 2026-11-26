// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

//go:build spire_host

package spirehost

import (
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/spiffe/spire/pkg/common/catalog"

	"github.com/evertrust/horizon-spire-upstreamauthority-plugin/internal/horizon"
)

// builtIn wraps the plugin in SPIRE's catalog.BuiltIn shape so plugintest can
// load it as if it were an in-tree plugin. The plugin name matches the HCL
// header (UpstreamAuthority "horizon").
func builtIn(p *horizon.Plugin) catalog.BuiltIn {
	return catalog.MakeBuiltIn(
		"horizon",
		upstreamauthorityv1.UpstreamAuthorityPluginServer(p),
		configv1.ConfigServiceServer(p),
	)
}
