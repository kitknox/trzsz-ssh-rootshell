// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Replaces tailscale.com/wgengine/wgcfg/mem_ios.go in the app's framework; see
// tssh_use_app_tailscale. The in-app engine isn't held to a network
// extension's memory limit, so it keeps wireguard-go's iOS default for packets
// staged behind handshakes: after a suspend, a burst of reconnects would
// otherwise overflow the extension's 64 and drop them.
//
// TsshKit is one binary shared by the app and the VPN extension, so the
// limit is chosen at runtime: only an .appex keeps upstream's 64.

package wgcfg

import (
	"os"
	"strings"

	"github.com/tailscale/wireguard-go/device"
)

func getMemoryOptions() []device.Option {
	opts := []device.Option{
		device.WithQueueStagedSize(64),
		device.WithQueueOutboundSize(64),
		device.WithQueueInboundSize(64),
		device.WithQueueHandshakeSize(64),
	}
	if exe, err := os.Executable(); err == nil && strings.Contains(exe, ".appex/") {
		opts = append(opts, device.WithQueueStagedGlobalLimit(64))
	}
	return opts
}
