//go:build rootshell_tailscale && rootshell_maccatalyst

package iosbridge

import (
	"tailscale.com/hostinfo"
	"tailscale.com/tailcfg"
)

// Catalyst builds with GOOS=ios, but shares a Tailscale node with the
// native macOS VPN extension. Reporting different operating systems for
// the same node can leave it authorized with an empty network map.
func init() {
	hostinfo.RegisterHostinfoNewHook(func(hi *tailcfg.Hostinfo) {
		hi.OS = "macOS"
	})
}
