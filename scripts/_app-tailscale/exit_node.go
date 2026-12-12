// Copied into the app's tailscale.com/ipn/ipnlocal by tssh_use_app_tailscale.
// Use the live peer indexes and the same MagicDNS and PeerAPI selection as
// the normal dialer without changing the backend's exit-node preferences.
package ipnlocal

import (
	"net/netip"

	"tailscale.com/tailcfg"
)

func (b *LocalBackend) BrowserExit(id tailcfg.StableNodeID) (tailcfg.NodeView, string) {
	nb := b.currentNode()
	peer, ok := nb.PeerByStableID(id)
	if !ok {
		return tailcfg.NodeView{}, ""
	}
	return peer, nb.PeerAPIBase(peer)
}

func (b *LocalBackend) BrowserMagicDNS(name string) (netip.Addr, bool) {
	return b.resolveMagicDNS(name, "tcp")
}
