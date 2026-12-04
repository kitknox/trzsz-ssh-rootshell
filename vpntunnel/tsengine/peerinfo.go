//go:build rootshell_tailscale

/*
MIT License

Copyright (c) 2023-2026 The Trzsz SSH Authors.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package tsengine

import (
	"strings"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/version"
)

// hybridCapVersion is the first capability version with hybrid post-quantum
// WireGuard handshakes (X25519 + ML-KEM-768).
const hybridCapVersion tailcfg.CapabilityVersion = 152

// TailscaleVersion is this engine's Tailscale release, like "1.106.3".
func TailscaleVersion() string { return shortVersion(version.Short()) }

// shortVersion drops build suffixes: "1.106.3-t1a2b3c-g4d5e6f" is "1.106.3".
func shortVersion(v string) string {
	short, _, _ := strings.Cut(v, "-")
	return short
}

// usesHybridHandshakes mirrors ipnlocal's peerUsesHybridHandshakes, which
// decides each peer's WireGuard config. Both sides must agree and there is
// no fallback, so any live session with such a peer is post-quantum.
func usesHybridHandshakes(peer tailcfg.NodeView) bool {
	return peer.Cap() >= hybridCapVersion && !peer.HasCap(nodecap.DisableHybridHandshakes)
}

// addSessionInfo fills a peer's version, handshake kind and current path.
func addSessionInfo(p *Peer, ps *ipnstate.PeerStatus, node tailcfg.NodeView, ok bool) {
	if ok {
		if hi := node.Hostinfo(); hi.Valid() {
			p.Version = shortVersion(hi.IPNVersion())
		}
		p.Hybrid = usesHybridHandshakes(node)
		p.CapVersion = int(node.Cap())
	}
	if !ps.LastHandshake.IsZero() {
		p.LastHandshake = ps.LastHandshake.Unix()
	}
	switch {
	case ps.CurAddr != "":
		p.Path = "direct"
	case ps.PeerRelay != "":
		p.Path = "peerRelay"
	case ps.Relay != "":
		p.Path = "derp"
		p.Relay = ps.Relay
	}
}
