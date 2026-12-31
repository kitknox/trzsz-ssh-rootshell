//go:build rootshell_tailscale

package tsengine

import (
	"fmt"
	"slices"
	"testing"
)

func TestListedPeersKeepsEveryExitNode(t *testing.T) {
	var peers []Peer
	for i := range maxStatusPeers + 40 {
		peers = append(peers,
			Peer{DNSName: fmt.Sprintf("a%04d.example.ts.net", i), Online: true},
			Peer{DNSName: fmt.Sprintf("z%04d.mullvad.ts.net", i), Online: true, ExitNodeOption: true})
	}
	peers = append(peers, Peer{DNSName: "a-offline.example.ts.net"})
	got := listedPeers(peers)
	exits := 0
	for _, p := range got {
		if p.ExitNodeOption {
			exits++
		}
	}
	if exits != maxStatusPeers+40 || len(got)-exits != maxStatusPeers {
		t.Fatalf("%d exit nodes, %d devices", exits, len(got)-exits)
	}
	if slices.ContainsFunc(got, func(p Peer) bool { return !p.Online }) {
		t.Fatal("an offline device displaced an online one")
	}
}
