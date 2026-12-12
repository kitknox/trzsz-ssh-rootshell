// Copied into wireguard-go/device by scripts/test-exit-nodes.sh.
package device

import (
	"net/netip"
	"testing"
)

func TestExitLookup(t *testing.T) {
	d := newTestDevice(t)
	fallback, err := d.NewPeer(NoisePublicKey{1})
	if err != nil {
		t.Fatal(err)
	}
	d.allowedips.Insert(netip.MustParsePrefix("0.0.0.0/0"), fallback)
	src, dst := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("203.0.113.42")
	lookup := func() *Peer { return d.allowedips.LookupFromPacket(src, dst, nil) }
	d.SetExitFlowLookup(func([]byte, bool) (NoisePublicKey, bool) { return NoisePublicKey{}, true })
	if lookup() != nil {
		t.Fatal("exit pin bypassed before ordinary callback registration")
	}
	d.SetPeerByIPPacketFunc(func(netip.Addr, netip.Addr, []byte) (NoisePublicKey, bool) { return NoisePublicKey{1}, true })
	if lookup() != nil {
		t.Fatal("ordinary callback overrode exit pin")
	}
	d.SetPeerByIPPacketFunc(nil)
	if lookup() != nil {
		t.Fatal("exit pin bypassed after ordinary callback cleared")
	}
	d.SetExitFlowLookup(nil)
	if lookup() != fallback {
		t.Fatal("trie lookup not restored")
	}
	if !fallback.allowedPacketSource(dst, nil) {
		t.Fatal("normal source checks not restored")
	}
}
