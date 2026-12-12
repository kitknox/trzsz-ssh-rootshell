//go:build rootshell_tailscale

package tsengine

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
)

func TestExitFlowIsolation(t *testing.T) {
	peer := &tailcfg.Node{ID: 1, StableID: "exit", Key: key.NewNode().Public(), AllowedIPs: tsaddr.ExitRoutes(), Online: new(true)}
	live := peer.View()
	flows := exitFlows{
		active: make(map[uint16]exitFlow),
		peerByID: func(id tailcfg.NodeID) (tailcfg.NodeView, bool) {
			return live, live.Valid() && live.ID() == id
		},
	}
	local := netip.MustParseAddr("100.64.0.1")
	dst := netip.MustParseAddrPort("203.0.113.42:443")
	flow, err := flows.reserve(local, dst, live)
	if err != nil {
		t.Fatal(err)
	}
	tcp := func(src, dst netip.AddrPort) []byte {
		h := make([]byte, 20)
		binary.BigEndian.PutUint16(h, src.Port())
		binary.BigEndian.PutUint16(h[2:], dst.Port())
		h[12] = 5 << 4
		return packet.Generate(&packet.IP4Header{IPProto: ipproto.TCP, Src: src.Addr(), Dst: dst.Addr()}, h)
	}
	out, in := tcp(flow.local, dst), tcp(dst, flow.local)
	check := func(buf []byte, inbound bool, want device.NoisePublicKey) {
		t.Helper()
		if got, handled := flows.lookup(buf, inbound); !handled || got != want {
			t.Fatalf("handled=%v, key=%v, want %v", handled, got, want)
		}
	}
	var drop device.NoisePublicKey
	check(out, false, peer.Key.Raw32())
	check(in, true, peer.Key.Raw32())
	check(tcp(netip.AddrPortFrom(dst.Addr(), 80), flow.local), true, drop)
	if _, handled := flows.lookup(tcp(netip.AddrPortFrom(local, 50000), dst), false); handled {
		t.Fatal("ordinary traffic intercepted")
	}
	for _, mutate := range []func(*tailcfg.Node){
		func(n *tailcfg.Node) { n.Online = new(false) },
		func(n *tailcfg.Node) { n.AllowedIPs = nil },
		func(n *tailcfg.Node) { n.Key = key.NewNode().Public() },
		func(n *tailcfg.Node) { n.Expired = true },
	} {
		n := peer.Clone()
		mutate(n)
		live = n.View()
		check(out, false, drop)
		check(in, true, drop)
	}
	live = tailcfg.NodeView{}
	check(out, false, drop)
	live = peer.View()
	flows.release(flow.local.Port())
	check(out, false, drop)
}
