package vpntunnel

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

var testLAN = []netip.Prefix{
	netip.MustParsePrefix("192.168.7.0/24"),
	netip.MustParsePrefix("2001:db8:7::/64"),
	netip.MustParsePrefix("fe80::/64"),
	netip.MustParsePrefix("127.0.0.0/8"),
}

func exitState(lanAccess, allDomains, ipv6 bool) *tailnetNetState {
	st := &tailnetNetState{
		addrs:      []netip.Prefix{netip.MustParsePrefix("100.101.102.103/32")},
		match:      []string{"tail1234.ts.net"},
		search:     []string{"tail1234.ts.net"},
		allDomains: allDomains,
		lanAccess:  lanAccess,
	}
	if ipv6 {
		st.addrs = append(st.addrs, netip.MustParsePrefix("fd7a:115c:a1e0::1/128"))
	}
	st.setRoutes([]netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
		netip.MustParsePrefix("10.20.5.0/24"),
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
		netip.PrefixFrom(quad100, 32),
	}, testLAN)
	return st
}

func TestExitNodeSettings(t *testing.T) {
	p, _ := testPath(t, routingConfigJSON{}, false)

	p.setState(exitState(false, true, true))
	s := p.networkSettings()
	for _, want := range []string{"0.0.0.0/0", "192.168.7.0/24", "100.64.0.0/10"} {
		if !slices.Contains(s.IPv4Routes, want) {
			t.Errorf("missing %s in %v", want, s.IPv4Routes)
		}
	}
	for _, want := range []string{"::/0", "2001:db8:7::/64"} {
		if !slices.Contains(s.IPv6Routes, want) {
			t.Errorf("missing %s in %v", want, s.IPv6Routes)
		}
	}
	if slices.Contains(s.IPv6Routes, "fe80::/64") || slices.Contains(s.IPv4Routes, "127.0.0.0/8") {
		t.Errorf("link-local or loopback routed: %+v", s)
	}
	if len(s.IPv4Excluded)+len(s.IPv6Excluded) != 0 || !s.FullTunnel || !slices.Equal(s.MatchDomains, []string{""}) {
		t.Errorf("settings: %+v", s)
	}

	// LAN access excludes the LAN; a node without IPv6 still takes IPv6.
	p.setState(exitState(true, true, false))
	s = p.networkSettings()
	if !slices.Equal(s.IPv4Excluded, []string{"192.168.7.0/24"}) || !slices.Equal(s.IPv6Excluded, []string{"2001:db8:7::/64"}) {
		t.Errorf("LAN access: %+v", s)
	}
	if !slices.Equal(s.IPv6Addresses, []string{placeholderTunnelAddr6}) || !slices.Contains(s.IPv6Routes, "::/0") {
		t.Errorf("IPv6 leaks: %+v", s)
	}

	// Signed out: nothing is routed, so the login page loads.
	st := exitState(false, false, false)
	st.addrs = nil
	p.setState(st)
	if s = p.networkSettings(); s.FullTunnel || len(s.IPv4Routes)+len(s.IPv6Routes) != 0 {
		t.Errorf("routes while signed out: %+v", s)
	}
}

func TestExitNodePackets(t *testing.T) {
	send := func(p *tailnetPath, dst string) {
		src := "100.101.102.103:6000"
		if a := netip.MustParseAddrPort(dst); a.Addr().Is6() {
			src = "[fd7a:115c:a1e0::1]:6000"
		}
		p.injectPacket(buildUDPPacket(netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst), []byte("x")), 2)
	}
	// A leftover direct rule without SSH egress must not leak around the exit.
	direct := routingConfigJSON{Rules: []routingRuleJSON{{Pattern: "93.184.0.0/16", Action: "direct"}, {Pattern: "example.org", Action: "direct"}}}
	p, fb := testPath(t, direct, false)
	p.setState(exitState(false, true, true))
	for i, dst := range []string{"93.184.216.34:443", "[2001:db8::1]:443", "192.168.7.9:80", "100.90.1.2:22"} {
		send(p, dst)
		if fb.count() != i+1 {
			t.Fatalf("%s did not go to the exit node", dst)
		}
	}
	p.injectPacket(dnsPacket(t, "example.org.", dnsmessage.TypeA), 2)
	if fb.count() != 5 {
		t.Fatal("DNS went around the exit node")
	}
	for _, dst := range []string{"224.0.0.251:5353", "255.255.255.255:67", "169.254.1.1:80"} {
		send(p, dst)
	}
	if fb.count() != 5 || p.statsSnapshot().Netstack {
		t.Fatal("local traffic sent to the exit node, or the netstack started")
	}
	p.setState(exitState(true, true, true))
	send(p, "192.168.7.9:80")
	if fb.count() != 5 {
		t.Fatal("LAN sent to the exit node with LAN access on")
	}
}

func TestExitNodeWithRules(t *testing.T) {
	p, _ := testPath(t, testRouting(), true)
	st := exitState(false, true, true)
	p.setState(st)
	for ip, want := range map[string]egressKind{
		"10.20.9.9":     egressSSH,
		"192.168.50.7":  egressDirect,
		"100.90.1.2":    egressTailnet,
		"93.184.216.34": egressTailnet,
	} {
		if got := p.egressFor(netip.MustParseAddr(ip)); got != want {
			t.Errorf("egressFor(%s) = %v, want %v", ip, got, want)
		}
	}
	remembered := netip.MustParseAddr("9.9.9.9")
	p.directIPs.add(remembered)
	if !p.toStack(remembered, st) || p.egressFor(remembered) != egressDirect {
		t.Error("a direct rule's address went to the exit node")
	}
	if s := p.networkSettings(); !slices.Equal(s.IPv4Excluded, []string{"192.168.50.7/32"}) {
		t.Errorf("excluded %v", s.IPv4Excluded)
	}
}

// Settings can hold both; the exit node wins, whatever the order they came in.
func TestExitNodeBeatsSendAllViaSSH(t *testing.T) {
	p, _ := testPath(t, routingConfigJSON{SendAllViaSSH: true}, true)
	web := netip.MustParseAddr("93.184.216.34")
	if p.egressFor(web) != egressSSH {
		t.Fatal("SSH doesn't carry other traffic without an exit node")
	}
	st := exitState(false, false, true)
	p.setState(st)
	q, ok := parseDNSQuery(dnsQuery(t, "example.org.", dnsmessage.TypeA))
	if route, _ := p.dnsRoute(q, ok, st); route != dnsViaExit || p.toStack(web, st) || p.egressFor(web) != egressTailnet {
		t.Errorf("SSH took the exit node's traffic: DNS %v", route)
	}
}

func TestExitNodeDNSRoute(t *testing.T) {
	p, _ := testPath(t, routingConfigJSON{}, false)
	route := func(name string) dnsDestination {
		q, ok := parseDNSQuery(dnsQuery(t, name, dnsmessage.TypeA))
		r, _ := p.dnsRoute(q, ok, p.state.Load())
		return r
	}
	p.setState(exitState(false, true, true))
	if r := route("example.org."); r != dnsToTailscale {
		t.Errorf("exit resolver: %v", r)
	}
	// Tailscale has no resolver for it: ask ours, but through the exit node.
	p.setState(exitState(false, false, true))
	if r := route("example.org."); r != dnsViaExit {
		t.Errorf("no exit resolver: %v", r)
	}
	if r := route("laptop.tail1234.ts.net."); r != dnsToTailscale {
		t.Errorf("tailnet name: %v", r)
	}
}

func TestExitNodeCapture(t *testing.T) {
	p, _ := testPath(t, routingConfigJSON{}, false)
	p.setState(exitState(false, true, true))
	hook := p.refreshCapture
	captureRoutingHook.Store(&hook)
	t.Cleanup(func() { captureRoutingHook.Store(nil) })
	testCapture(t, nil)
	st := p.state.Load()
	web := netip.MustParseAddr("93.184.216.34")
	if !p.captureToStack(ipPacketInfo{dst: web, proto: ipProtoTCP, dstPort: 443}, st) ||
		!p.captureToStack(ipPacketInfo{dst: web, proto: ipProtoUDP, dstPort: 443}, st) ||
		p.captureToStack(ipPacketInfo{dst: web, proto: ipProtoUDP, dstPort: 3478}, st) {
		t.Error("recording sends the wrong flows to the netstack")
	}
	if p.egressFor(web) != egressTailnet {
		t.Error("recorded traffic leaves the exit node")
	}
	if s := p.networkSettings(); !slices.Contains(s.IPv4Routes, "192.168.7.0/24") || !slices.Contains(s.IPv6Routes, "::/0") {
		t.Errorf("recording settings: %+v", s)
	}
	CaptureStop()
}

func TestExitNodeCaptureSeesDirectRules(t *testing.T) {
	p, _ := testPath(t, testRouting(), true)
	p.setState(exitState(true, true, true))
	hook := p.refreshCapture
	captureRoutingHook.Store(&hook)
	t.Cleanup(func() { captureRoutingHook.Store(nil) })
	const rule, lan = "192.168.50.7/32", "192.168.7.0/24"
	if s := p.networkSettings(); !slices.Contains(s.IPv4Excluded, rule) || !slices.Contains(s.IPv4Excluded, lan) {
		t.Fatalf("excluded before recording: %v", s.IPv4Excluded)
	}
	testCapture(t, nil)
	if s := p.networkSettings(); !slices.Equal(s.IPv4Excluded, []string{lan}) {
		t.Errorf("excluded while recording: %v", s.IPv4Excluded)
	}
	direct := netip.MustParseAddr("192.168.50.7")
	if !p.toStack(direct, p.state.Load()) || p.egressFor(direct) != egressDirect {
		t.Error("a recorded direct rule doesn't go out directly")
	}
	CaptureStop()
	if s := p.networkSettings(); !slices.Contains(s.IPv4Excluded, rule) {
		t.Errorf("excluded after recording: %v", s.IPv4Excluded)
	}
}
