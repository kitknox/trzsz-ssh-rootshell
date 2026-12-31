//go:build rootshell_tailscale && rootshell_exit_test

package vpntunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"

	"github.com/trzsz/trzsz-ssh/vpntunnel/tsengine"
)

type memStateStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *memStateStore) ReadState(k string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[k], nil
}

func (s *memStateStore) WriteState(k string, v []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = bytes.Clone(v)
	return nil
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// The packet tunnel, end to end: an exit node set on a running tunnel carries
// device packets, re-dialed flows and DNS, and nothing once it is cleared.
// The documentation addresses exist only on the exit node.
func TestPacketTunnelExitNode(t *testing.T) {
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	resolver := netip.MustParseAddrPort("203.0.113.53:53")
	echo := netip.MustParseAddrPort("203.0.113.42:8080")
	answer := netip.MustParseAddr("192.0.2.7")
	// A split-DNS server on its own port, and custom DoH by name and address.
	custom := []netip.AddrPort{netip.MustParseAddrPort("203.0.113.53:5353"), netip.MustParseAddrPort("203.0.113.54:443"), netip.MustParseAddrPort("203.0.113.55:8443")}

	control := &testcontrol.Server{
		DERPMap:        integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		MagicDNSDomain: "tail-scale.ts.net",
		DNSConfig: &tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: resolver.Addr().String(), UseWithExitNode: true}},
			Routes: map[string][]*dnstype.Resolver{"corp.example.": {
				{Addr: custom[0].String()},
				{Addr: "https://dns.corp.example/q", BootstrapResolution: []netip.Addr{custom[1].Addr()}},
				{Addr: "https://" + custom[2].String() + "/q"},
			}}},
		AllOnline: true,
		Logf:      logger.Discard,
	}
	control.HTTPTestServer = httptest.NewServer(control)
	t.Cleanup(control.HTTPTestServer.Close)
	url := control.HTTPTestServer.URL

	exit, err := tsengine.Start(tsengine.Config{
		Prefs: tsengine.Prefs{Hostname: "exit"}, ControlURL: url, StateDir: t.TempDir(),
		Store: &memStateStore{m: map[string][]byte{}},
		Started: func(e *tsengine.Engine) {
			e.Netstack.GetTCPHandlerForFlow = func(_, dst netip.AddrPort) (func(net.Conn), bool) {
				if dst != echo && dst != resolver && !slices.Contains(custom, dst) {
					return nil, false
				}
				return func(c net.Conn) { defer c.Close(); io.Copy(c, c) }, true
			}
			e.Netstack.GetUDPHandlerForFlow = func(_, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
				if dst != echo && dst != resolver {
					return nil, false
				}
				return func(c nettype.ConnPacketConn) {
					defer c.Close()
					buf := make([]byte, 1500)
					for {
						n, err := c.Read(buf)
						if err != nil {
							return
						}
						out := buf[:n]
						if dst == resolver {
							q, _ := parseDNSQuery(out)
							out = dnsAnswer(q, dnsmessage.RCodeSuccess, &answer, 60)
						}
						c.Write(out)
					}
				}, true
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(exit.Close)
	eventually(t, "exit node", func() bool { return exit.Status().State == "Running" })
	if _, err := exit.LB.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{AdvertiseRoutes: tsaddr.ExitRoutes()}, AdvertiseRoutesSet: true}); err != nil {
		t.Fatal(err)
	}
	self := exit.LB.Status().Self
	control.SetSubnetRoutes(self.PublicKey, tsaddr.ExitRoutes())
	exitID := string(self.ID)

	p := newTailnetPath(&VPNTunnelConfig{TransportType: "tailscale", MTU: tailnetMTU}, routingConfigJSON{}, false, &tunnelStats{})
	engine, err := startTailnetEngine(p, tailscaleConfigJSON{Hostname: "client", ControlURL: url, StateDir: t.TempDir()}, &memStateStore{m: map[string][]byte{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.cancel(); engine.close(); p.close() })
	core := engine.(*tsEngine).core
	eventually(t, "client", func() bool {
		s := core.Status()
		return s.State == "Running" && len(s.Peers) == 1 && s.Peers[0].ExitNodeOption && p.state.Load() != nil && len(p.state.Load().addrs) > 0
	})
	src := netip.AddrPortFrom(core.SelfAddr(true), 6000)

	// ask sends one datagram from the device and returns the reply's payload.
	ask := func(dst netip.AddrPort, payload []byte, timeout time.Duration) []byte {
		deadline := time.After(timeout)
		for {
			p.injectPacket(buildUDPPacket(src, dst, payload), 2)
			retry := time.After(500 * time.Millisecond)
		wait:
			for {
				select {
				case e := <-p.out:
					if info, ok := parseIPPacket(e.data); ok && info.proto == ipProtoUDP && info.src == dst.Addr() && info.dstPort == src.Port() {
						return bytes.Clone(info.udpPayload())
					}
				case <-retry:
					break wait
				case <-deadline:
					return nil
				}
			}
		}
	}

	if s := p.networkSettings(); s.FullTunnel || slices.Contains(s.IPv4Routes, "0.0.0.0/0") {
		t.Fatalf("default route without an exit node: %+v", s)
	}
	if got := ask(echo, []byte("early"), time.Second); got != nil {
		t.Fatal("reached the internet through the tunnel without an exit node")
	}

	if err := engine.setExitNode(exitID, false); err != nil {
		t.Fatal(err)
	}
	// Swift applies the settings as soon as this returns, so they must be in.
	if s := p.networkSettings(); !slices.Contains(s.IPv4Routes, "0.0.0.0/0") {
		t.Fatalf("no default route once the exit node is set: %+v", s)
	}
	if s := core.Status(); s.ExitNodeID != exitID || !s.ExitNodeOnline {
		t.Fatalf("status %+v", s)
	}
	if got := ask(echo, []byte("hello"), 15*time.Second); string(got) != "hello" {
		t.Fatalf("UDP through the exit node: %q", got)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	conn, err := p.dialTailnet(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(conn, "tcp")
	buf := make([]byte, 3)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "tcp" {
		t.Fatalf("TCP through the exit node: %q %v", buf, err)
	}
	// Tailscale's resolver must dial through the exit node, which an OS socket
	// in the network extension can't.
	reply := ask(netip.AddrPortFrom(quad100, 53), dnsQuery(t, "example.org.", dnsmessage.TypeA), 15*time.Second)
	if addrs := dnsAnswerAddrs(reply); len(addrs) != 1 || addrs[0] != answer {
		t.Fatalf("DNS through the exit node: %v", addrs)
	}
	// iOS sends DNS over TCP through SystemDial; the exit node must see it.
	for _, dst := range append(custom, resolver) {
		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		dnsConn, err := core.Dialer.SystemDial(dialCtx, "tcp4", dst.String())
		cancel()
		if err != nil {
			t.Fatalf("TCP DNS to %s: %v", dst, err)
		}
		dnsConn.Close()
	}
	// A normal exit node resolves over its PeerAPI.
	port, ok := exit.LB.GetPeerAPIPort(exit.SelfAddr(true))
	if !ok {
		t.Fatal("exit node has no PeerAPI")
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+netip.AddrPortFrom(exit.SelfAddr(true), port).String()+"/", nil)
	res, err := core.Dialer.PeerAPIHTTPClient().Do(req)
	if err != nil {
		t.Fatalf("PeerAPI: %v", err)
	}
	res.Body.Close()

	// LAN access alone changes, without a new exit node.
	lan := len(p.networkSettings().IPv4Excluded)
	if err := engine.setExitNode(exitID, true); err != nil {
		t.Fatal(err)
	}
	if st := p.state.Load(); !st.lanAccess || (len(st.lan) > 0 && len(p.networkSettings().IPv4Excluded)+len(p.networkSettings().IPv6Excluded) <= lan) {
		t.Fatalf("LAN access did not apply: %+v", p.networkSettings())
	}

	// An exit node that is gone, or stops offering to be one, takes DNS down
	// with it: an OS socket would leak the queries.
	blocked := func(why string) {
		t.Helper()
		if !core.Dialer.UseNetstackForIP(resolver.Addr()) || !p.networkSettings().FullTunnel {
			t.Fatalf("%s: DNS or traffic leaves the tunnel", why)
		}
		dialCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if c, err := core.Dialer.SystemDial(dialCtx, "tcp4", resolver.String()); err == nil {
			c.Close()
			t.Fatalf("%s: reached the resolver", why)
		}
	}
	if err := engine.setExitNode("nMissing", false); err != nil {
		t.Fatal(err)
	}
	blocked("missing exit node")
	if err := engine.setExitNode(exitID, false); err != nil {
		t.Fatal(err)
	}
	control.SetSubnetRoutes(self.PublicKey, nil)
	eventually(t, "withdrawn exit routes", func() bool { s := core.Status(); return len(s.Peers) == 1 && !s.Peers[0].ExitNodeOption })
	if s := core.Status(); s.ExitNodeID != exitID || !s.ExitNodeOnline {
		t.Fatalf("withdrawn exit node: %+v", s) // Swift relies on ExitNodeOption for this.
	}
	blocked("withdrawn exit node")

	if err := engine.setExitNode("", false); err != nil {
		t.Fatal(err)
	}
	if p.networkSettings().FullTunnel || core.Dialer.UseNetstackForIP(resolver.Addr()) {
		t.Fatal("still routed to the exit node after clearing it")
	}
	if got := ask(echo, []byte("late"), time.Second); got != nil {
		t.Fatal("still using the exit node after clearing it")
	}
}
