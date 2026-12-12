//go:build rootshell_tailscale && rootshell_exit_test

package tsengine

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/logger"
)

// Run with the app's patched module copies. Two peers answer at the same
// documentation address. Neither the OS nor the app's default route should
// carry the other peer's traffic.
func TestConcurrentExitNodes(t *testing.T) {
	control := startControl(t, "")
	control.AllOnline = true
	control.DERPMap = integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	dst := netip.MustParseAddrPort("203.0.113.42:8080")
	start := func(host string) *Engine {
		e, err := Start(Config{
			Prefs:      Prefs{Hostname: host},
			ControlURL: control.HTTPTestServer.URL,
			StateDir:   t.TempDir(),
			Store:      &memStore{m: map[string][]byte{}},
			Started: func(e *Engine) {
				e.Netstack.GetTCPHandlerForFlow = func(src, target netip.AddrPort) (func(net.Conn), bool) {
					if target != dst {
						return nil, true
					}
					return func(c net.Conn) {
						defer c.Close()
						io.WriteString(c, host)
						io.Copy(c, c)
					}, true
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(e.Close)
		waitStatus(t, e, host, func(s Status) bool { return s.State == "Running" })
		return e
	}
	exit := func(name string) string {
		e := start(name)
		if _, err := e.LB.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{AdvertiseRoutes: tsaddr.ExitRoutes()}, AdvertiseRoutesSet: true}); err != nil {
			t.Fatal(err)
		}
		self := e.LB.Status().Self
		control.SetSubnetRoutes(self.PublicKey, tsaddr.ExitRoutes())
		return string(self.ID)
	}
	a, b := exit("a"), exit("b")
	client := start("browser")
	waitStatus(t, client, "exits", func(s Status) bool {
		return len(s.Peers) == 2 && s.Peers[0].ExitNodeOption && s.Peers[1].ExitNodeOption
	})
	if _, _, err := client.ExitNode("missing"); err == nil {
		t.Fatal("accepted missing peer")
	}
	connect := func(id string) net.Conn {
		peer, _, err := client.ExitNode(id)
		if err != nil {
			t.Fatal(err)
		}
		c, err := client.DialExitTCP(ctx, peer, dst)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(10 * time.Second))
		return c
	}
	ca, cb := connect(a), connect(b)
	if id := client.LB.Prefs().ExitNodeID(); id != "" {
		t.Fatalf("default changed to %s", id)
	}
	if err := client.SetPrefs(Prefs{ExitNodeID: a}); err != nil {
		t.Fatal(err)
	}
	ordinary, err := client.Dialer.NetstackDialTCP(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer ordinary.Close()
	ordinary.SetDeadline(time.Now().Add(10 * time.Second))
	for c, want := range map[net.Conn]string{ca: "a!", cb: "b!", connect(b): "b!", ordinary: "a!"} {
		if _, err := c.Write([]byte("!")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != want {
			t.Fatalf("got %q want %q: %v", buf, want, err)
		}
	}
	if id := client.LB.Prefs().ExitNodeID(); id != tailcfg.StableNodeID(a) {
		t.Fatalf("default changed to %s", id)
	}
}
