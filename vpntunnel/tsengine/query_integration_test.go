//go:build rootshell_tailscale && rootshell_exit_test

package tsengine

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"
)

func ask[T any](t *testing.T, e *Engine, request string) (out T, failure string) {
	t.Helper()
	raw := e.Query(request)
	var f struct{ Error string }
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		t.Fatalf("%s: %q: %v", request, raw, err)
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("%s: %q: %v", request, raw, err)
	}
	return out, f.Error
}

func TestQueries(t *testing.T) {
	control := startControl(t, "")
	control.AllOnline = true
	control.DERPMap = integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control.DNSConfig = &tailcfg.DNSConfig{
		Proxied: true,
		Routes:  map[string][]*dnstype.Resolver{"corp.example": {{Addr: "100.64.0.1"}}},
	}
	start := func(host string, prefs Prefs) *Engine {
		prefs.Hostname = host
		e, err := Start(Config{Prefs: prefs, ControlURL: control.HTTPTestServer.URL, StateDir: t.TempDir(), Store: &memStore{m: map[string][]byte{}},
			Started: func(e *Engine) {
				e.Netstack.GetTCPHandlerForFlow = func(_, _ netip.AddrPort) (func(net.Conn), bool) {
					return func(c net.Conn) { c.Close() }, true
				}
				e.Netstack.GetUDPHandlerForFlow = func(_, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) { return nil, dst.Port() != 0 }
			}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(e.Close)
		waitStatus(t, e, host, func(s Status) bool { return s.State == "Running" })
		return e
	}
	server := start("server", Prefs{})
	client := start("client", Prefs{})
	st := waitStatus(t, client, "peer", func(s Status) bool { return len(s.Peers) == 1 && s.Peers[0].Online })
	if st.Peers[0].User == "" || st.Self.User == "" {
		t.Errorf("no owners: %+v %+v", st.Self, st.Peers[0])
	}
	ip := server.SelfAddr(true).String()

	for _, kind := range []string{"", "TSMP", "ICMP"} {
		p, failure := ask[pingReply](t, client, `{"op":"ping","ip":"`+ip+`","kind":"`+kind+`"}`)
		if failure != "" || p.TimedOut || p.LatencyMs <= 0 || p.NodeIP != ip || (kind == "" && p.Endpoint == "" && p.DERP == "") {
			t.Errorf("ping %q: %+v %s", kind, p, failure)
		}
	}
	if p, failure := ask[pingReply](t, client, `{"op":"ping","ip":"`+client.SelfAddr(true).String()+`"}`); !p.IsSelf || failure != "" {
		t.Errorf("self ping: %+v %s", p, failure)
	}
	for _, bad := range []string{`{"op":"ping","ip":"100.127.1.1"}`, `{"op":"ping","ip":"box"}`, `{"op":"ping","ip":"` + ip + `","kind":"x"}`,
		`{"op":"whois","ip":"100.127.1.1"}`, `{"op":"dnsQuery","name":"x","type":"nope"}`, `{"op":"nope"}`, `{`} {
		if _, failure := ask[pingReply](t, client, bad); failure == "" {
			t.Errorf("%s succeeded", bad)
		}
	}

	for _, addr := range []string{ip, ip + ":443", "[::ffff:" + ip + "]:22"} {
		w, failure := ask[whoisReply](t, client, `{"op":"whois","ip":"`+addr+`"}`)
		if failure != "" || w.Name != st.Peers[0].DNSName || w.User == nil || w.User.LoginName != st.Peers[0].User || len(w.Addresses) == 0 {
			t.Errorf("whois %s: %+v %s", addr, w, failure)
		}
	}
	if w, failure := ask[whoisReply](t, client, `{"op":"whois","ip":"`+client.SelfAddr(true).String()+`"}`); failure != "" || w.Name != st.Self.DNSName {
		t.Errorf("whoami: %+v %s", w, failure)
	}

	d, failure := ask[dnsStatusReply](t, client, `{"op":"dnsStatus"}`)
	if failure != "" || !d.AcceptDNS || !d.MagicDNS || len(d.Routes["corp.example"]) != 1 || d.SelfName != st.Self.DNSName {
		t.Errorf("dns status: %+v %s", d, failure)
	}
	q, failure := ask[dnsQueryReply](t, client, `{"op":"dnsQuery","name":"`+st.Peers[0].DNSName+`"}`)
	if failure != "" || q.ResponseCode != "Success" || len(q.Answers) != 1 || q.Answers[0].Body != ip || q.Answers[0].Type != "A" || q.Answers[0].Class != "INET" {
		t.Errorf("dns query: %+v %s", q, failure)
	}

	n, failure := ask[netcheckReply](t, client, `{"op":"netcheck"}`)
	if failure != "" || !n.UDP || n.Nearest == "" || len(n.Relays) != 1 || time.Since(n.Time) > time.Minute {
		t.Errorf("netcheck: %+v %s", n, failure)
	}
	if again, failure := ask[netcheckReply](t, client, `{"op":"netcheck"}`); failure != "" || !again.Time.After(n.Time) {
		t.Errorf("netcheck repeated an old report: %+v %s", again, failure)
	}
	if s, failure := ask[suggestionReply](t, client, `{"op":"suggestExitNode"}`); s.ID != "" {
		t.Errorf("suggestion without exit nodes: %+v %s", s, failure)
	}
	if l, failure := ask[lockReply](t, client, `{"op":"lockStatus"}`); failure != "" || l.Enabled || l.NodeKey == "" {
		t.Errorf("lock: %+v %s", l, failure)
	}

	// Shields up refuses what was let in; DNS off drops the tailnet's settings.
	dial := func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		c, err := client.Dialer.NetstackDialTCP(ctx, netip.AddrPortFrom(server.SelfAddr(true), 80))
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := server.SetPrefs(Prefs{Hostname: "server", ShieldsUp: true}); err != nil {
		t.Fatal(err)
	}
	if dial() == nil {
		t.Error("connected with shields up")
	}
	if err := server.SetPrefs(Prefs{Hostname: "server"}); err != nil {
		t.Fatal(err)
	}
	if err := dial(); err != nil {
		t.Errorf("shields stayed up: %v", err)
	}
	if err := client.SetPrefs(Prefs{Hostname: "client", DisableDNS: true}); err != nil {
		t.Fatal(err)
	}
	if d, _ := ask[dnsStatusReply](t, client, `{"op":"dnsStatus"}`); d.AcceptDNS {
		t.Error("still accepts DNS settings")
	}
}

func TestDNSBody(t *testing.T) {
	name := dnsmessage.MustNewName("mail.example.org.")
	for want, b := range map[string]dnsmessage.ResourceBody{
		"10 mail.example.org.":      &dnsmessage.MXResource{Pref: 10, MX: name},
		"1 2 443 mail.example.org.": &dnsmessage.SRVResource{Priority: 1, Weight: 2, Port: 443, Target: name},
		`"a" "b\n"`:                 &dnsmessage.TXTResource{TXT: []string{"a", "b\n"}},
	} {
		if got := dnsBody(b); got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}
