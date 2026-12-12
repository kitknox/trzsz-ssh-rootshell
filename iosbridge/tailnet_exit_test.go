//go:build rootshell_tailscale

package iosbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
)

func TestExitDNS(t *testing.T) {
	q, err := dnsQuery("example.test", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	var requests, connections atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/dns-query" || r.Method != "POST" || r.Header.Get("Content-Type") != "application/dns-message" {
			t.Error("unexpected DNS request")
			w.WriteHeader(400)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var msg dnsmessage.Message
		if msg.Unpack(body) != nil || len(msg.Questions) != 1 || msg.Questions[0].Name.String() != "example.test." {
			t.Error("invalid DNS query")
			w.WriteHeader(400)
			return
		}
		msg.Response = true
		msg.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 42}},
		}}
		data, _ := msg.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(data)
	}))
	defer server.Close()
	var engine inAppTailnet
	defer engine.clearExitDNS()
	peer := &tailcfg.Node{ID: 1, StableID: "exit", Key: key.NewNode().Public()}
	client := engine.exitDNSClient(peer.View(), server.URL)
	now := time.Now()
	client.cache.Clock = func() time.Time { return now }
	client.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		connections.Add(1)
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	resp, err := client.query(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := dnsFirstAddr(resp); !ok || ip.String() != "203.0.113.42" {
		t.Fatalf("unexpected answer %v", ip)
	}
	q[0] ^= 1 // A new DNS transaction for the same question.
	cached, err := engine.exitDNSClient(peer.View(), server.URL).query(t.Context(), q)
	if err != nil || len(cached) < 2 || cached[0] != q[0] || requests.Load() != 1 {
		t.Fatalf("cache miss or wrong transaction ID: %v", err)
	}
	now = now.Add(time.Minute + time.Second)
	if _, err := client.query(t.Context(), q); err != nil || requests.Load() != 2 || connections.Load() != 1 {
		t.Fatalf("TTL or connection reuse: requests=%d, connections=%d, err=%v", requests.Load(), connections.Load(), err)
	}
	other := peer.Clone()
	other.StableID = "different"
	if client == engine.exitDNSClient(other.View(), server.URL) {
		t.Fatal("cache shared between nodes")
	}
	other = peer.Clone()
	other.Key = key.NewNode().Public()
	if client == engine.exitDNSClient(other.View(), server.URL) {
		t.Fatal("cache reused across a key change")
	}
	engine.clearExitDNS()
	if client == engine.exitDNSClient(peer.View(), server.URL) {
		t.Fatal("cache survived logout")
	}

	redirect := httptest.NewServer(http.RedirectHandler(server.URL+"/dns-query", http.StatusTemporaryRedirect))
	defer redirect.Close()
	if _, err := exitDNSQuery(t.Context(), redirect.Client().Transport, redirect.URL, q); err == nil {
		t.Error("followed an exit DNS redirect")
	}
}

func TestExitRequiresNodeAndEngine(t *testing.T) {
	for _, id := range []string{"", "not-running"} {
		if fd, err := TailnetDialExitTCP(id, "example.test", 443, 100); err == nil || fd != -1 {
			t.Fatalf("got fd %d, error %v", fd, err)
		}
	}
}

func TestExitLocalhostNeverQueried(t *testing.T) {
	var engine inAppTailnet
	for _, host := range []string{"localhost", "LOCALHOST.", "private.localhost", "a.b.LocalHost.", "x.local"} {
		if _, err := engine.resolveExit(t.Context(), tailcfg.NodeView{}, "", host); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
}

func TestExitAAAAAfterAError(t *testing.T) {
	want := netip.MustParseAddr("2001:db8::42")
	var types []dnsmessage.Type
	got, err := lookupExitDNS(t.Context(), "example.test", func(ctx context.Context, q []byte) ([]byte, error) {
		var msg dnsmessage.Message
		if err := msg.Unpack(q); err != nil {
			return nil, err
		}
		question := msg.Questions[0]
		types = append(types, question.Type)
		if question.Type == dnsmessage.TypeA {
			return nil, errors.New("A failed")
		}
		msg.Response = true
		msg.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class},
			Body:   &dnsmessage.AAAAResource{AAAA: want.As16()},
		}}
		return msg.Pack()
	})
	if err != nil || got != want || len(types) != 2 || types[0] != dnsmessage.TypeA || types[1] != dnsmessage.TypeAAAA {
		t.Fatalf("queries %v, got %v: %v", types, got, err)
	}
}

func TestWireguardDNSRetries(t *testing.T) {
	peer := (&tailcfg.Node{ExitNodeDNSResolvers: []*dnstype.Resolver{
		{Addr: "192.0.2.1"}, {Addr: "[::ffff:192.0.2.2]:5353"}, {Addr: "[2001:db8::3]:53"}, {Addr: "192.0.2.4:8053"},
	}}).View()
	q, err := dnsQuery("example.test", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.1:53", "192.0.2.2:5353", "[2001:db8::3]:53", "192.0.2.4:8053"}
	calls := 0
	response, err := wireguardDNSQuery(t.Context(), peer, q, func(ctx context.Context, _ tailcfg.NodeView, dst netip.AddrPort) (net.Conn, error) {
		if dst.String() != want[calls] {
			t.Fatalf("resolver %v, want %s", dst, want[calls])
		}
		calls++
		c, s := net.Pipe()
		go func(i int) {
			defer s.Close()
			if i == 1 {
				return
			} // write fails
			if _, err := io.CopyN(io.Discard, s, int64(len(q)+2)); err != nil {
				return
			}
			if i == 2 {
				return
			} // no length
			binary.Write(s, binary.BigEndian, uint16(len(q)))
			if i == 3 {
				return
			} // no body
			reply := append([]byte(nil), q...)
			reply[2] |= 0x80
			s.Write(reply)
		}(calls)
		return c, nil
	})
	if err != nil || len(response) != len(q) || calls != len(want) {
		t.Fatalf("attempts=%d reply=%x err=%v", calls, response, err)
	}
}
