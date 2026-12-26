package iosbridge

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trzsz/tsshd/tsshd"
)

// routingBackend reaches one address over the tailnet.
type routingBackend struct {
	tailnetBackend
	host string
}

var errFakeDial = errors.New("fake dial")

func (b routingBackend) running() bool { return true }
func (b routingBackend) resolve(_ context.Context, host string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(host)
	return ip, err == nil && host == b.host
}
func (b routingBackend) dialUDP(context.Context, netip.AddrPort, uint16) (net.Conn, error) {
	return nil, errFakeDial
}

func TestTransportKnowsItsTailnetPath(t *testing.T) {
	if !tailnetBuilt {
		t.Skip("built without Tailscale")
	}
	use := func(b tailnetBackend) {
		tailnetMu.Lock()
		defer tailnetMu.Unlock()
		tailnetCur = b
	}
	t.Cleanup(func() { use(nil) })
	for _, tc := range []struct {
		host string
		want bool
	}{{"100.64.0.9", true}, {"192.0.2.9", false}} {
		use(routingBackend{host: "100.64.0.9"})
		var used atomic.Bool
		opts := &tsshd.UdpClientOptions{}
		useTailnetForTransport(opts, tc.host, &used)
		dial := func() { opts.DialUDP("udp", net.JoinHostPort(tc.host, "22"), time.Second) }
		dial()
		if used.Load() != tc.want {
			t.Errorf("%s: used = %v", tc.host, used.Load())
		}
		use(nil) // stopped: a reconnect meanwhile does not make it unrelated
		dial()
		if used.Load() != tc.want {
			t.Errorf("%s: used = %v after a stop", tc.host, used.Load())
		}
	}
}
