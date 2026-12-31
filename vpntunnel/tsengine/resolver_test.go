//go:build rootshell_tailscale

package tsengine

import (
	"net/netip"
	"testing"

	"tailscale.com/types/dnstype"
)

func TestResolverAt(t *testing.T) {
	bootstrap := []netip.Addr{netip.MustParseAddr("203.0.113.54"), netip.MustParseAddr("2001:db8::54")}
	for _, c := range []struct {
		r    dnstype.Resolver
		dst  string
		want bool
	}{
		{dnstype.Resolver{Addr: "203.0.113.53"}, "203.0.113.53:53", true},
		{dnstype.Resolver{Addr: "203.0.113.53:5353"}, "203.0.113.53:5353", true},
		{dnstype.Resolver{Addr: "203.0.113.53:5353"}, "203.0.113.53:443", false},
		{dnstype.Resolver{Addr: "https://dns.corp.example/q", BootstrapResolution: bootstrap}, "203.0.113.54:443", true},
		{dnstype.Resolver{Addr: "https://dns.corp.example/q", BootstrapResolution: bootstrap}, "[2001:db8::54]:443", true},
		{dnstype.Resolver{Addr: "https://dns.corp.example/q", BootstrapResolution: bootstrap}, "203.0.113.55:443", false},
		{dnstype.Resolver{Addr: "https://dns.corp.example:8443/q", BootstrapResolution: bootstrap}, "203.0.113.54:443", false},
		{dnstype.Resolver{Addr: "https://203.0.113.55:8443/q"}, "203.0.113.55:8443", true},
		{dnstype.Resolver{Addr: "https://[2001:db8::55]/q"}, "[2001:db8::55]:443", true},
		{dnstype.Resolver{Addr: "https://dns.google/dns-query"}, "8.8.8.8:443", true},
		{dnstype.Resolver{Addr: "http://100.64.0.1:4000/dns-query"}, "100.64.0.1:4000", false},
	} {
		if got := resolverAt(&c.r, netip.MustParseAddrPort(c.dst)); got != c.want {
			t.Errorf("%s at %s: %v", c.r.Addr, c.dst, got)
		}
	}
}
