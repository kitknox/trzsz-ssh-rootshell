//go:build rootshell_tailscale

package tsengine

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/device"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/net/dns/publicdns"
	"tailscale.com/net/netx"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/ipproto"
)

// The app framework supplies these hooks in its disposable module copies.
// Unmodified modules (including the standalone VPN extension) stay buildable.
type exitLookup interface {
	BrowserExit(tailcfg.StableNodeID) (tailcfg.NodeView, string)
	BrowserMagicDNS(string) (netip.Addr, bool)
}
type flowDevice interface {
	SetExitFlowLookup(func([]byte, bool) (device.NoisePublicKey, bool))
}

// dialSystem is the packet tunnel's SystemDial. iOS sends DNS over TCP and
// HTTPS through it whatever the routes say, which would miss a resolver on the
// tailnet and leak queries around an exit node. Control and DERP use system.
func (e *Engine) dialSystem(system netx.DialFunc) netx.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dst, err := netip.ParseAddrPort(addr); err == nil && e.Dialer.UseNetstackForIP(dst.Addr()) && e.isResolver(dst) {
			return e.Dialer.NetstackDialTCP(ctx, dst)
		}
		return system(ctx, network, addr)
	}
}

// isResolver reports whether dst is a DNS server: by its port or a public DoH
// address, or because the tailnet or exit node lists it.
func (e *Engine) isResolver(dst netip.AddrPort) bool {
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	if dst.Port() == 53 {
		return true
	}
	if _, _, ok := publicdns.DoHEndpointFromIP(dst.Addr()); ok && dst.Port() == 443 {
		return true
	}
	nm := e.LB.NetMap()
	if nm == nil {
		return false
	}
	at := func(r *dnstype.Resolver) bool { return resolverAt(r, dst) }
	if slices.ContainsFunc(nm.DNS.Resolvers, at) || slices.ContainsFunc(nm.DNS.FallbackResolvers, at) {
		return true
	}
	for _, rs := range nm.DNS.Routes {
		if slices.ContainsFunc(rs, at) {
			return true
		}
	}
	if prefs := e.LB.Prefs(); prefs.Valid() {
		if peer, ok := nm.PeerWithStableID(prefs.ExitNodeID()); ok {
			for _, r := range peer.ExitNodeDNSResolvers().All() {
				if r.Valid() && at(r.AsStruct()) {
					return true
				}
			}
		}
	}
	return false
}

// resolverAt reports whether the forwarder dials dst for r.
func resolverAt(r *dnstype.Resolver, dst netip.AddrPort) bool {
	if r == nil {
		return false
	}
	if ipp, ok := r.IPPort(); ok {
		return ipp == dst
	}
	u, err := url.Parse(r.Addr)
	if err != nil || u.Scheme != "https" {
		return false // http is an exit node's PeerAPI, never dialed here
	}
	if port := cmp.Or(u.Port(), "443"); port != strconv.Itoa(int(dst.Port())) {
		return false
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && ip.Unmap() == dst.Addr() {
		return true
	}
	return slices.Contains(r.BootstrapResolution, dst.Addr()) || slices.Contains(publicdns.DoHIPsOfBase(r.Addr), dst.Addr())
}

var errNoExit = errors.New("Tailscale exit node is unavailable")

func usableExit(peer tailcfg.NodeView) bool {
	return peer.Valid() && !peer.Expired() && peer.Online().Get() && tsaddr.ContainsExitRoutes(peer.AllowedIPs())
}

// ExitNode returns a live exit and its PeerAPI URL. Recheck on every dial,
// including when using a route restored before this engine started.
func (e *Engine) ExitNode(id string) (tailcfg.NodeView, string, error) {
	lookup, ok := any(e.LB).(exitLookup)
	if !ok || id == "" || !e.Userspace {
		return tailcfg.NodeView{}, "", errNoExit
	}
	peer, base := lookup.BrowserExit(tailcfg.StableNodeID(id))
	if !usableExit(peer) {
		return tailcfg.NodeView{}, "", errNoExit
	}
	return peer, base, nil
}

func (e *Engine) MagicDNS(name string) (netip.Addr, bool) {
	lookup, ok := any(e.LB).(exitLookup)
	if !ok {
		return netip.Addr{}, false
	}
	return lookup.BrowserMagicDNS(name)
}

// Use a separate TCP source port range below gVisor's ephemeral ports.
// No netstack TCP listener or other explicit bind may use these ports:
// even a late retransmit after cleanup must never use the global route.
// Only TCP carries a pin. ICMP errors follow ordinary peer/source checks.
const firstExitPort, lastExitPort = 4096, 15999

type exitFlow struct {
	local, remote netip.AddrPort
	peer          tailcfg.NodeView
}

type exitFlows struct {
	once     sync.Once
	stack    *stack.Stack
	peerByID func(tailcfg.NodeID) (tailcfg.NodeView, bool)
	mu       sync.Mutex
	next     uint16
	active   map[uint16]exitFlow
}

func (f *exitFlows) init(e *Engine) {
	dev, err := wireguardDevice(e.wg)
	if err != nil {
		return
	}
	hook, ok := any(dev).(flowDevice)
	if !ok {
		return
	}
	s, err := netstackStack(e.Netstack)
	if err != nil {
		return
	}
	if low, _ := s.PortRange(); low <= lastExitPort {
		return
	}
	f.stack, f.peerByID = s, e.LB.PeerByID
	f.active = make(map[uint16]exitFlow)
	hook.SetExitFlowLookup(f.lookup)
}

func (f *exitFlows) reserve(local netip.Addr, remote netip.AddrPort, peer tailcfg.NodeView) (exitFlow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for range lastExitPort - firstExitPort + 1 {
		if f.next < firstExitPort || f.next > lastExitPort {
			f.next = firstExitPort
		}
		port := f.next
		f.next++
		if _, used := f.active[port]; !used {
			flow := exitFlow{netip.AddrPortFrom(local, port), remote, peer}
			f.active[port] = flow
			return flow, nil
		}
	}
	return exitFlow{}, errors.New("Tailscale exit node TCP ports exhausted")
}

func (f *exitFlows) release(port uint16) {
	f.mu.Lock()
	delete(f.active, port)
	f.mu.Unlock()
}

// Only the exact reverse tuple from the pinned public key can bypass the
// ordinary source-prefix check. Never grant a second peer a global /0.
func (f *exitFlows) lookup(buf []byte, inbound bool) (key device.NoisePublicKey, handled bool) {
	var p packet.Parsed
	p.Decode(buf)
	local, remote := p.Src, p.Dst
	if inbound {
		local, remote = remote, local
	}
	if p.IPProto != ipproto.TCP || local.Port() < firstExitPort || local.Port() > lastExitPort {
		return key, false
	}
	f.mu.Lock()
	flow, ok := f.active[local.Port()]
	f.mu.Unlock()
	if !ok || flow.local != local || flow.remote != remote {
		return key, true
	}
	peer, ok := f.peerByID(flow.peer.ID())
	if !ok || !usableExit(peer) || peer.Key() != flow.peer.Key() || peer.StableID() != flow.peer.StableID() {
		return key, true
	}
	return peer.Key().Raw32(), true
}

type exitConn struct {
	*gonet.TCPConn
	release func()
}

func (c *exitConn) Close() error {
	err := c.TCPConn.Close()
	c.release()
	return err
}

// DialExitTCP bypasses the system dialer and the default route. Install
// the pin before gVisor can send the SYN, keeping it through half-closes.
func (e *Engine) DialExitTCP(ctx context.Context, peer tailcfg.NodeView, dst netip.AddrPort) (net.Conn, error) {
	f := &e.exits
	f.once.Do(func() { f.init(e) })
	local := e.SelfAddr(dst.Addr().Is4())
	if f.stack == nil || !local.IsValid() || !usableExit(peer) {
		return nil, errNoExit
	}
	flow, err := f.reserve(local, dst, peer)
	if err != nil {
		return nil, err
	}
	addr := func(ap netip.AddrPort) tcpip.FullAddress {
		return tcpip.FullAddress{Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}
	}
	proto := ipv4.ProtocolNumber
	if dst.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	c, err := gonet.DialTCPWithBind(ctx, f.stack, addr(flow.local), addr(dst), proto)
	if err != nil {
		f.release(flow.local.Port())
		return nil, err
	}
	return &exitConn{c, sync.OnceFunc(func() {
		// Allow queued data and the FIN exchange to drain after Close.
		time.AfterFunc(30*time.Second, func() { f.release(flow.local.Port()) })
	})}, nil
}
