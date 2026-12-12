//go:build rootshell_tailscale

package iosbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/dnscache"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func (t *inAppTailnet) dialExitTCP(ctx context.Context, id, host string, port uint16) (net.Conn, error) {
	peer, base, err := t.core.ExitNode(id)
	if err != nil {
		return nil, err
	}
	ip, err := t.resolveExit(ctx, peer, base, host)
	if err != nil {
		return nil, err
	}
	if !ip.IsGlobalUnicast() || ip.Zone() != "" {
		return nil, fmt.Errorf("invalid exit node destination %s", ip)
	}
	dst := netip.AddrPortFrom(ip, port)
	var c net.Conn
	if tsaddr.IsTailscaleIP(ip) {
		// Keep direct peer traffic inside the tailnet. Unknown tailnet IPs
		// must not be handed to an unrelated default route.
		pr, ok := t.core.LB.PeerForIP(ip)
		if !ok || pr.IsSelf || !pr.Route.IsSingleIP() {
			return nil, fmt.Errorf("unknown Tailscale peer %s", ip)
		}
		c, err = t.core.Dialer.NetstackDialTCP(ctx, dst)
	} else {
		c, err = t.core.DialExitTCP(ctx, peer, dst)
	}
	if err != nil {
		return nil, err
	}
	return t.traffic.track(c, false), nil
}

func (t *inAppTailnet) resolveExit(ctx context.Context, peer tailcfg.NodeView, base, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "" || name == "localhost" || strings.HasSuffix(name, ".localhost") || strings.HasSuffix(name, ".local") {
		return netip.Addr{}, fmt.Errorf("invalid exit node host %q", host)
	}
	if ip, ok := t.core.MagicDNS(name); ok {
		return ip.Unmap(), nil
	}

	// Use only the selected peer's resolver. The general UserDialPlan can
	// use the system resolver or a different, app-wide exit node.
	if base != "" {
		return lookupExitDNS(ctx, name, t.exitDNSClient(peer, base).query)
	}
	return lookupExitDNS(ctx, name, func(ctx context.Context, q []byte) ([]byte, error) {
		return wireguardDNSQuery(ctx, peer, q, t.core.DialExitTCP)
	})
}

func lookupExitDNS(ctx context.Context, name string, query func(context.Context, []byte) ([]byte, error)) (netip.Addr, error) {
	var lastErr error
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		if err := ctx.Err(); err != nil {
			return netip.Addr{}, err
		}
		q, err := dnsQuery(name, typ)
		if err != nil {
			return netip.Addr{}, err
		}
		// Leave time for IPv6 if the IPv4 query stalls.
		attempt, cancel := context.WithTimeout(ctx, tailnetResolveTimeout)
		response, err := query(attempt, q)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if ip, ok := dnsFirstAddr(response); ok {
			return ip.Unmap(), nil
		}
	}
	if lastErr != nil {
		return netip.Addr{}, fmt.Errorf("exit node DNS: %w", lastErr)
	}
	return netip.Addr{}, fmt.Errorf("exit node could not resolve %s", name)
}

// Keep PeerAPI connections and TTL-bound answers local to this engine and
// exit. A changed peer key or endpoint must never reuse an old connection.
type exitDNSKey struct {
	id   tailcfg.StableNodeID
	node tailcfg.NodeID
	key  key.NodePublic
	base string
}

type exitDNSClient struct {
	base      string
	transport http.Transport
	cache     dnscache.MessageCache
}

func (t *inAppTailnet) exitDNSClient(peer tailcfg.NodeView, base string) *exitDNSClient {
	k := exitDNSKey{peer.StableID(), peer.ID(), peer.Key(), base}
	t.mu.Lock()
	defer t.mu.Unlock()
	if c := t.exitDNS.Get(k); c != nil {
		return c
	}
	c := &exitDNSClient{base: base}
	c.transport.IdleConnTimeout = 30 * time.Second
	c.transport.MaxIdleConnsPerHost = 4
	c.transport.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		dst, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, err
		}
		// net/http may detach the dial from the request deadline.
		ctx, cancel := context.WithTimeout(ctx, tailnetResolveTimeout)
		defer cancel()
		return t.core.DialExitTCP(ctx, peer, dst)
	}
	t.exitDNS.MaxEntries = 16
	t.exitDNS.Set(k, c)
	return c
}

func (t *inAppTailnet) clearExitDNS() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.exitDNS.ForEach(func(_ exitDNSKey, c *exitDNSClient) { c.transport.CloseIdleConnections() })
	t.exitDNS.Clear()
}

func (c *exitDNSClient) query(ctx context.Context, q []byte) ([]byte, error) {
	var buf bytes.Buffer
	if c.cache.ReplyFromCache(&buf, q) == nil {
		return buf.Bytes(), nil
	}
	response, err := exitDNSQuery(ctx, &c.transport, c.base, q)
	if err == nil {
		_ = c.cache.AddCacheEntry(q, response)
	}
	return response, err
}

func exitDNSQuery(ctx context.Context, transport http.RoundTripper, base string, q []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/dns-query", bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	res, err := transport.RoundTrip(req) // no redirects
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/dns-message" {
		return nil, fmt.Errorf("unexpected DNS response (%s)", res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, 65535))
}

// WireGuard-only exits advertise resolver addresses instead of PeerAPI.
func wireguardDNSQuery(ctx context.Context, peer tailcfg.NodeView, q []byte,
	dial func(context.Context, tailcfg.NodeView, netip.AddrPort) (net.Conn, error)) ([]byte, error) {
	var lastErr error
	resolvers := peer.ExitNodeDNSResolvers()
	for i, resolver := range resolvers.All() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !resolver.Valid() {
			continue
		}
		dst, ok := resolver.AsStruct().IPPort()
		if !ok || dst.Port() == 0 {
			continue
		}
		dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
		budget := tailnetResolveTimeout
		if deadline, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(deadline)/time.Duration(resolvers.Len()-i))
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		var response []byte
		c, err := dial(attempt, peer, dst)
		if err == nil {
			response, err = exchangeExitDNS(attempt, c, q)
		}
		cancel()
		if err == nil {
			return response, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("no DNS resolver available on the selected exit node")
}

func exchangeExitDNS(ctx context.Context, c net.Conn, q []byte) ([]byte, error) {
	defer c.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := c.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var size uint16
	if err := binary.Read(c, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	response := make([]byte, size)
	if _, err := io.ReadFull(c, response); err != nil {
		return nil, err
	}
	if len(response) < 12 || !bytes.Equal(response[:2], q[:2]) {
		return nil, errors.New("invalid exit DNS response")
	}
	return response, nil
}
