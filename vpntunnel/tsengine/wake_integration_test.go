//go:build rootshell_tailscale && rootshell_wake_test

package tsengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"
)

const echoPort = 7777

// wakePair is a client and a server with an echo service, on one tailnet.
type wakePair struct {
	t              *testing.T
	relay          *freezingProxy
	client, server *Engine
	addr           netip.AddrPort
	echoes         uint64

	mu   sync.Mutex
	logs []string
}

func newWakePair(t *testing.T) *wakePair {
	p := &wakePair{t: t}
	control := startControl(t, "")
	control.AllOnline = true
	control.DERPMap = integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	for _, region := range control.DERPMap.Regions {
		for _, node := range region.Nodes {
			p.relay = newFreezingProxy(t, node.DERPPort)
			node.DERPPort = p.relay.port()
		}
	}
	start := func(host string, started func(*Engine)) *Engine {
		e, err := Start(Config{
			Logf: func(format string, a ...any) {
				line := fmt.Sprintf(host+": "+format, a...)
				t.Log(line)
				p.mu.Lock()
				defer p.mu.Unlock()
				p.logs = append(p.logs, line)
			},
			Prefs:      Prefs{Hostname: host},
			ControlURL: control.HTTPTestServer.URL,
			StateDir:   t.TempDir(),
			Store:      &memStore{m: map[string][]byte{}},
			Started:    started,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(e.Close)
		waitStatus(t, e, host, func(s Status) bool { return s.State == "Running" })
		return e
	}
	p.server = start("server", func(e *Engine) {
		e.Netstack.GetTCPHandlerForFlow = func(_, dst netip.AddrPort) (func(net.Conn), bool) {
			return func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}, true
		}
		e.Netstack.GetUDPHandlerForFlow = func(_, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
			return func(c nettype.ConnPacketConn) {
				defer c.Close()
				io.Copy(c, c)
			}, true
		}
	})
	p.relay.freezable.Store(true)
	p.client = start("client", nil)
	p.relay.freezable.Store(false)
	waitStatus(t, p.client, "peer", func(s Status) bool { return len(s.Peers) == 1 })
	p.addr = netip.AddrPortFrom(p.server.SelfAddr(true), echoPort)
	return p
}

// freezingProxy forwards to the relay. Once frozen, the client's connections
// stay open but carry nothing, like those of a NAT that forgot them.
type freezingProxy struct {
	net.Listener
	freezable, frozen atomic.Bool
}

func newFreezingProxy(t *testing.T, port int) *freezingProxy {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	p := &freezingProxy{Listener: l}
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				in.Close()
				continue
			}
			freezable := p.freezable.Load()
			go p.copy(out, in, freezable)
			go p.copy(in, out, freezable)
		}
	}()
	return p
}

func (p *freezingProxy) port() int { return p.Addr().(*net.TCPAddr).Port }

func (p *freezingProxy) copy(dst, src net.Conn, freezable bool) {
	defer dst.Close()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if err != nil {
			return
		}
		if freezable && p.frozen.Load() {
			continue
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			return
		}
	}
}

func (p *wakePair) dial(network string) net.Conn {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(p.t.Context(), 20*time.Second)
	defer cancel()
	c, err := p.client.Dialer.UserDial(ctx, network, p.addr.String())
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { c.Close() })
	return c
}

// echo returns how long c takes to answer. UDP repeats itself like tsshd's
// client does; TCP is left to its own retransmits. Every call sends something
// else, so that a late answer to an earlier one does not count.
func (p *wakePair) echo(c net.Conn, udp bool) time.Duration {
	p.t.Helper()
	p.echoes++
	msg := binary.BigEndian.AppendUint64(nil, p.echoes)
	start := time.Now()
	c.SetDeadline(start.Add(45 * time.Second))
	defer c.SetDeadline(time.Time{})
	if udp {
		stop := make(chan struct{})
		var sender sync.WaitGroup
		sender.Go(func() {
			for {
				c.Write(msg)
				select {
				case <-stop:
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
		})
		defer sender.Wait()
		defer close(stop)
	} else if _, err := c.Write(msg); err != nil {
		p.t.Fatal(err)
	}
	for got := make([]byte, len(msg)); !bytes.Equal(got, msg); {
		if _, err := io.ReadFull(c, got); err != nil {
			p.t.Fatalf("no echo after %v: %v", time.Since(start), err)
		}
	}
	return time.Since(start)
}

func field[T any](v reflect.Value, name string) *T {
	f := v.FieldByName(name)
	if f.Type() != reflect.TypeFor[T]() {
		panic(name + " is a " + f.Type().String())
	}
	return (*T)(unsafe.Pointer(f.UnsafeAddr()))
}

func (p *wakePair) peer(of *Engine) *device.Peer {
	p.t.Helper()
	dev, err := wireguardDevice(of.wg)
	if err != nil {
		p.t.Fatal(err)
	}
	for _, k := range of.peerKeys() {
		if peer, ok := dev.LookupActivePeer(k); ok {
			return peer
		}
	}
	p.t.Fatal("no active peer")
	return nil
}

// sleep makes the client look suspended for d on a sleeping phone: by the wall
// clock its session is d old and the server has dropped it, by its own clock
// the session is young. Its sockets are gone, as iOS leaves them.
func (p *wakePair) sleep(d time.Duration) {
	p.t.Helper()
	// Handshakes within 17 ms have the same timestamp and look like a replay.
	time.Sleep(50 * time.Millisecond)
	dev, err := wireguardDevice(p.server.wg)
	if err != nil {
		p.t.Fatal(err)
	}
	peer := p.peer(p.server)
	keys := field[device.Keypairs](reflect.ValueOf(peer).Elem(), "keypairs")
	keys.RLock()
	for _, name := range []string{"current", "previous"} {
		dev.DeleteKeypair(*field[*device.Keypair](reflect.ValueOf(keys).Elem(), name))
	}
	keys.RUnlock()
	peer.ExpireCurrentKeypairs()
	field[atomic.Int64](reflect.ValueOf(p.peer(p.client)).Elem(), "lastHandshakeNano").Add(-int64(d))
	p.client.closeMagicSockets()
}

func (p *wakePair) reset(away time.Duration) {
	p.t.Helper()
	if err := p.client.ResetSockets(away); err != nil {
		p.t.Fatal(err)
	}
}

func within(t *testing.T, what string, got, limit time.Duration) {
	t.Helper()
	t.Logf("%s answered after %v", what, got.Round(time.Millisecond))
	if got > limit {
		t.Errorf("%s took %v, want at most %v", what, got, limit)
	}
}

func TestWakeAfterSleep(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			p := newWakePair(t)
			c := p.dial(network)
			p.echo(c, network == "udp")
			p.sleep(10 * time.Minute)
			p.reset(10 * time.Minute)
			within(t, network, p.echo(c, network == "udp"), 500*time.Millisecond)
		})
	}
}

// Traffic can come before the reset, and its handshake is lost.
func TestWakeHandshakeIntoDeadSocket(t *testing.T) {
	p := newWakePair(t)
	c := p.dial("udp")
	p.echo(c, true)
	p.sleep(10 * time.Minute)
	dev, _ := wireguardDevice(p.client.wg)
	if err := dev.BindClose(); err != nil {
		t.Fatal(err)
	}
	p.peer(p.client).ExpireCurrentKeypairs()
	c.Write([]byte("too early"))
	time.Sleep(200 * time.Millisecond)
	p.reset(10 * time.Minute)
	within(t, "udp", p.echo(c, true), 500*time.Millisecond)
}

// The handshake that follows the reset is lost too.
func TestWakeRepeatsLostHandshake(t *testing.T) {
	p := newWakePair(t)
	c := p.dial("udp")
	p.echo(c, true)
	p.sleep(10 * time.Minute)
	dev, _ := wireguardDevice(p.server.wg)
	if err := dev.BindClose(); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(500*time.Millisecond, func() {
		p.server.magic.Rebind()
		dev.BindUpdate()
	})
	p.reset(10 * time.Minute)
	// The relay would only delay the handshake: forget it, but not when it was
	// sent, so that the late answer finds nobody.
	peer := p.peer(p.client)
	peer.ExpireCurrentKeypairs()
	h := field[device.Handshake](reflect.ValueOf(peer).Elem(), "handshake")
	mu := field[sync.RWMutex](reflect.ValueOf(h).Elem(), "mutex")
	mu.Lock()
	*field[time.Time](reflect.ValueOf(h).Elem(), "lastSentHandshake") = time.Now()
	mu.Unlock()
	within(t, "udp", p.echo(c, true), 2*time.Second)
}

// A session the server still accepts carries traffic throughout.
func TestWakeKeepsYoungSession(t *testing.T) {
	p := newWakePair(t)
	c := p.dial("udp")
	p.echo(c, true)
	time.Sleep(device.RekeyTimeout) // or a new handshake would not be sent yet
	before := p.client.Status().Peers[0].LastHandshake
	p.client.closeMagicSockets()
	p.reset(10 * time.Second)
	within(t, "udp", p.echo(c, true), 300*time.Millisecond)
	waitStatus(t, p.client, "a new handshake", func(s Status) bool { return s.Peers[0].LastHandshake > before })
}
