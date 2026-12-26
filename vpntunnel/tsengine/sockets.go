//go:build rootshell_tailscale

/*
MIT License

Copyright (c) 2023-2026 The Trzsz SSH Authors.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package tsengine

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"time"
	"unsafe"

	"github.com/tailscale/wireguard-go/device"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/derp"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/magicsock"
	"tailscale.com/wgengine/netstack"
	"tailscale.com/wgengine/wgint"
)

// udpReceiveBuffer holds a full tsshd KCP window (1024 packets). gVisor's
// 212 KiB default drops bursts tsshd's 1 MiB OS socket would have held.
const udpReceiveBuffer = 2 << 20

// ErrResetStuck means a socket reset didn't finish; the engine may be wedged.
var ErrResetStuck = errors.New("tailscale socket reset is stuck")

const (
	stuckTimeout   = 10 * time.Second
	unstickEvery   = 250 * time.Millisecond
	maxStackDumpSz = 256 << 10
)

// ResetSockets replaces the UDP sockets under WireGuard and restarts its
// receive loops. iOS reclaims a suspended app's sockets; the loops exit on
// the read error and Tailscale never restarts them, leaving peers on DERP.
// Only the bind restarts: Down/Up would also stop every peer and drop its
// session, staging all traffic behind fresh handshakes. away is how long the
// app was in the background.
func (e *Engine) ResetSockets(away time.Duration) error {
	if !e.resetMu.TryLock() {
		e.logf("socket reset already running")
		return nil
	}
	defer e.resetMu.Unlock()
	if e.ctx.Err() != nil {
		return nil
	}
	dev, err := wireguardDevice(e.wg)
	if err != nil {
		return err
	}
	start := time.Now()
	// Rebind opens fresh sockets between the close and the update, which
	// starts receive loops on them (an update alone would read the old ones).
	if !e.await("bind close", true, func() {
		if err := dev.BindClose(); err != nil {
			e.logf("bind close: %v", err)
		}
	}) {
		return ErrResetStuck
	}
	if away >= derp.KeepAlive {
		// A relay connection this old may be dead, which Rebind takes 3 s to
		// notice. A ping of it that is already out leaves the new one alone only
		// with scripts/_app-tailscale/derp-ping.patch.
		if err := e.magic.DebugBreakDERPConns(); err != nil {
			e.logf("relay reconnect: %v", err)
		}
	}
	e.magic.Rebind()
	var openErr error
	if !e.await("bind open", false, func() { openErr = dev.BindUpdate() }) {
		return ErrResetStuck
	}
	if openErr != nil {
		return fmt.Errorf("bind open: %w", openErr)
	}
	e.renewSessions(start, true)
	go e.repeatRenewal(start)
	e.magic.ReSTUN("rootshell-foreground")
	if e.NetMon != nil {
		// Notices another Wi-Fi network, whose interface has the same name.
		e.NetMon.Poll()
	}
	e.logf("reset sockets in %v", time.Since(start).Round(time.Millisecond))
	return nil
}

// renewSessions starts a handshake with every peer that had a session before
// since. WireGuard would keep using a session its peer has dropped: Go's
// monotonic clock stops while the device sleeps, so the keys look young, and
// 15 s pass before the silence makes it try new ones. It reports whether a
// peer that needs new keys is still without them.
func (e *Engine) renewSessions(since time.Time, first bool) (pending bool) {
	dev, err := wireguardDevice(e.wg)
	if err != nil {
		return false
	}
	for _, k := range e.peerKeys() {
		p, ok := dev.LookupActivePeer(k)
		if !ok {
			continue
		}
		// Wall clock: it counts the sleep.
		last := wgint.PeerOf(p).LastHandshake()
		if last.IsZero() || last.After(since) {
			continue
		}
		expired := since.Sub(last) >= device.RejectAfterTime
		if expired {
			// Holds packets back for the new keys, and lifts the 5 s limit
			// between handshakes: the last one may have gone nowhere.
			p.ExpireCurrentKeypairs()
			pending = true
		}
		// A session that is still good carries traffic meanwhile.
		if expired || first {
			if err := p.SendHandshakeInitiation(false); err != nil {
				e.logf("renew session: %v", err)
			}
		}
	}
	return pending
}

// repeatRenewal covers a handshake lost while the relay reconnects or the
// network settles; WireGuard itself would wait 5 s. The pauses grow so that a
// slow link can finish one.
func (e *Engine) repeatRenewal(since time.Time) {
	for _, pause := range []time.Duration{time.Second, 2 * time.Second} {
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(pause):
		}
		if !e.renewSessions(since, false) {
			return
		}
	}
}

// await runs fn and reports whether it returned in time. With unstick it
// keeps freeing WireGuard's receive loops meanwhile, since its bind close
// waits for them. A magicsock rebind racing it (link change, send error)
// hands them a live socket. Older wireguard-go let packets staged for peers
// without a session hold the whole buffer pool they needed to see the close.
func (e *Engine) await(what string, unstick bool, fn func()) bool {
	var peers []device.NoisePublicKey
	if unstick {
		peers = e.peerKeys()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	tick := time.NewTicker(unstickEvery)
	defer tick.Stop()
	deadline := time.After(stuckTimeout)
	unstuck := false
	for {
		select {
		case <-done:
			return true
		case <-tick.C:
			if !unstick {
				continue
			}
			if !unstuck {
				e.logf("%s is waiting on a receive loop; closing sockets, dropping staged packets", what)
				unstuck = true
			}
			e.closeMagicSockets()
			e.flushStaged(peers)
		case <-deadline:
			e.logf("%s stuck after %v", what, stuckTimeout)
			e.dumpGoroutines()
			return false
		}
	}
}

// closeMagicSockets closes magicsock's current UDP sockets without
// replacing them, which ends any receive loop reading them.
func (e *Engine) closeMagicSockets() {
	if e.magic == nil {
		return
	}
	v := reflect.ValueOf(e.magic).Elem()
	for _, name := range []string{"pconn4", "pconn6"} {
		if c := rebindingConn(v, name); c != nil {
			c.Close()
		}
	}
}

// peerKeys lists the netmap's peers, read before a close takes the netmap away.
func (e *Engine) peerKeys() []device.NoisePublicKey {
	if e.LB == nil {
		return nil
	}
	nm := e.LB.NetMap()
	if nm == nil {
		return nil
	}
	keys := make([]device.NoisePublicKey, 0, len(nm.Peers))
	for _, p := range nm.Peers {
		keys = append(keys, device.NoisePublicKey(p.Key().Raw32()))
	}
	return keys
}

// flushStaged drops packets waiting on a handshake, which returns their
// buffers to WireGuard's pool. Peers handshake again when traffic resumes.
func (e *Engine) flushStaged(peers []device.NoisePublicKey) {
	if len(peers) == 0 {
		return
	}
	dev, err := wireguardDevice(e.wg)
	if err != nil {
		return
	}
	for _, k := range peers {
		if p, ok := dev.LookupActivePeer(k); ok {
			p.FlushStagedPackets(0) // 0: no limit
		}
	}
}

// rebindingConn reaches magicsock.Conn's unexported socket field.
// TestWireguardDevice catches a rename.
func rebindingConn(conn reflect.Value, name string) *magicsock.RebindingUDPConn {
	f := conn.FieldByName(name)
	if !f.IsValid() || f.Type() != reflect.TypeFor[magicsock.RebindingUDPConn]() {
		return nil
	}
	return (*magicsock.RebindingUDPConn)(unsafe.Pointer(f.UnsafeAddr()))
}

func (e *Engine) dumpGoroutines() {
	buf := make([]byte, maxStackDumpSz)
	n := runtime.Stack(buf, true)
	e.logf("goroutines:\n%s", buf[:n])
}

// setUDPReceiveBuffer sets the default receive buffer of netstack UDP
// endpoints created from now on; Tailscale leaves gVisor's default.
func setUDPReceiveBuffer(ns *netstack.Impl, size int) error {
	s, err := netstackStack(ns)
	if err != nil {
		return err
	}
	opt := tcpip.ReceiveBufferSizeOption{Min: stack.MinBufferSize, Default: size, Max: max(size, stack.DefaultMaxBufferSize)}
	if err := s.SetOption(opt); err != nil {
		return fmt.Errorf("set receive buffer: %v", err)
	}
	return nil
}

// netstackStack reaches netstack's unexported gVisor stack.
// TestUDPReceiveBuffer catches a rename.
func netstackStack(ns *netstack.Impl) (*stack.Stack, error) {
	f := reflect.ValueOf(ns).Elem().FieldByName("ipstack")
	if !f.IsValid() || f.Type() != reflect.TypeFor[*stack.Stack]() {
		return nil, fmt.Errorf("%T has no ipstack field", ns)
	}
	s := *(**stack.Stack)(unsafe.Pointer(f.UnsafeAddr()))
	if s == nil {
		return nil, errors.New("netstack has no stack")
	}
	return s, nil
}

// wireguardDevice reaches wgengine's unexported device: Tailscale has no
// public way to restart the bind. TestWireguardDevice catches a rename.
func wireguardDevice(eng wgengine.Engine) (*device.Device, error) {
	v := reflect.ValueOf(eng)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		return nil, fmt.Errorf("unexpected engine type %T", eng)
	}
	f := v.Elem().FieldByName("wgdev")
	if !f.IsValid() || f.Type() != reflect.TypeFor[*device.Device]() {
		return nil, fmt.Errorf("%T has no wgdev field", eng)
	}
	dev := *(**device.Device)(unsafe.Pointer(f.UnsafeAddr()))
	if dev == nil {
		return nil, errors.New("wireguard device not created")
	}
	return dev, nil
}
