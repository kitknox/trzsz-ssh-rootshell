//go:build rootshell_tailscale && rootshell_wake_test && darwin

package tsengine

import (
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/net/netmon"
)

// The relay connection is dead but looks open, and there is no direct path.
func TestWakeRelayOnly(t *testing.T) { testWakeRelay(t, false) }

// Tailscale rebinds by itself too, such as after a send into a dead socket. It
// may be waiting for an answer on the old connection when the reset comes.
func TestWakeRelayAfterRebind(t *testing.T) { testWakeRelay(t, true) }

func testWakeRelay(t *testing.T, rebind bool) {
	envknob.Setenv("TS_DEBUG_ALWAYS_USE_DERP", "true")
	t.Cleanup(func() { envknob.Setenv("TS_DEBUG_ALWAYS_USE_DERP", "") })
	// The relay's local address has to be on the default interface, as it is on
	// a phone, or Rebind drops the connection without asking.
	netmon.UpdateLastKnownDefaultRouteInterface("lo0")
	t.Cleanup(func() { netmon.UpdateLastKnownDefaultRouteInterface("none") })
	p := newWakePair(t)
	c := p.dial("udp")
	p.echo(c, true)
	p.relay.frozen.Store(true)
	p.sleep(10 * time.Minute)
	p.mu.Lock()
	p.logs = nil
	p.mu.Unlock()
	if rebind {
		p.client.magic.Rebind()
		time.Sleep(200 * time.Millisecond)
	}
	p.reset(10 * time.Minute)
	within(t, "udp", p.echo(c, true), 500*time.Millisecond)

	// Rebind asks a connection it knows for 3 s, then closes its region's.
	time.Sleep(3500 * time.Millisecond)
	p.mu.Lock()
	defer p.mu.Unlock()
	if slices.ContainsFunc(p.logs, func(l string) bool { return strings.Contains(l, "rebind-ping-fail") }) {
		t.Error("the new relay connection was closed for the old one's silence")
	}
}
