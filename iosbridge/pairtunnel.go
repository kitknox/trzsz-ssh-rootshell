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

package iosbridge

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/tailscale/tailcat"
	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const pairTunnelBuilt = true

type tailcatPairTunnel struct {
	client *tailcat.Client

	// ctx ends with the tunnel, so a dial in flight when the tunnel stops
	// returns instead of running on.
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	stopped bool
	// inUse counts dials and pings in flight. The client starts on its
	// first use, and its Close does nothing before that, so the final
	// Close waits for them: one that began before the stop could
	// otherwise start the client after the only Close had returned.
	inUse sync.WaitGroup
}

// begin admits one use of the client, unless the tunnel has stopped.
func (t *tailcatPairTunnel) begin() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		return false
	}
	t.inUse.Add(1)
	return true
}

func startPairTunnel(addr *pairAddress, deviceKey []byte, relay pairRelay) (pairTunnel, error) {
	// One region holding the relay the app chose: the server waits at each
	// relay its address names, and the address form takes a single region.
	region := &tailcfg.DERPRegion{
		RegionID:   tailcfg.DERPRegionID(relay.ID),
		RegionCode: fmt.Sprintf("r%d", relay.ID),
		RegionName: relay.Name,
		Nodes: []*tailcfg.DERPNode{{
			Name:     fmt.Sprintf("%da", relay.ID),
			RegionID: tailcfg.DERPRegionID(relay.ID),
			HostName: relay.Host,
			DERPPort: relay.Port,
			STUNPort: relay.STUNPort,
		}},
	}
	info := tailcat.ConnInfo{
		ServerPublic:      tailcat.NodePublic{NodePublic: key.NodePublicFromRaw32(mem.B(addr.serverKey[:]))},
		ServerDiscoPublic: tailcat.DiscoPublic{DiscoPublic: key.DiscoPublicFromRaw32(mem.B(addr.discoKey[:]))},
		PresharedKey:      tailcat.PresharedKey(addr.psk),
		Region:            []*tailcfg.DERPRegion{region},
	}
	client := &tailcat.Client{
		Server: info.Addr(),
		Key:    key.NodePrivateFromRaw32(mem.B(deviceKey)),
		Logf:   logger.Discard,
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &tailcatPairTunnel{client: client, ctx: ctx, cancel: cancel}, nil
}

func pairTimeout(timeoutMs int) time.Duration {
	if timeoutMs <= 0 {
		return 30 * time.Second
	}
	return time.Duration(timeoutMs) * time.Millisecond
}

func (t *tailcatPairTunnel) dial(port int, timeoutMs int) (int, error) {
	if port <= 0 || port > 65535 {
		return -1, fmt.Errorf("pairing tunnel: port %d is out of range", port)
	}
	if !t.begin() {
		return -1, errPairTunnelStopped
	}
	defer t.inUse.Done()
	ctx, cancel := context.WithTimeout(t.ctx, pairTimeout(timeoutMs))
	defer cancel()
	conn, err := t.client.DialTCPPort(ctx, uint16(port))
	if err != nil {
		return -1, err
	}
	return streamFD(conn)
}

func (t *tailcatPairTunnel) path(timeoutMs int) (string, error) {
	if !t.begin() {
		return "", errPairTunnelStopped
	}
	defer t.inUse.Done()
	ctx, cancel := context.WithTimeout(t.ctx, pairTimeout(timeoutMs))
	defer cancel()
	result, err := t.client.Ping(ctx)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(struct {
		LatencyMs int64 `json:"latency_ms"`
	}{result.Latency.Milliseconds()})
	return string(out), err
}

func (t *tailcatPairTunnel) stop() {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	t.stopped = true
	t.mu.Unlock()

	// A running client and its connections end now. Uses still in flight
	// are cut short, and the client is closed again once they have all
	// returned, in case one of them had only just started it.
	t.cancel()
	_ = t.client.Close()
	go func() {
		t.inUse.Wait()
		_ = t.client.Close()
	}()
}
