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
	"errors"
	"testing"
)

// A stopped tunnel refuses every use, so nothing can start its client
// after the stop has closed it.
func TestPairTunnelStoppedRefusesUse(t *testing.T) {
	addr := &pairAddress{relays: []int{901}}
	tunnel, err := startPairTunnel(addr, make([]byte, pairKeyLen), pairRelay{ID: 901, Host: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	tunnel.stop()
	tunnel.stop()
	if _, err := tunnel.dial(80, 100); !errors.Is(err, errPairTunnelStopped) {
		t.Fatalf("dial after stop: %v", err)
	}
	if _, err := tunnel.path(100); !errors.Is(err, errPairTunnelStopped) {
		t.Fatalf("path after stop: %v", err)
	}
}
