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
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/curve25519"
)

// Pairing tunnel: a WireGuard tunnel to one server that is named by an
// address holding its keys and the relays it waits at, with no control
// plane. Connections are dialed to ports inside the tunnel and handed to
// Swift as descriptors. Only builds tagged rootshell_tailscale contain it;
// the rest report PairTunnelSupported() == false.

var errPairTunnelNotBuilt = errors.New("iosbridge: the pairing tunnel is not available in this build")
var errPairTunnelStopped = errors.New("iosbridge: the pairing tunnel is stopped")

const (
	pairAddressPrefix  = "rx"
	pairAddressVersion = 1
	pairKeyLen         = 32

	pairFieldServerKey = 1
	pairFieldDiscoKey  = 2
	pairFieldPSK       = 3
	pairFieldRelays    = 4

	// An address is a few keys and relay numbers; anything longer is not one.
	maxPairAddressLen = 1024
)

// pairAddress is where a server waits to be paired with or reached.
type pairAddress struct {
	serverKey [pairKeyLen]byte
	discoKey  [pairKeyLen]byte
	psk       [pairKeyLen]byte
	relays    []int
}

// pairRelay is one entry of the relay list, as the app resolved it.
type pairRelay struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	STUNPort int    `json:"stun_port"`
}

// parsePairAddress reads the text form: the prefix, then base64url of a
// version byte and records of a field number, a length and a value. Each
// field may appear once; unknown fields are skipped.
func parsePairAddress(text string) (*pairAddress, error) {
	text = strings.TrimSpace(text)
	if len(text) > maxPairAddressLen {
		return nil, errors.New("pairing address: it is too long")
	}
	if !strings.HasPrefix(text, pairAddressPrefix) {
		return nil, fmt.Errorf("pairing address: it doesn't start with %q", pairAddressPrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(text[len(pairAddressPrefix):])
	if err != nil {
		return nil, errors.New("pairing address: it is not base64url")
	}
	if len(raw) == 0 {
		return nil, errors.New("pairing address: it is empty")
	}
	if raw[0] != pairAddressVersion {
		return nil, fmt.Errorf("pairing address: version %d is not supported", raw[0])
	}
	addr := &pairAddress{}
	seen := map[byte]bool{}
	for rest := raw[1:]; len(rest) > 0; {
		if len(rest) < 2 || len(rest) < 2+int(rest[1]) {
			return nil, errors.New("pairing address: it is cut short")
		}
		field, value := rest[0], rest[2:2+int(rest[1])]
		rest = rest[2+int(rest[1]):]
		if seen[field] {
			return nil, fmt.Errorf("pairing address: field %d appears twice", field)
		}
		seen[field] = true
		switch field {
		case pairFieldServerKey, pairFieldDiscoKey, pairFieldPSK:
			if len(value) != pairKeyLen {
				return nil, fmt.Errorf("pairing address: field %d has the wrong length", field)
			}
			switch field {
			case pairFieldServerKey:
				copy(addr.serverKey[:], value)
			case pairFieldDiscoKey:
				copy(addr.discoKey[:], value)
			default:
				copy(addr.psk[:], value)
			}
		case pairFieldRelays:
			if len(value) == 0 || len(value)%2 != 0 {
				return nil, errors.New("pairing address: relay list has the wrong length")
			}
			for i := 0; i < len(value); i += 2 {
				addr.relays = append(addr.relays, int(value[i])<<8|int(value[i+1]))
			}
		}
	}
	for _, field := range []byte{pairFieldServerKey, pairFieldDiscoKey, pairFieldPSK} {
		if !seen[field] {
			return nil, fmt.Errorf("pairing address: field %d is missing", field)
		}
	}
	if len(addr.relays) == 0 {
		return nil, errors.New("pairing address: it names no relay")
	}
	return addr, nil
}

// PairTunnelSupported reports whether this build can open pairing tunnels.
func PairTunnelSupported() bool { return pairTunnelBuilt }

// PairTunnelNewDeviceKey returns a new device identity: a WireGuard private
// key. The app keeps it on this device only.
func PairTunnelNewDeviceKey() ([]byte, error) {
	key := make([]byte, pairKeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	key[0] &= 248
	key[31] = (key[31] & 127) | 64
	return key, nil
}

// PairTunnelDeviceID returns how a server names the device that holds
// deviceKey: "nodekey:" and the public key in hex.
func PairTunnelDeviceID(deviceKey []byte) (string, error) {
	if len(deviceKey) != pairKeyLen {
		return "", errors.New("pairing tunnel: the device key has the wrong length")
	}
	public, err := curve25519.X25519(deviceKey, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return "nodekey:" + hex.EncodeToString(public), nil
}

// PairTunnelRelayNumbers returns the relays an address names, as a JSON
// array of numbers in the server's order of preference.
func PairTunnelRelayNumbers(address string) (string, error) {
	addr, err := parsePairAddress(address)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(addr.relays)
	return string(out), err
}

// pairTunnel is one running tunnel to a server through one relay.
type pairTunnel interface {
	dial(port int, timeoutMs int) (int, error)
	path(timeoutMs int) (string, error)
	stop()
}

var pairTunnels = struct {
	sync.Mutex
	next int64
	byID map[int64]pairTunnel
}{byID: map[int64]pairTunnel{}}

// PairTunnelStart starts a tunnel to the server at address, as the device
// holding deviceKey, through one relay of the address given as JSON
// ({"id","host","port","stun_port"}). Nothing is sent until the first dial.
func PairTunnelStart(address string, deviceKey []byte, relayJSON string) (int64, error) {
	addr, err := parsePairAddress(address)
	if err != nil {
		return 0, err
	}
	if len(deviceKey) != pairKeyLen {
		return 0, errors.New("pairing tunnel: the device key has the wrong length")
	}
	var relay pairRelay
	if err := json.Unmarshal([]byte(relayJSON), &relay); err != nil {
		return 0, fmt.Errorf("pairing tunnel: relay: %w", err)
	}
	if relay.Host == "" || relay.ID <= 0 {
		return 0, errors.New("pairing tunnel: the relay has no host")
	}
	tunnel, err := startPairTunnel(addr, deviceKey, relay)
	if err != nil {
		return 0, err
	}
	pairTunnels.Lock()
	defer pairTunnels.Unlock()
	pairTunnels.next++
	pairTunnels.byID[pairTunnels.next] = tunnel
	return pairTunnels.next, nil
}

func pairTunnelFor(handle int64) (pairTunnel, error) {
	pairTunnels.Lock()
	defer pairTunnels.Unlock()
	tunnel, ok := pairTunnels.byID[handle]
	if !ok {
		return nil, errPairTunnelStopped
	}
	return tunnel, nil
}

// PairTunnelDial opens a TCP connection to a port inside the tunnel and
// returns a descriptor for it, which the caller owns.
func PairTunnelDial(handle int64, port int, timeoutMs int) (int, error) {
	tunnel, err := pairTunnelFor(handle)
	if err != nil {
		return -1, err
	}
	return tunnel.dial(port, timeoutMs)
}

// PairTunnelPath reports the tunnel's round trip as JSON ({"latency_ms"}).
func PairTunnelPath(handle int64, timeoutMs int) (string, error) {
	tunnel, err := pairTunnelFor(handle)
	if err != nil {
		return "", err
	}
	return tunnel.path(timeoutMs)
}

// PairTunnelStop tears a tunnel down. Its descriptors end with it.
func PairTunnelStop(handle int64) {
	pairTunnels.Lock()
	tunnel := pairTunnels.byID[handle]
	delete(pairTunnels.byID, handle)
	pairTunnels.Unlock()
	if tunnel != nil {
		tunnel.stop()
	}
}
