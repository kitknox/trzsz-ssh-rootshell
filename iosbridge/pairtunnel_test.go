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
	"encoding/base64"
	"strings"
	"testing"
)

func testPairAddress(records ...[]byte) string {
	raw := []byte{pairAddressVersion}
	for _, record := range records {
		raw = append(raw, record...)
	}
	return pairAddressPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func testPairRecord(field byte, value []byte) []byte {
	return append([]byte{field, byte(len(value))}, value...)
}

func testPairKey(fill byte) []byte {
	key := make([]byte, pairKeyLen)
	for i := range key {
		key[i] = fill
	}
	return key
}

func TestPairAddressParse(t *testing.T) {
	text := testPairAddress(
		testPairRecord(pairFieldServerKey, testPairKey(1)),
		testPairRecord(pairFieldDiscoKey, testPairKey(2)),
		testPairRecord(pairFieldPSK, testPairKey(3)),
		testPairRecord(pairFieldRelays, []byte{0x03, 0x85, 0x03, 0x86}),
		// A field from a newer server is skipped.
		testPairRecord(9, []byte{1, 2, 3}),
	)
	addr, err := parsePairAddress("  " + text + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if addr.serverKey[0] != 1 || addr.discoKey[31] != 2 || addr.psk[7] != 3 {
		t.Fatalf("keys were not read in order: %+v", addr)
	}
	if len(addr.relays) != 2 || addr.relays[0] != 901 || addr.relays[1] != 902 {
		t.Fatalf("relays = %v, want [901 902]", addr.relays)
	}
	numbers, err := PairTunnelRelayNumbers(text)
	if err != nil || numbers != "[901,902]" {
		t.Fatalf("PairTunnelRelayNumbers = %q, %v", numbers, err)
	}
}

func TestPairAddressRejects(t *testing.T) {
	keys := [][]byte{
		testPairRecord(pairFieldServerKey, testPairKey(1)),
		testPairRecord(pairFieldDiscoKey, testPairKey(2)),
		testPairRecord(pairFieldPSK, testPairKey(3)),
	}
	relays := testPairRecord(pairFieldRelays, []byte{0x03, 0x85})
	whole := testPairAddress(append(keys, relays)...)
	cases := map[string]string{
		"wrong prefix":   "tc" + whole[2:],
		"not base64url":  pairAddressPrefix + "!!!",
		"empty":          pairAddressPrefix,
		"newer version":  pairAddressPrefix + base64.RawURLEncoding.EncodeToString([]byte{2}),
		"cut short":      whole[:len(whole)-3],
		"no relay":       testPairAddress(keys...),
		"missing key":    testPairAddress(keys[0], keys[1], relays),
		"short key":      testPairAddress(testPairRecord(pairFieldServerKey, []byte{1}), keys[1], keys[2], relays),
		"odd relay list": testPairAddress(append(keys, testPairRecord(pairFieldRelays, []byte{1}))...),
		"field twice":    testPairAddress(append(keys, relays, relays)...),
		"too long":       pairAddressPrefix + strings.Repeat("A", maxPairAddressLen),
	}
	for name, text := range cases {
		if _, err := parsePairAddress(text); err == nil {
			t.Errorf("%s: parsed without an error", name)
		}
	}
}

func TestPairDeviceKey(t *testing.T) {
	key, err := PairTunnelNewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != pairKeyLen || key[0]&7 != 0 || key[31]&0x80 != 0 || key[31]&0x40 == 0 {
		t.Fatalf("device key is not a clamped private key")
	}
	id, err := PairTunnelDeviceID(key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "nodekey:") || len(id) != len("nodekey:")+64 {
		t.Fatalf("device id = %q", id)
	}
	again, _ := PairTunnelDeviceID(key)
	if again != id {
		t.Fatal("device id is not stable")
	}
	if _, err := PairTunnelDeviceID(key[:5]); err == nil {
		t.Fatal("short key was accepted")
	}
}
