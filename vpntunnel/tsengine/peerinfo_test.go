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
	"regexp"
	"runtime/debug"
	"strings"
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

func TestShortVersion(t *testing.T) {
	for in, want := range map[string]string{
		"1.106.3":                  "1.106.3",
		"1.106.3-t1a2b3c4d-g5e6f7": "1.106.3",
		"1.107.0-dev20261201":      "1.107.0",
		"":                         "",
	} {
		if got := shortVersion(in); got != want {
			t.Errorf("shortVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

// The release comes from tailscale.com's VERSION.txt, so it must track the
// go.mod pin.
func TestTailscaleVersionMatchesModule(t *testing.T) {
	got := TailscaleVersion()
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(got) {
		t.Fatalf("TailscaleVersion() = %q, want x.y.z", got)
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build info")
	}
	for _, m := range bi.Deps {
		if m.Path == "tailscale.com" {
			if want := strings.TrimPrefix(m.Version, "v"); got != want {
				t.Fatalf("TailscaleVersion() = %q, module is %q", got, want)
			}
			return
		}
	}
	t.Fatal("tailscale.com not in build info")
}

func TestUsesHybridHandshakes(t *testing.T) {
	disabled := tailcfg.NodeCapMap{nodecap.DisableHybridHandshakes: nil}
	for _, tc := range []struct {
		name string
		node tailcfg.Node
		want bool
	}{
		{"old peer", tailcfg.Node{Cap: hybridCapVersion - 1}, false},
		{"hybrid peer", tailcfg.Node{Cap: hybridCapVersion}, true},
		{"disabled by control", tailcfg.Node{Cap: hybridCapVersion, CapMap: disabled}, false},
	} {
		if got := usesHybridHandshakes(tc.node.View()); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
