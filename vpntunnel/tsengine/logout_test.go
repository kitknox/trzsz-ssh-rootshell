//go:build rootshell_tailscale

package tsengine

import (
	"strings"
	"testing"

	"tailscale.com/types/logger"
)

func TestLogoutKeepsControlServer(t *testing.T) {
	control := startControl(t, "")
	control.RequireAuth = true
	url := control.HTTPTestServer.URL
	e, err := Start(Config{Logf: logger.Discard, Prefs: Prefs{Hostname: "pad", AcceptRoutes: true}, ControlURL: url,
		StateDir: t.TempDir(), Store: &memStore{m: map[string][]byte{}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	hasLogin := func(s Status) bool { return s.State == "NeedsLogin" && s.AuthURL != "" }
	first := waitStatus(t, e, "login", hasLogin).AuthURL
	if !control.CompleteAuth(first) {
		t.Fatalf("could not complete %s", first)
	}
	waitStatus(t, e, "registration", func(s Status) bool { return s.Registered })

	if err := e.Logout(); err != nil {
		t.Fatal(err)
	}
	second := waitStatus(t, e, "second login", func(s Status) bool { return hasLogin(s) && s.AuthURL != first }).AuthURL
	if !strings.HasPrefix(second, url) {
		t.Fatalf("login after logout went to %s, not %s", second, url)
	}
	if p := e.LB.Prefs(); p.ControlURL() != url || p.Hostname() != "pad" || !p.RouteAll() {
		t.Fatalf("prefs after logout: %s", p.Pretty())
	}
	if !control.CompleteAuth(second) {
		t.Fatalf("could not complete %s", second)
	}
	waitStatus(t, e, "second registration", func(s Status) bool { return s.Registered })
}
