//go:build rootshell_tailscale

package tsengine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
)

// The read-only half of the `tailscale` command: ping, whois, DNS, netcheck,
// exit node suggestions and tailnet lock.

const (
	defaultQueryTimeout = 10 * time.Second
	maxQueryTimeout     = 60 * time.Second
	// A fresh network check normally takes under five seconds.
	netcheckWait = 8 * time.Second
)

type queryRequest struct {
	Op        string `json:"op"`
	TimeoutMs int    `json:"timeoutMs,omitempty"`
	// ping, whois
	IP string `json:"ip,omitempty"`
	// ping: "disco", "TSMP", "ICMP" or "peerapi"
	Kind string `json:"kind,omitempty"`
	Size int    `json:"size,omitempty"`
	// whois: "tcp", "udp" or both
	Proto string `json:"proto,omitempty"`
	// dnsQuery
	Name string `json:"name,omitempty"`
	Type string `json:"type,omitempty"`
}

// Query answers one request. The reply is JSON, with "error" set on failure.
func (e *Engine) Query(request string) string {
	var r queryRequest
	reply, err := func() (any, error) {
		if err := json.Unmarshal([]byte(request), &r); err != nil {
			return nil, fmt.Errorf("parse query: %w", err)
		}
		timeout := defaultQueryTimeout
		if r.TimeoutMs > 0 {
			timeout = min(time.Duration(r.TimeoutMs)*time.Millisecond, maxQueryTimeout)
		}
		ctx, cancel := context.WithTimeout(e.ctx, timeout)
		defer cancel()
		switch r.Op {
		case "ping":
			return e.queryPing(ctx, r)
		case "whois":
			return e.queryWhois(r)
		case "dnsStatus":
			return e.queryDNSStatus()
		case "dnsQuery":
			return e.queryDNS(ctx, r)
		case "netcheck":
			return e.queryNetcheck(ctx)
		case "suggestExitNode":
			return e.querySuggestion()
		case "lockStatus":
			return e.queryLock()
		}
		return nil, fmt.Errorf("unknown query %q", r.Op)
	}()
	if err != nil {
		reply = map[string]string{"error": err.Error()}
	}
	b, err := json.Marshal(reply)
	if err != nil {
		b, _ = json.Marshal(map[string]string{"error": err.Error()})
	}
	return string(b)
}

type pingReply struct {
	NodeName   string  `json:"nodeName,omitempty"`
	NodeIP     string  `json:"nodeIP,omitempty"`
	LatencyMs  float64 `json:"latencyMs,omitempty"`
	Endpoint   string  `json:"endpoint,omitempty"` // set for a direct path
	PeerRelay  string  `json:"peerRelay,omitempty"`
	DERP       string  `json:"derp,omitempty"`
	PeerAPIURL string  `json:"peerAPIURL,omitempty"`
	IsSelf     bool    `json:"isSelf,omitempty"`
	TimedOut   bool    `json:"timedOut,omitempty"`
}

func (e *Engine) queryPing(ctx context.Context, r queryRequest) (any, error) {
	ip, err := netip.ParseAddr(r.IP)
	if err != nil {
		return nil, err
	}
	kind := tailcfg.PingType(cmp.Or(r.Kind, string(tailcfg.PingDisco)))
	switch kind {
	case tailcfg.PingDisco, tailcfg.PingTSMP, tailcfg.PingICMP, tailcfg.PingPeerAPI:
	default: // the engine never answers one it doesn't know
		return nil, fmt.Errorf("unknown ping type %q", r.Kind)
	}
	res, err := e.LB.Ping(ctx, ip.Unmap(), kind, r.Size)
	if errors.Is(err, context.DeadlineExceeded) {
		return pingReply{TimedOut: true}, nil
	}
	if err != nil {
		return nil, err
	}
	if res.Err != "" && !res.IsLocalIP {
		return nil, errors.New(res.Err)
	}
	return pingReply{
		NodeName: strings.TrimSuffix(res.NodeName, "."), NodeIP: res.NodeIP, LatencyMs: res.LatencySeconds * 1000,
		Endpoint: res.Endpoint, PeerRelay: res.PeerRelay, DERP: res.DERPRegionCode,
		PeerAPIURL: res.PeerAPIURL, IsSelf: res.IsLocalIP,
	}, nil
}

type whoisReply struct {
	Name      string         `json:"name"`
	ID        string         `json:"id"`
	Addresses []netip.Prefix `json:"addresses"`
	// Routes are the networks the node carries besides its own addresses.
	Routes       []netip.Prefix     `json:"routes,omitempty"`
	Tags         []string           `json:"tags,omitempty"`
	User         *whoisUser         `json:"user,omitempty"` // nil for a tagged node
	Capabilities tailcfg.PeerCapMap `json:"capabilities,omitempty"`
}

type whoisUser struct {
	ID          int64  `json:"id"`
	LoginName   string `json:"loginName"`
	DisplayName string `json:"displayName,omitempty"`
}

func (e *Engine) queryWhois(r queryRequest) (any, error) {
	addr, err := netip.ParseAddrPort(r.IP)
	if err != nil {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil {
			return nil, err
		}
		addr = netip.AddrPortFrom(ip, 0)
	}
	n, u, ok := e.LB.WhoIs(r.Proto, addr)
	if !ok {
		return nil, fmt.Errorf("no device on this tailnet has the address %s", r.IP)
	}
	out := whoisReply{
		Name: strings.TrimSuffix(n.Name(), "."), ID: string(n.StableID()),
		Addresses: n.Addresses().AsSlice(), Tags: n.Tags().AsSlice(),
		Capabilities: e.LB.PeerCaps(addr.Addr().Unmap()),
	}
	for _, p := range n.AllowedIPs().All() {
		if !slices.Contains(out.Addresses, p) {
			out.Routes = append(out.Routes, p)
		}
	}
	if !n.IsTagged() {
		out.User = &whoisUser{ID: int64(u.ID), LoginName: u.LoginName, DisplayName: u.DisplayName}
	}
	return out, nil
}

type resolverReply struct {
	Addr            string       `json:"addr"`
	Bootstrap       []netip.Addr `json:"bootstrap,omitempty"`
	UseWithExitNode bool         `json:"useWithExitNode,omitempty"`
}

func toResolvers(rs []*dnstype.Resolver) []resolverReply {
	out := []resolverReply{}
	for _, r := range rs {
		if r != nil {
			out = append(out, resolverReply{r.Addr, r.BootstrapResolution, r.UseWithExitNode})
		}
	}
	return out
}

type dnsRecordReply struct {
	Name  string `json:"name"`
	Type  string `json:"type,omitempty"`
	Value string `json:"value"`
}

type dnsStatusReply struct {
	AcceptDNS bool   `json:"acceptDNS"`
	MagicDNS  bool   `json:"magicDNS"`
	Suffix    string `json:"suffix,omitempty"`
	SelfName  string `json:"selfName,omitempty"`
	// Resolvers answer every name; Routes only names under a suffix. A route
	// without resolvers is answered by Tailscale itself.
	Resolvers     []resolverReply            `json:"resolvers"`
	Routes        map[string][]resolverReply `json:"routes"`
	Fallback      []resolverReply            `json:"fallback"`
	SearchDomains []string                   `json:"searchDomains"`
	CertDomains   []string                   `json:"certDomains"`
	Records       []dnsRecordReply           `json:"records"`
}

func (e *Engine) queryDNSStatus() (any, error) {
	nm := e.LB.NetMap()
	if nm == nil {
		return nil, errors.New("no tailnet information yet")
	}
	prefs := e.LB.Prefs()
	out := dnsStatusReply{
		AcceptDNS: prefs.Valid() && prefs.CorpDNS(), MagicDNS: nm.DNS.Proxied, Suffix: nm.MagicDNSSuffix(),
		Resolvers: toResolvers(nm.DNS.Resolvers), Routes: map[string][]resolverReply{}, Fallback: toResolvers(nm.DNS.FallbackResolvers),
		SearchDomains: append([]string{}, nm.DNS.Domains...), CertDomains: append([]string{}, nm.DNS.CertDomains...),
		Records: []dnsRecordReply{},
	}
	if nm.SelfNode.Valid() {
		out.SelfName = strings.TrimSuffix(nm.SelfNode.Name(), ".")
	}
	for suffix, rs := range nm.DNS.Routes {
		out.Routes[suffix] = toResolvers(rs)
	}
	for _, r := range nm.DNS.ExtraRecords {
		out.Records = append(out.Records, dnsRecordReply{r.Name, r.Type, r.Value})
	}
	return out, nil
}

type dnsAnswerReply struct {
	Name  string `json:"name"`
	TTL   uint32 `json:"ttl"`
	Class string `json:"class"`
	Type  string `json:"type"`
	Body  string `json:"body"`
}

type dnsQueryReply struct {
	Name         string           `json:"name"`
	Type         string           `json:"type"`
	Resolvers    []resolverReply  `json:"resolvers"`
	ResponseCode string           `json:"responseCode"`
	Answers      []dnsAnswerReply `json:"answers"`
}

var dnsTypes = map[string]dnsmessage.Type{
	"A": dnsmessage.TypeA, "AAAA": dnsmessage.TypeAAAA, "CNAME": dnsmessage.TypeCNAME, "MX": dnsmessage.TypeMX,
	"NS": dnsmessage.TypeNS, "PTR": dnsmessage.TypePTR, "SOA": dnsmessage.TypeSOA, "SRV": dnsmessage.TypeSRV,
	"TXT": dnsmessage.TypeTXT,
}

func dnsTypeName(t dnsmessage.Type) string {
	for name, v := range dnsTypes {
		if v == t {
			return name
		}
	}
	return strings.TrimPrefix(t.String(), "Type")
}

func (e *Engine) queryDNS(ctx context.Context, r queryRequest) (any, error) {
	kind := strings.ToUpper(cmp.Or(r.Type, "A"))
	qtype, ok := dnsTypes[kind]
	if !ok {
		return nil, fmt.Errorf("unsupported record type %s", r.Type)
	}
	raw, resolvers, err := e.LB.QueryDNS(ctx, r.Name, qtype)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, errors.New("no resolver answered in time")
	}
	if err != nil {
		return nil, err
	}
	var p dnsmessage.Parser
	header, err := p.Start(raw)
	if err != nil {
		return nil, fmt.Errorf("parse DNS response: %w", err)
	}
	out := dnsQueryReply{Name: r.Name, Type: kind, Resolvers: toResolvers(resolvers),
		ResponseCode: strings.TrimPrefix(header.RCode.String(), "RCode"), Answers: []dnsAnswerReply{}}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, fmt.Errorf("parse DNS response: %w", err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return nil, fmt.Errorf("parse DNS response: %w", err)
	}
	for _, a := range answers {
		out.Answers = append(out.Answers, dnsAnswerReply{a.Header.Name.String(), a.Header.TTL,
			strings.TrimPrefix(a.Header.Class.String(), "Class"), dnsTypeName(a.Header.Type), dnsBody(a.Body)})
	}
	return out, nil
}

func dnsBody(body dnsmessage.ResourceBody) string {
	switch b := body.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(b.A).String()
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(b.AAAA).String()
	case *dnsmessage.CNAMEResource:
		return b.CNAME.String()
	case *dnsmessage.NSResource:
		return b.NS.String()
	case *dnsmessage.PTRResource:
		return b.PTR.String()
	case *dnsmessage.MXResource:
		return fmt.Sprintf("%d %s", b.Pref, b.MX)
	case *dnsmessage.SRVResource:
		return fmt.Sprintf("%d %d %d %s", b.Priority, b.Weight, b.Port, b.Target)
	case *dnsmessage.SOAResource:
		return fmt.Sprintf("%s %s %d %d %d %d %d", b.NS, b.MBox, b.Serial, b.Refresh, b.Retry, b.Expire, b.MinTTL)
	case *dnsmessage.TXTResource:
		parts := make([]string, len(b.TXT))
		for i, t := range b.TXT {
			parts[i] = fmt.Sprintf("%q", t)
		}
		return strings.Join(parts, " ")
	}
	return body.GoString()
}

type derpLatency struct {
	Code string  `json:"code"`
	Name string  `json:"name"`
	Ms   float64 `json:"ms"`
}

type netcheckReply struct {
	Time          time.Time     `json:"time"`
	UDP           bool          `json:"udp"`
	IPv4          string        `json:"ipv4,omitempty"` // public address and port
	IPv6          string        `json:"ipv6,omitempty"`
	HasIPv6       bool          `json:"hasIPv6"`                         // an IPv6 round trip completed
	OSHasIPv6     bool          `json:"osHasIPv6"`                       // the system can use IPv6
	MappingVaries string        `json:"mappingVariesByDestIP,omitempty"` // "true", "false" or unknown
	Nearest       string        `json:"nearest,omitempty"`               // region code
	Relays        []derpLatency `json:"relays"`                          // nearest first
}

// queryNetcheck has magicsock check the network again and reports the result,
// or its last one if that takes too long.
func (e *Engine) queryNetcheck(ctx context.Context) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, netcheckWait)
	defer cancel()
	before := e.magic.GetLastNetcheckReport(ctx)
	e.magic.ReSTUN("netcheck")
	report := before
	for report == before {
		select {
		case <-time.After(100 * time.Millisecond):
			report = e.magic.GetLastNetcheckReport(ctx)
			continue
		case <-ctx.Done():
		}
		break
	}
	if report == nil {
		return nil, errors.New("the network check didn't finish")
	}
	out := netcheckReply{Time: report.Now, UDP: report.UDP, HasIPv6: report.IPv6, OSHasIPv6: report.OSHasIPv6,
		MappingVaries: string(report.MappingVariesByDestIP), Relays: []derpLatency{}}
	if report.GlobalV4.IsValid() {
		out.IPv4 = report.GlobalV4.String()
	}
	if report.GlobalV6.IsValid() {
		out.IPv6 = report.GlobalV6.String()
	}
	dm := e.LB.DERPMap()
	if dm == nil {
		return out, nil
	}
	if r, ok := dm.Regions[report.PreferredDERP]; ok {
		out.Nearest = r.RegionCode
	}
	// A repeated check measures only the closest regions, so add recent ones.
	latency := e.magic.GetDERPRegionLatency()
	for id, r := range dm.Regions {
		d, ok := report.RegionLatency[id]
		if !ok {
			d, ok = latency[id]
		}
		if ok {
			out.Relays = append(out.Relays, derpLatency{r.RegionCode, cmp.Or(r.RegionName, r.RegionCode), float64(d.Microseconds()) / 1000})
		}
	}
	slices.SortFunc(out.Relays, func(a, b derpLatency) int { return cmp.Or(cmp.Compare(a.Ms, b.Ms), cmp.Compare(a.Code, b.Code)) })
	return out, nil
}

type suggestionReply struct {
	ID      string `json:"id,omitempty"` // empty: nothing to suggest
	Name    string `json:"name,omitempty"`
	Country string `json:"country,omitempty"`
	City    string `json:"city,omitempty"`
}

func (e *Engine) querySuggestion() (any, error) {
	s, err := e.LB.SuggestExitNode()
	if err != nil {
		return nil, err
	}
	out := suggestionReply{ID: string(s.ID), Name: strings.TrimSuffix(s.Name, ".")}
	if s.Location.Valid() {
		out.Country, out.City = s.Location.Country(), s.Location.City()
	}
	return out, nil
}

type lockKeyReply struct {
	Key     string `json:"key"`
	Votes   uint   `json:"votes"`
	IsSelf  bool   `json:"isSelf,omitempty"`
	Purpose string `json:"purpose,omitempty"`
}

type lockPeerReply struct {
	Name    string       `json:"name"`
	ID      string       `json:"id"`
	IPs     []netip.Addr `json:"ips"`
	NodeKey string       `json:"nodeKey"`
}

type lockReply struct {
	Enabled bool `json:"enabled"`
	// Signed: this device may connect.
	Signed      bool            `json:"signed"`
	NodeKey     string          `json:"nodeKey,omitempty"`
	LockKey     string          `json:"lockKey,omitempty"`
	TrustedKeys []lockKeyReply  `json:"trustedKeys"`
	LockedOut   []lockPeerReply `json:"lockedOut"`
}

func (e *Engine) queryLock() (any, error) { return toLockReply(e.LB.TailnetLockStatus()), nil }

func toLockReply(st *ipnstate.TailnetLockStatus) lockReply {
	out := lockReply{Enabled: st.Enabled, Signed: st.NodeKeySigned, TrustedKeys: []lockKeyReply{}, LockedOut: []lockPeerReply{}}
	if st.NodeKey != nil {
		out.NodeKey = st.NodeKey.String()
	}
	if !st.PublicKey.IsZero() {
		out.LockKey = st.PublicKey.CLIString()
	}
	for _, k := range st.TrustedKeys {
		out.TrustedKeys = append(out.TrustedKeys, lockKeyReply{k.Key.CLIString(), k.Votes, k.Key == st.PublicKey, k.Metadata["purpose"]})
	}
	for _, p := range st.FilteredPeers {
		out.LockedOut = append(out.LockedOut, lockPeerReply{strings.TrimSuffix(p.Name, "."), string(p.StableID), p.TailscaleIPs, p.NodeKey.String()})
	}
	return out
}
