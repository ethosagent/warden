package proxy

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
)

// These tests cover #379: source-IP zones attribute a connection from its
// socket peer address, never from a header; strict mode refuses unmapped
// sources before anything is read or dialed; a token outranks the zone; and a
// zone never satisfies require mode.

func zoneMap(t testing.TB, pairs ...string) []config.SourceZone {
	t.Helper()
	var m []config.SourceMapping
	for i := 0; i+1 < len(pairs); i += 2 {
		m = append(m, config.SourceMapping{CIDR: pairs[i], Agent: pairs[i+1]})
	}
	z, err := config.ParseSourceZones(m)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func lastEvent(t *testing.T, st *syncStore, n int) analytics.Event {
	t.Helper()
	evs := waitEvents(t, st, n)
	if len(evs) < n {
		t.Fatalf("events = %+v, want at least %d", evs, n)
	}
	return evs[len(evs)-1]
}

// logHas polls the decision log for substr: the event is stored before the
// log line is written, so a check right after the event can race it.
func logHas(e *idEnv, substr string) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(e.logs.String(), substr) {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return false
}

func TestZoneTable_LongestPrefixIPv4AndIPv6(t *testing.T) {
	p := &Proxy{}
	p.SetSourceZones(zoneMap(t,
		"10.0.0.0/8", "wide",
		"10.0.4.0/24", "ci-runners",
		"10.0.4.7/32", "one-box",
		"fd00:4::/32", "v6-wide",
		"fd00:4:0:1::/64", "v6-narrow",
	), "", false)
	tab := p.zonesP.Load()
	cases := []struct{ ip, want string }{
		{"10.0.4.7", "one-box"},
		{"10.0.4.8", "ci-runners"},
		{"10.9.9.9", "wide"},
		{"11.0.0.1", ""},
		{"fd00:4:0:1::5", "v6-narrow"},
		{"fd00:4:0:2::5", "v6-wide"},
		{"fd00:5::1", ""},
		// An IPv4 peer that arrives as an IPv4-mapped IPv6 address is the IPv4 address.
		{"::ffff:10.0.4.9", "ci-runners"},
		// IPv4 and IPv6 never match across families.
		{"::a00:409", ""},
	}
	for _, c := range cases {
		got := ""
		if tag := tab.lookup(netip.MustParseAddr(c.ip)); tag != nil {
			got = tag.agent
		}
		if got != c.want {
			t.Errorf("lookup(%s) = %q, want %q", c.ip, got, c.want)
		}
	}
	if tab.lookup(netip.Addr{}) != nil {
		t.Error("the zero address matched a zone")
	}
}

func TestZoneTable_OffByDefaultAndCleared(t *testing.T) {
	p := &Proxy{}
	if p.SourceZonesOn() {
		t.Fatal("zones on in a fresh proxy")
	}
	p.SetSourceZones(zoneMap(t, "10.0.0.0/8", "a"), "", false)
	if !p.SourceZonesOn() {
		t.Fatal("zones not installed")
	}
	p.SetSourceZones(nil, "", false)
	if p.SourceZonesOn() {
		t.Fatal("empty zone list did not turn zones off")
	}
}

func TestPeerAddr(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	if peerAddr(a).IsValid() {
		t.Error("a pipe has no IP peer")
	}
	if got := peerAddr(fakeAddrConn{Conn: a, addr: &net.TCPAddr{IP: net.ParseIP("::ffff:10.1.2.3"), Port: 1}}); got != netip.MustParseAddr("10.1.2.3") {
		t.Errorf("mapped peer = %v, want 10.1.2.3", got)
	}
	if got := peerAddr(fakeAddrConn{Conn: a, addr: &net.TCPAddr{IP: net.ParseIP("fd00::1"), Port: 1}}); got != netip.MustParseAddr("fd00::1") {
		t.Errorf("v6 peer = %v", got)
	}
}

type fakeAddrConn struct {
	net.Conn
	addr net.Addr
}

func (c fakeAddrConn) RemoteAddr() net.Addr { return c.addr }

// zoneEnv is an identity env (mode off unless asked) with a zone map for the
// loopback client, which connects from 127.0.0.1.
func zoneEnv(t *testing.T, mode IdentityMode, strict bool, pairs ...string) *idEnv {
	t.Helper()
	e := newIDEnv(t, mode)
	unmapped := ""
	if strict {
		unmapped = config.UnmappedSourceDeny
	}
	e.p.SetSourceZones(zoneMap(t, pairs...), unmapped, false)
	return e
}

func TestZone_MappedConnectionIsAttributed(t *testing.T) {
	e := zoneEnv(t, IdentityModeOff, false, "127.0.0.0/8", "ci-runners")
	c := e.h1("")
	if st := c.get(""); st != 200 {
		t.Fatalf("status = %d", st)
	}
	ev := lastEvent(t, e.store, 1)
	if ev.AgentID != "ci-runners" || ev.IdentitySource != "zone" || ev.SourceZone != "ci-runners" {
		t.Errorf("event agent/source/zone = %q/%q/%q, want ci-runners/zone/ci-runners", ev.AgentID, ev.IdentitySource, ev.SourceZone)
	}
	if n := e.m.sourceCount("mapped"); n != 1 {
		t.Errorf("identity.source{mapped} = %d, want 1", n)
	}
	if !logHas(e, "identity_source=zone") || !logHas(e, "source_zone=ci-runners") {
		t.Errorf("decision log lacks the zone attribution:\n%s", e.logs.String())
	}
}

func TestZone_UnmappedIsAnonymousAndKeepsWorkerAgent(t *testing.T) {
	e := zoneEnv(t, IdentityModeOff, false, "10.0.4.0/24", "ci-runners")
	c := e.h1("")
	if st := c.get(""); st != 200 {
		t.Fatalf("status = %d: unmapped sources are attributed, never denied, by default", st)
	}
	ev := lastEvent(t, e.store, 1)
	if ev.AgentID != "agent" || ev.IdentitySource != "anonymous" || ev.SourceZone != "" {
		t.Errorf("event agent/source/zone = %q/%q/%q, want agent/anonymous/empty", ev.AgentID, ev.IdentitySource, ev.SourceZone)
	}
	if n := e.m.sourceCount("anonymous"); n != 1 {
		t.Errorf("identity.source{anonymous} = %d, want 1", n)
	}
}

func TestZone_OffLeavesEventsUntouched(t *testing.T) {
	e := newIDEnv(t, IdentityModeOff)
	c := e.h1("")
	if st := c.get(""); st != 200 {
		t.Fatalf("status = %d", st)
	}
	ev := lastEvent(t, e.store, 1)
	if ev.IdentitySource != "" || ev.SourceZone != "" || ev.AgentID != "agent" {
		t.Errorf("zones off changed the event: %+v", ev)
	}
	if !logHas(e, "decision=allow") || strings.Contains(e.logs.String(), "identity_source") {
		t.Errorf("zones off logged identity_source:\n%s", e.logs.String())
	}
}

func TestZone_StrictRefusesUnmappedBeforePolicyOrDial(t *testing.T) {
	e := zoneEnv(t, IdentityModeOff, true, "10.0.4.0/24", "ci-runners")
	conn, err := net.Dial("tcp", e.p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	// The proxy closes before it reads the preamble; whatever we write, the
	// answer is EOF and nothing was dialed.
	_, _ = conn.Write([]byte("CONNECT " + idHost + ":443 HTTP/1.1\r\nHost: " + idHost + ":443\r\n\r\n"))
	buf := make([]byte, 64)
	if n, err := conn.Read(buf); err == nil || n != 0 {
		t.Fatalf("read = %d, %v; want the connection closed with no bytes", n, err)
	}
	ev := lastEvent(t, e.store, 1)
	if ev.Reason != string(denyreason.SourceUnmapped) || ev.Decision != "deny" || ev.Protocol != "tcp" {
		t.Errorf("event = %+v, want a source_unmapped deny", ev)
	}
	if ev.IdentitySource != "anonymous" {
		t.Errorf("deny event identity_source = %q, want anonymous", ev.IdentitySource)
	}
	if e.dials.Load() != 0 {
		t.Errorf("dials = %d, want 0", e.dials.Load())
	}
	if n := e.m.sourceCount("denied"); n != 1 {
		t.Errorf("identity.source{denied} = %d, want 1", n)
	}
	if n := e.m.blockedCount("source_unmapped"); n != 1 {
		t.Errorf("blocked{source_unmapped} = %d, want 1", n)
	}
}

func TestZone_StrictAdmitsMappedSource(t *testing.T) {
	e := zoneEnv(t, IdentityModeOff, true, "127.0.0.0/8", "ci-runners")
	c := e.h1("")
	if st := c.get(""); st != 200 {
		t.Fatalf("status = %d, want 200 for a mapped source", st)
	}
}

// A zone never allows anything: the destination still needs the allowlist.
func TestZone_MappedSourceStillDefaultDenied(t *testing.T) {
	e := zoneEnv(t, IdentityModeOff, false, "127.0.0.0/8", "ci-runners")
	conn, _, status, err := e.dialConnectTo("blocked.example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if !strings.Contains(status, "403") {
		t.Fatalf("status = %q, want 403", status)
	}
	ev := lastEvent(t, e.store, 1)
	if ev.Reason != string(denyreason.PolicyNoMatch) || ev.AgentID != "ci-runners" || ev.IdentitySource != "zone" {
		t.Errorf("event = %+v, want policy_no_match attributed to the zone", ev)
	}
}

// Forwarded headers are client-controlled and must never pick the zone.
func TestZone_ForwardedHeadersAreIgnored(t *testing.T) {
	e := zoneEnv(t, IdentityModeOff, false, "10.0.4.0/24", "ci-runners")
	const hdrs = "X-Forwarded-For: 10.0.4.9\r\nForwarded: for=10.0.4.9\r\nX-Real-IP: 10.0.4.9\r\n"
	c := e.h1(hdrs)
	if st := c.get(hdrs); st != 200 {
		t.Fatalf("status = %d", st)
	}
	ev := lastEvent(t, e.store, 1)
	if ev.AgentID != "agent" || ev.IdentitySource != "anonymous" || ev.SourceZone != "" {
		t.Errorf("a forwarded header moved the zone: %+v", ev)
	}
	// Under strict mode the same headers cannot get an unmapped source in.
	s := zoneEnv(t, IdentityModeOff, true, "10.0.4.0/24", "ci-runners")
	conn, err := net.Dial("tcp", s.p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("CONNECT " + idHost + ":443 HTTP/1.1\r\nHost: " + idHost + ":443\r\n" + hdrs + "\r\n"))
	if n, err := conn.Read(make([]byte, 16)); err == nil || n != 0 {
		t.Fatalf("a forwarded header got an unmapped source past strict mode (read %d, %v)", n, err)
	}
}

func TestZone_TokenAgentOutranksZoneAndMismatchIsRecorded(t *testing.T) {
	// tok-w-long is a Warden token minted for the bound agent ("agent").
	e, _ := newRequireEnv(t)
	e.p.SetSourceZones(zoneMap(t, "127.0.0.0/8", "ci-runners"), "", false)
	c := e.h1("Proxy-Authorization: " + basicAuth("tok-w-long") + "\r\n")
	if st := c.get(""); st != 200 {
		t.Fatalf("status = %d", st)
	}
	ev := lastEvent(t, e.store, 1)
	if ev.AgentID != reqAgent || ev.IdentitySource != "token" || ev.SourceZone != "ci-runners" {
		t.Errorf("event agent/source/zone = %q/%q/%q, want %s/token/ci-runners", ev.AgentID, ev.IdentitySource, ev.SourceZone, reqAgent)
	}
	if !logHas(e, "zone_mismatch=true") {
		t.Errorf("a token agent that differs from the zone was not noted:\n%s", e.logs.String())
	}
}

func TestZone_TokenAgreeingWithZoneIsNoMismatch(t *testing.T) {
	e, _ := newRequireEnv(t)
	e.p.SetSourceZones(zoneMap(t, "127.0.0.0/8", reqAgent), "", false)
	c := e.h1("Proxy-Authorization: " + basicAuth("tok-w-long") + "\r\n")
	if st := c.get(""); st != 200 {
		t.Fatalf("status = %d", st)
	}
	ev := lastEvent(t, e.store, 1)
	if ev.AgentID != reqAgent || ev.IdentitySource != "token" {
		t.Errorf("event = %+v", ev)
	}
	if !logHas(e, "identity_source=token") || strings.Contains(e.logs.String(), "zone_mismatch") {
		t.Errorf("matching agents logged a mismatch:\n%s", e.logs.String())
	}
}

// Network position is attribution, not a credential: require mode still wants a token.
func TestZone_DoesNotSatisfyRequireMode(t *testing.T) {
	e := zoneEnv(t, IdentityModeRequire, false, "127.0.0.0/8", "ci-runners")
	conn, _, status, err := e.dialConnectTo(idHost, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if !strings.Contains(status, "407") {
		t.Fatalf("status = %q, want 407: a zone must not satisfy require mode", status)
	}
	ev := lastEvent(t, e.store, 1)
	if ev.Reason != string(denyreason.IdentityRequired) || ev.AgentID != "ci-runners" || ev.IdentitySource != "zone" {
		t.Errorf("event = %+v, want identity_required attributed to the zone", ev)
	}
	if e.dials.Load() != 0 {
		t.Errorf("dials = %d, want 0", e.dials.Load())
	}
}

func TestZone_ReloadAffectsNewConnectionsOnly(t *testing.T) {
	e := zoneEnv(t, IdentityModeOff, false, "127.0.0.0/8", "ci-runners")
	open := e.h1("")
	e.p.SetSourceZones(zoneMap(t, "127.0.0.0/8", "data-pipeline"), "", false)
	if st := open.get(""); st != 200 {
		t.Fatalf("status = %d", st)
	}
	if ev := lastEvent(t, e.store, 1); ev.AgentID != "ci-runners" {
		t.Errorf("the open connection changed zone on reload: %+v", ev)
	}
	fresh := e.h1("")
	if st := fresh.get(""); st != 200 {
		t.Fatalf("status = %d", st)
	}
	if ev := lastEvent(t, e.store, 2); ev.AgentID != "data-pipeline" {
		t.Errorf("a new connection did not see the reloaded zone: %+v", ev)
	}
	// Turning zones off: the next connection has no zone fields at all.
	e.p.SetSourceZones(nil, "", false)
	off := e.h1("")
	if st := off.get(""); st != 200 {
		t.Fatalf("status = %d", st)
	}
	if ev := lastEvent(t, e.store, 3); ev.IdentitySource != "" || ev.AgentID != "agent" {
		t.Errorf("zones off still tagged: %+v", ev)
	}
}

func TestZone_DisabledAgentRefusesItsZone(t *testing.T) {
	e := zoneEnv(t, IdentityModeOff, false, "127.0.0.0/8", "ci-runners")
	open := e.h1("")
	e.p.SetZoneAgentsDisabled([]string{"ci-runners"})

	// An open keep-alive connection is refused on its next request.
	resp := open.getResp("")
	assertAgentDisabledResponse(t, resp)

	// A new connection is refused at accept with the existing reason.
	conn, err := net.Dial("tcp", e.p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if n, err := conn.Read(make([]byte, 8)); err == nil || n != 0 {
		t.Fatalf("read = %d, %v; want the connection closed", n, err)
	}
	evs := waitAgentDisabledEvents(t, e.store, 2)
	if len(evs) != 2 {
		t.Fatalf("agent_disabled events = %+v", e.store.snapshot())
	}
	for _, ev := range evs {
		if ev.AgentID != "ci-runners" || ev.IdentitySource != "zone" {
			t.Errorf("event = %+v, want attributed to the disabled zone agent", ev)
		}
	}

	// Re-enabling restores the zone.
	e.p.SetZoneAgentsDisabled(nil)
	back := e.h1("")
	if st := back.get(""); st != 200 {
		t.Fatalf("status after re-enable = %d", st)
	}
}

func TestZone_RawIPOnlyLoggedWhenEnabled(t *testing.T) {
	e := newIDEnv(t, IdentityModeOff)
	e.p.SetSourceZones(zoneMap(t, "127.0.0.0/8", "ci-runners"), "", false)
	c := e.h1("")
	c.get("")
	waitEvents(t, e.store, 1)
	if !logHas(e, "identity_source=zone") || strings.Contains(e.logs.String(), "127.0.0.1") || strings.Contains(e.logs.String(), "source_ip") {
		t.Errorf("a raw source address was logged with logSourceIp off:\n%s", e.logs.String())
	}
	for _, ev := range e.store.snapshot() {
		if strings.Contains(ev.SourceZone+ev.IdentitySource, "127.") {
			t.Errorf("event carries an address: %+v", ev)
		}
	}

	e.p.SetSourceZones(zoneMap(t, "127.0.0.0/8", "ci-runners"), "", true)
	c2 := e.h1("")
	c2.get("")
	waitEvents(t, e.store, 2)
	if !logHas(e, "source_ip=127.0.0.1") {
		t.Errorf("logSourceIp on did not log the peer address:\n%s", e.logs.String())
	}
	// The store still never holds the IP.
	for _, ev := range e.store.snapshot() {
		if strings.Contains(ev.SourceZone, "127.") || strings.Contains(ev.IdentitySource, "127.") || strings.Contains(ev.AgentID, "127.") {
			t.Errorf("event carries an address: %+v", ev)
		}
	}
}

func TestZone_TransparentListeners(t *testing.T) {
	e := newTransparentEnv(t, transparentOpts{plainHTTP: true})
	e.p.SetSourceZones(zoneMap(t, "10.0.4.0/24", "ci-runners"), config.UnmappedSourceDeny, false)

	// Strict: an unmapped source is refused on both transparent listeners,
	// before any request is read.
	if _, _, err := e.plainDo(invHost, "GET /plain HTTP/1.1\r\nHost: "+invHost+"\r\nX-Forwarded-For: 10.0.4.9\r\n\r\n"); err == nil {
		t.Error("plain HTTP from an unmapped source was served in strict mode")
	}
	if _, err := e.tlsDialSNI(invHost); err == nil {
		t.Error("TLS from an unmapped source was served in strict mode")
	}
	evs := waitEvents(t, e.store, 2)
	for _, ev := range evs {
		if ev.Reason != string(denyreason.SourceUnmapped) {
			t.Errorf("event = %+v, want source_unmapped", ev)
		}
	}

	// Mapped (loopback added): served and attributed.
	e.p.SetSourceZones(zoneMap(t, "127.0.0.0/8", "ci-runners"), config.UnmappedSourceDeny, false)
	_, status, err := e.plainDo(invHost, "GET /plain HTTP/1.1\r\nHost: "+invHost+"\r\n\r\n")
	if err != nil || status != 200 {
		t.Fatalf("mapped plain HTTP = %d, %v", status, err)
	}
	ev := lastEvent(t, e.store, 3)
	if ev.AgentID != "ci-runners" || ev.IdentitySource != "zone" {
		t.Errorf("transparent allow event = %+v, want attributed to the zone", ev)
	}
}

// A deny that happens after accept still carries the zone: the bound agent's
// kill switch answers a CONNECT, and the event names the zone's agent.
func TestZone_BoundAgentDisabledDenyKeepsAttribution(t *testing.T) {
	e := zoneEnv(t, IdentityModeOff, false, "127.0.0.0/8", "ci-runners")
	e.p.SetAgentDisabled(true)
	conn, _, status, err := e.dialConnectTo(idHost, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if !strings.Contains(status, "403") {
		t.Fatalf("status = %q, want 403", status)
	}
	evs := waitAgentDisabledEvents(t, e.store, 1)
	if len(evs) != 1 || evs[0].AgentID != "ci-runners" || evs[0].IdentitySource != "zone" {
		t.Errorf("events = %+v, want the deny attributed to the zone", evs)
	}
}
