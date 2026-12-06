package proxy

import (
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
	"github.com/ethosagent/warden/internal/identity"
)

// Source-IP identity zones (#379): the first rung of the identity ladder. An
// operator maps CIDRs to agent ids; every connection whose SOCKET peer address
// falls in one is attributed to that agent. This is network trust, not
// authentication: it only identifies. It never allows anything, never
// satisfies require mode, and loses to a verified agent-bound token.
//
// The peer address comes from conn.RemoteAddr() and nothing else: not
// X-Forwarded-For, not Forwarded, not a PROXY protocol header. Those are
// client-controlled, and honouring them would let any caller pick its zone.
// The mapping is resolved once, at accept, on all three listeners (CONNECT
// and both transparent ones), so a hot reload applies to new connections only.

// The identity_source values on events and decision logs. They are set only
// while a zone map is configured; with none the field stays empty and an
// event is byte-identical to one written before zones existed.
const (
	// identitySourceToken: the event's agent is the one a verified agent-bound
	// token was minted for.
	identitySourceToken = "token"
	// identitySourceCert: the event's agent is the one a verified client
	// certificate mapped to (#378).
	identitySourceCert = "cert"
	// identitySourceZone: the event's agent is the one the source CIDR mapped to.
	identitySourceZone = "zone"
	// identitySourceAnonymous: the source is in no zone, so the event's agent is
	// the worker's bound agent, exactly as without zones.
	identitySourceAnonymous = "anonymous"
)

// The result labels of warden.identity.source.total.
const (
	sourceResultMapped    = "mapped"
	sourceResultAnonymous = "anonymous"
	sourceResultDenied    = "denied"
)

// zoneTag is what a connection carries from accept: the zone's agent ("" for
// an unmapped source) and, only when identity.logSourceIp is on, the raw peer
// address. Tags of mapped zones and the anonymous tag are shared and
// immutable, so resolving a source allocates nothing unless logSourceIp is on.
type zoneTag struct {
	agent string
	ip    netip.Addr
}

var anonymousZone = &zoneTag{}

// zoneFamily is the prebuilt prefix table of one address family: the distinct
// prefix lengths, longest first, and the zones by masked prefix. A lookup is
// at most one map probe per distinct length, with no allocation.
type zoneFamily struct {
	lens []int
	m    map[netip.Prefix]*zoneTag
}

func (f *zoneFamily) add(p netip.Prefix, t *zoneTag) {
	if f.m == nil {
		f.m = make(map[netip.Prefix]*zoneTag)
	}
	f.m[p] = t
	if !slices.Contains(f.lens, p.Bits()) {
		f.lens = append(f.lens, p.Bits())
		slices.SortFunc(f.lens, func(a, b int) int { return b - a })
	}
}

func (f *zoneFamily) lookup(a netip.Addr) *zoneTag {
	for _, bits := range f.lens {
		pfx, err := a.Prefix(bits)
		if err != nil {
			continue
		}
		if t, ok := f.m[pfx]; ok {
			return t
		}
	}
	return nil
}

// zoneTable is the immutable value behind Proxy.zonesP; a nil pointer means
// zones are off.
type zoneTable struct {
	v4, v6 zoneFamily
	strict bool
	logIP  bool
}

// lookup returns the longest-prefix zone for a, or nil when none matches. An
// IPv4-mapped IPv6 peer is looked up as the IPv4 address.
func (t *zoneTable) lookup(a netip.Addr) *zoneTag {
	a = a.Unmap().WithZone("")
	switch {
	case a.Is4():
		return t.v4.lookup(a)
	case a.Is6():
		return t.v6.lookup(a)
	}
	return nil
}

// SetSourceZones atomically installs the source-IP zone map. No zones turns
// the feature off. It is race-free against the hot path; connections already
// accepted keep the tag they resolved at accept. unmapped is tag-anonymous or
// deny (anything but deny attributes and never refuses), and logIP adds the
// raw peer address to decision logs.
func (p *Proxy) SetSourceZones(zones []config.SourceZone, unmapped string, logIP bool) {
	if len(zones) == 0 {
		p.zonesP.Store(nil)
		return
	}
	t := &zoneTable{strict: unmapped == config.UnmappedSourceDeny, logIP: logIP}
	for _, z := range zones {
		fam := &t.v6
		if z.Prefix.Addr().Is4() {
			fam = &t.v4
		}
		fam.add(z.Prefix, &zoneTag{agent: z.Agent})
	}
	p.zonesP.Store(t)
}

// SourceZonesOn reports whether a zone map is installed.
func (p *Proxy) SourceZonesOn() bool { return p.zonesP.Load() != nil }

// SetZoneAgentsDisabled installs the ids of mapped agents that are disabled in
// the registry. A connection from such a zone is refused with agent_disabled at
// accept, and a request on one already open on its next request. It replaces
// the previous set; nil clears it.
func (p *Proxy) SetZoneAgentsDisabled(ids []string) {
	if len(ids) == 0 {
		p.zoneDisabledP.Store(nil)
		return
	}
	m := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		m[id] = struct{}{}
	}
	p.zoneDisabledP.Store(&m)
}

func (p *Proxy) registryAgentDisabled(agent string) bool {
	m := p.zoneDisabledP.Load()
	if m == nil {
		return false
	}
	_, ok := (*m)[agent]
	return ok
}

// peerAddr is the socket peer address of c, IPv4-mapped form unmapped, or the
// zero Addr when it is not an IP address (a pipe, a unix socket).
func peerAddr(c net.Conn) netip.Addr {
	ra := c.RemoteAddr()
	if ta, ok := ra.(*net.TCPAddr); ok {
		if a, ok := netip.AddrFromSlice(ta.IP); ok {
			return a.Unmap().WithZone("")
		}
		return netip.Addr{}
	}
	if ra == nil {
		return netip.Addr{}
	}
	if ap, err := netip.ParseAddrPort(ra.String()); err == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}

// admitSource resolves the zone of a just-accepted connection and applies the
// source gates before anything is read from it: strict mode refuses an unmapped
// source (source_unmapped) and a disabled zone agent refuses its own zone
// (agent_disabled). It returns the connection identity to start from (carrying
// the zone tag) and false when the connection was refused: the caller returns,
// closing it. With no zone map it is one atomic load and a zero connIdentity.
// port and proto describe the listener, since no destination is known yet.
func (p *Proxy) admitSource(conn net.Conn, proto string, port int) (connIdentity, bool) {
	t := p.zonesP.Load()
	if t == nil {
		return connIdentity{}, true
	}
	addr := peerAddr(conn)
	tag := t.lookup(addr)
	if tag == nil {
		tag = anonymousZone
	}
	if t.logIP && addr.IsValid() {
		tag = &zoneTag{agent: tag.agent, ip: addr}
	}
	ci := connIdentity{zone: tag}
	switch {
	case tag.agent == "" && t.strict:
		p.cfg.Metrics.RecordIdentitySource(sourceResultDenied)
		p.emitDenyEvent(ci, analytics.Event{
			Timestamp: time.Now(), Port: port, Protocol: proto,
			Reason: string(denyreason.SourceUnmapped),
		})
		return ci, false
	case tag.agent != "" && p.registryAgentDisabled(tag.agent):
		p.cfg.Metrics.RecordIdentitySource(sourceResultDenied)
		p.emitDenyEvent(ci, analytics.Event{
			Timestamp: time.Now(), Port: port, Protocol: proto,
			Reason: string(denyreason.AgentDisabled),
		})
		return ci, false
	case tag.agent == "":
		p.cfg.Metrics.RecordIdentitySource(sourceResultAnonymous)
	default:
		p.cfg.Metrics.RecordIdentitySource(sourceResultMapped)
	}
	return ci, true
}

// sourceOf says where the connection's agent comes from: a verified
// agent-bound token first, then a verified client certificate (#378), then the
// zone, else anonymous. It returns "" when neither a zone map nor client
// certificates were in effect at accept. mismatch is true when a stronger rung
// names a different agent than a weaker one that was configured (a token over
// the zone, a certificate over the zone), which usually means a machine moved
// subnets.
func (c connIdentity) sourceOf() (source string, mismatch bool) {
	if c.zone == nil && c.cert == nil {
		return "", false
	}
	var zoneAgent, certAgent string
	if c.zone != nil {
		zoneAgent = c.zone.agent
	}
	if c.cert != nil {
		certAgent = c.cert.agent
	}
	if c.status() == identity.StatusValid && c.Claims.Act != "" && !certTokenConflict(c.cert, c.Claims, c.Status) {
		return identitySourceToken, (zoneAgent != "" && zoneAgent != c.Claims.Act) ||
			(certAgent != "" && certAgent != c.Claims.Act)
	}
	if certAgent != "" {
		return identitySourceCert, zoneAgent != "" && zoneAgent != certAgent
	}
	if zoneAgent != "" {
		return identitySourceZone, false
	}
	return identitySourceAnonymous, false
}

// stampSource writes the zone and certificate attribution onto an event about
// to be stored. It writes nothing when neither is configured, and never an IP
// or a certificate detail.
func (c connIdentity) stampSource(ev *analytics.Event) {
	src, _ := c.sourceOf()
	if src == "" {
		return
	}
	ev.IdentitySource = src
	if c.zone != nil {
		ev.SourceZone = c.zone.agent
	}
}
