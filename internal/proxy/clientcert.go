package proxy

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
	"github.com/ethosagent/warden/internal/identity"
)

// Per-machine client-certificate identity (#378): the second rung of the
// identity ladder, between a verified agent-bound token and the source zone.
//
// The CONNECT listener speaks TLS to machines (or to a per-machine sidecar that
// holds the key), requests a client certificate in the handshake, verifies it
// against the operator's CA bundle and maps it to an agent id. The result is
// resolved ONCE, at accept, and carried by the connection, so a request costs
// one pointer read and no allocation. This authenticates the MACHINE (what it
// is, by key material), not a user: it names the agent that machine runs as, it
// never allows a destination, and it does not satisfy identity.mode require
// (that mode demands a user's Warden token). Policy, the block list, the
// registry kill switch and default-deny all run after it.
//
// Nothing about the certificate is trusted except what verified against the
// bundle: not a forwarded header, not a PROXY protocol line, not a SAN of an
// unverified chain. A certificate body, key or fingerprint is never logged.

// The result labels of warden.identity.source.total for the certificate path.
const (
	certResultMapped    = "cert_mapped"
	certResultAnonymous = "cert_anonymous"
	certResultDenied    = "cert_denied"
)

// certTag is what a connection carries from accept: the agent its verified
// certificate maps to ("" when no certificate was presented or it was not
// accepted) and the certificate's fingerprint, kept to re-check revocation on
// later requests. The anonymous tag is shared and immutable.
//
// verified is set for every certificate whose chain verified against the CA
// bundle, mapped or not: a token bound to a certificate (cnf x5t#S256) matches
// the thumbprint of a verified certificate whether or not it maps to an agent.
type certTag struct {
	agent    string
	fp       [sha256.Size]byte
	verified bool
}

var anonymousCert = &certTag{}

// ClientCerts is the immutable client-certificate verifier a worker builds from
// proxy.clientCerts. Build it with NewClientCerts and install it with
// SetClientCerts (New does both from Config.ClientCerts).
type ClientCerts struct {
	require bool
	tlsCfg  *tls.Config
	roots   *x509.CertPool
	byFP    map[[sha256.Size]byte]string
	byURI   map[string]string
	byDNS   map[string]string
	revoked map[[sha256.Size]byte]struct{}
	// served holds the agents besides the worker's own that a certificate may
	// map to: proxy.clientCerts.agents and the agents of local mappings. A
	// registry thumbprint of any other agent does not map here.
	served map[string]struct{}
}

// NewClientCerts loads the listener certificate and the CA bundle and builds
// the lookup tables. A block that is off returns nil. Any unreadable or empty
// file is an error: a worker that was told to require certificates must not
// start serving without them.
func NewClientCerts(c config.ClientCertConfig) (*ClientCerts, error) {
	if !c.Enabled() {
		return nil, nil
	}
	pair, err := tls.LoadX509KeyPair(c.ServerCert, c.ServerKey)
	if err != nil {
		return nil, fmt.Errorf("proxy: clientCerts server certificate: %w", err)
	}
	pem, err := os.ReadFile(c.CABundle)
	if err != nil {
		return nil, fmt.Errorf("proxy: clientCerts CA bundle: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("proxy: clientCerts CA bundle holds no PEM certificate")
	}
	cc := &ClientCerts{
		require: c.Mode == config.ClientCertsRequire,
		roots:   roots,
		byFP:    make(map[[sha256.Size]byte]string),
		byURI:   make(map[string]string),
		byDNS:   make(map[string]string),
		revoked: make(map[[sha256.Size]byte]struct{}, len(c.Revoked)),
		served:  make(map[string]struct{}, len(c.Agents)+len(c.Mappings)),
		tlsCfg: &tls.Config{
			Certificates: []tls.Certificate{pair},
			MinVersion:   tls.VersionTLS12,
			// RequestClientCert asks without verifying: the chain is verified in
			// admitClientCert so a bad certificate gets an audited deny with its
			// own reason instead of a bare handshake alert.
			ClientAuth: tls.RequestClientCert,
			// No resumption: every connection presents and proves its key, so a
			// revoked certificate can never ride an old ticket.
			SessionTicketsDisabled: true,
		},
	}
	for _, a := range c.Agents {
		cc.served[a] = struct{}{}
	}
	for _, m := range c.Mappings {
		cc.served[m.Agent] = struct{}{}
		switch {
		case m.Fingerprint != "":
			fp, ok := parseFingerprint(m.Fingerprint)
			if !ok {
				return nil, errors.New("proxy: clientCerts mapping fingerprint is not 64 hex characters")
			}
			cc.byFP[fp] = m.Agent
		case m.URISAN != "":
			cc.byURI[m.URISAN] = m.Agent
		default:
			cc.byDNS[strings.ToLower(m.DNSSAN)] = m.Agent
		}
	}
	for _, r := range c.Revoked {
		fp, ok := parseFingerprint(r)
		if !ok {
			return nil, errors.New("proxy: clientCerts revoked fingerprint is not 64 hex characters")
		}
		cc.revoked[fp] = struct{}{}
	}
	return cc, nil
}

func parseFingerprint(s string) (fp [sha256.Size]byte, ok bool) {
	if len(s) != 2*sha256.Size {
		return fp, false
	}
	for i := 0; i < sha256.Size; i++ {
		hi, ok1 := hexVal(s[2*i])
		lo, ok2 := hexVal(s[2*i+1])
		if !ok1 || !ok2 {
			return fp, false
		}
		fp[i] = hi<<4 | lo
	}
	return fp, true
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// SetClientCerts atomically installs the verifier (nil turns the feature off:
// the CONNECT listener is plain TCP again for new connections). Connections
// already accepted keep the tag they resolved. Its revoked set seeds
// SetClientCertRevoked.
func (p *Proxy) SetClientCerts(cc *ClientCerts) {
	p.certsP.Store(cc)
	if cc == nil {
		p.certRevokedP.Store(nil)
		return
	}
	r := cc.revoked
	p.certRevokedP.Store(&r)
}

// ClientCertsOn reports whether the CONNECT listener currently requests client
// certificates.
func (p *Proxy) ClientCertsOn() bool { return p.certsP.Load() != nil }

// SetClientCertRevoked replaces the revoked fingerprints (SHA-256 of the DER
// certificate, lower-case hex; malformed entries are ignored). It applies to
// new connections at their handshake and to every later request of connections
// already open, so a revocation takes effect on the next request of a terminated
// connection without waiting for a reconnect. nil clears the set.
func (p *Proxy) SetClientCertRevoked(fingerprints []string) {
	m := make(map[[sha256.Size]byte]struct{}, len(fingerprints))
	for _, s := range fingerprints {
		if fp, ok := parseFingerprint(strings.ToLower(s)); ok {
			m[fp] = struct{}{}
		}
	}
	p.certRevokedP.Store(&m)
}

// certRevoked reports whether fp is revoked by either source: the local list
// (proxy.clientCerts.revoked, or what SetClientCertRevoked installed) or the
// registry (revokedCerts of the served registeredAgents). Revocation from
// either wins; nothing un-revokes across sources.
func (p *Proxy) certRevoked(fp [sha256.Size]byte) bool {
	if m := p.certRevokedP.Load(); m != nil {
		if _, ok := (*m)[fp]; ok {
			return true
		}
	}
	if r := p.certRegP.Load(); r != nil {
		_, ok := r.revoked[fp]
		return ok
	}
	return false
}

// certRegistry is the registry's view of machine certificates, swapped whole by
// SetClientCertRegistry on every applied policy.
type certRegistry struct {
	byFP    map[[sha256.Size]byte]string
	revoked map[[sha256.Size]byte]string // revoked thumbprint -> the agent it was registered to
}

// SetClientCertRegistry installs the machine certificates the control plane's
// registry serves (registeredAgents[].certs and .revokedCerts, #378). A trusted
// thumbprint maps a verified certificate to its agent; a revoked one is refused
// at the handshake of new connections and on the next request of open ones. It
// replaces the previous registry view, so a thumbprint dropped from the registry
// stops mapping at once and one removed from revokedCerts is no longer revoked
// by it (a local proxy.clientCerts.revoked entry still is). nil or an empty
// list clears it. It is race-free against the hot path and takes effect live.
//
// Precedence with the local mappings: revocation from either source wins; for
// the mapping, the registry's thumbprint beats the local fingerprint mapping for
// the same certificate, and URI and DNS SAN mappings (local only) apply when no
// fingerprint matched.
func (p *Proxy) SetClientCertRegistry(agents []config.RegisteredAgent) {
	var r *certRegistry
	for _, a := range agents {
		if len(a.Certs) == 0 && len(a.RevokedCerts) == 0 {
			continue
		}
		if r == nil {
			r = &certRegistry{byFP: map[[sha256.Size]byte]string{}, revoked: map[[sha256.Size]byte]string{}}
		}
		for _, s := range a.Certs {
			if fp, ok := parseFingerprint(strings.ToLower(s)); ok {
				r.byFP[fp] = a.ID
			}
		}
		for _, s := range a.RevokedCerts {
			if fp, ok := parseFingerprint(strings.ToLower(s)); ok {
				r.revoked[fp] = a.ID
			}
		}
	}
	p.certRegP.Store(r)
}

// certDecision is the outcome of classifying one connection's certificates.
type certDecision struct {
	tag    *certTag
	reason denyreason.Reason // "" when the connection is acceptable
	detail string            // bounded refinement of reason, for the decision log
	// denyAgent is the agent a refused certificate is known to map to by
	// fingerprint (a revoked one), for the deny event only: attributing the
	// refusal to the machine that was refused. It never attributes a connection.
	denyAgent string
}

// classify verifies the presented chain and maps its leaf. It runs once per
// connection, at accept.
func (p *Proxy) classify(cc *ClientCerts, certs []*x509.Certificate) certDecision {
	if len(certs) == 0 {
		return certDecision{tag: anonymousCert, reason: denyreason.CertRequired}
	}
	leaf := certs[0]
	fp := sha256.Sum256(leaf.Raw)
	if p.certRevoked(fp) {
		agent := cc.byFP[fp]
		if r := p.certRegP.Load(); r != nil && r.revoked[fp] != "" {
			agent = r.revoked[fp]
		}
		return certDecision{tag: anonymousCert, reason: denyreason.CertUntrusted, detail: "revoked", denyAgent: agent}
	}
	opts := x509.VerifyOptions{
		Roots:       cc.roots,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime: p.validityClock(),
	}
	if len(certs) > 1 {
		opts.Intermediates = x509.NewCertPool()
		for _, c := range certs[1:] {
			opts.Intermediates.AddCert(c)
		}
	}
	if _, err := leaf.Verify(opts); err != nil {
		return certDecision{tag: anonymousCert, reason: denyreason.CertUntrusted, detail: verifyDetail(err)}
	}
	agent, ok := p.registryCertAgent(fp)
	if ok && !cc.serves(agent, p.cfg.AgentID) {
		// The registry maps this certificate to an agent this worker was never
		// set up to serve: its policy and identity mode would be the wrong
		// ones. Treated as unmapped here, never as that agent.
		ok = false
	}
	if !ok {
		agent, ok = cc.lookup(leaf, fp)
	}
	if !ok {
		return certDecision{tag: &certTag{fp: fp, verified: true}, reason: denyreason.AgentUnregistered}
	}
	if agent == "" {
		// Two SANs of one certificate map to different agents: refuse rather
		// than pick one.
		return certDecision{tag: &certTag{fp: fp, verified: true}, reason: denyreason.AgentUnregistered, detail: "ambiguous"}
	}
	if p.registryAgentDisabled(agent) {
		return certDecision{tag: &certTag{agent: agent, fp: fp, verified: true}, reason: denyreason.AgentDisabled}
	}
	return certDecision{tag: &certTag{agent: agent, fp: fp, verified: true}}
}

// serves reports whether agent is the worker's own or one it is configured to
// serve for certificates.
func (cc *ClientCerts) serves(agent, own string) bool {
	if agent == own {
		return true
	}
	_, ok := cc.served[agent]
	return ok
}

// registryCertAgent maps fp through the registry's thumbprints.
func (p *Proxy) registryCertAgent(fp [sha256.Size]byte) (string, bool) {
	r := p.certRegP.Load()
	if r == nil {
		return "", false
	}
	a, ok := r.byFP[fp]
	return a, ok
}

// verifyDetail names why a chain failed, from a closed set.
func verifyDetail(err error) string {
	var inv x509.CertificateInvalidError
	if errors.As(err, &inv) {
		switch inv.Reason {
		case x509.Expired:
			return "expired"
		case x509.IncompatibleUsage:
			return "wrong_usage"
		}
	}
	var ua x509.UnknownAuthorityError
	if errors.As(err, &ua) {
		return "unknown_authority"
	}
	return "invalid"
}

// lookup maps a verified leaf to an agent: its fingerprint first, else its URI
// and DNS SANs, which must all agree. ok is false when nothing matches; an
// empty agent with ok true means the SANs named different agents.
func (cc *ClientCerts) lookup(leaf *x509.Certificate, fp [sha256.Size]byte) (agent string, ok bool) {
	if a, hit := cc.byFP[fp]; hit {
		return a, true
	}
	match := func(a string) bool {
		if !ok {
			agent, ok = a, true
			return true
		}
		return agent == a
	}
	for _, u := range leaf.URIs {
		if a, hit := cc.byURI[u.String()]; hit && !match(a) {
			return "", true
		}
	}
	for _, d := range leaf.DNSNames {
		if a, hit := cc.byDNS[strings.ToLower(strings.TrimSuffix(d, "."))]; hit && !match(a) {
			return "", true
		}
	}
	return agent, ok
}

// admitClientCert runs the TLS handshake of a just-accepted CONNECT connection
// when client certificates are on, classifies what the machine presented and
// applies the gate before one request byte is read: in require mode a missing,
// untrusted or unregistered certificate closes the connection with an audited
// deny (cert_required, cert_untrusted, agent_unregistered); in either mode a
// certificate mapped to a disabled agent does too (agent_disabled). It returns
// the connection to read from (the TLS conn), the identity to start from and
// false when the connection was refused. With the feature off it is one atomic
// load and returns its arguments.
func (p *Proxy) admitClientCert(conn net.Conn, zci connIdentity, port int) (net.Conn, connIdentity, bool) {
	cc := p.certsP.Load()
	if cc == nil {
		return conn, zci, true
	}
	timeout := p.preambleTimeout
	if timeout <= 0 {
		timeout = connectPreambleTimeout
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return conn, zci, false
	}
	// Peek the first byte without consuming it: a TLS record starts with 0x16
	// (handshake); a plaintext CONNECT starts with "C".
	pc := &peekConn{Conn: conn}
	if _, err := io.ReadFull(conn, pc.first[:]); err != nil {
		// The client vanished or stalled before sending anything: nothing was
		// gated, drop silently like the CONNECT floor.
		return conn, zci, false
	}
	pc.pending = true
	if pc.first[0] != tlsRecordHandshake {
		return p.admitPlaintext(pc, cc, zci, port)
	}
	tc := tls.Server(pc, cc.tlsCfg)
	if err := tc.Handshake(); err != nil {
		// A client that cannot complete TLS (a bad certificate signature, a
		// stall) gated nothing: drop it.
		p.cfg.Metrics.RecordIdentitySource(certResultDenied)
		return conn, zci, false
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return conn, zci, false
	}
	ci, ok := p.applyCertDecision(cc, zci, p.classify(cc, tc.ConnectionState().PeerCertificates), "", port)
	return tc, ci, ok
}

// applyCertDecision applies the gate to a classified certificate: in require
// mode a missing, untrusted or unregistered certificate is refused with an
// audited deny, and in either mode a certificate mapped to a disabled agent is.
// It records the metric, stamps the certificate tag on the connection identity
// and returns false when the connection was refused. domain is the destination
// when it is already known (the transparent listener reads the SNI first), else
// "".
func (p *Proxy) applyCertDecision(cc *ClientCerts, zci connIdentity, d certDecision, domain string, port int) (connIdentity, bool) {
	ci := zci
	ci.cert = d.tag
	refuse := false
	reason := d.reason
	switch {
	case reason == denyreason.AgentDisabled:
		refuse = true
	case reason != "" && cc.require:
		refuse = true
	}
	if refuse {
		p.cfg.Metrics.RecordIdentitySource(certResultDenied)
		if d.denyAgent != "" {
			ci.cert = &certTag{agent: d.denyAgent}
		}
		p.emitDenyEventDetail(ci, analytics.Event{
			Timestamp: time.Now(), Domain: domain, Port: port, Protocol: "tcp", Reason: string(reason),
		}, d.detail)
		return ci, false
	}
	if d.tag.agent == "" {
		p.cfg.Metrics.RecordIdentitySource(certResultAnonymous)
	} else {
		p.cfg.Metrics.RecordIdentitySource(certResultMapped)
	}
	return ci, true
}

// transparentCerts is the client-certificate verifier a transparent :443
// connection is held to, nil when client certificates are off. On the
// transparent listeners the workload's own TLS handshake (intercepted, with the
// MITM leaf) is the only place a certificate can appear: terminateAndDispatch
// asks for one there and gates on it.
func (p *Proxy) transparentCerts() *ClientCerts { return p.certsP.Load() }

// admitTransparentPlain gates a connection on the transparent :80 listener when
// client certificates are on. Plain HTTP carries no TLS, so it can never present
// one: in require mode it is refused as cert_required (detail plaintext), in
// attribute mode it continues, anonymous on the certificate rung. With the
// feature off it is one atomic load and returns its argument.
func (p *Proxy) admitTransparentPlain(zci connIdentity, port int) (connIdentity, bool) {
	cc := p.certsP.Load()
	if cc == nil {
		return zci, true
	}
	ci := zci
	ci.cert = anonymousCert
	if cc.require {
		p.cfg.Metrics.RecordIdentitySource(certResultDenied)
		p.emitDenyEventDetail(ci, analytics.Event{
			Timestamp: time.Now(), Port: port, Protocol: "tcp", Reason: string(denyreason.CertRequired),
		}, "plaintext")
		return ci, false
	}
	p.cfg.Metrics.RecordIdentitySource(certResultAnonymous)
	return ci, true
}

// tlsRecordHandshake is the first byte of a TLS handshake record.
const tlsRecordHandshake = 0x16

// peekConn replays the one byte admitClientCert read to tell TLS from plaintext,
// then reads the connection directly: no buffer, no copy of what follows.
type peekConn struct {
	net.Conn
	first   [1]byte
	pending bool
}

func (c *peekConn) Read(b []byte) (int, error) {
	if c.pending {
		if len(b) == 0 {
			return 0, nil
		}
		b[0] = c.first[0]
		c.pending = false
		return 1, nil
	}
	return c.Conn.Read(b)
}

// CloseWrite forwards a half-close to the wrapped connection when it has one.
func (c *peekConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// admitPlaintext handles a connection that did not start with a TLS handshake.
// In attribute mode it continues as a plaintext CONNECT, anonymous on the
// certificate rung (nothing was presented, nothing is refused). In require mode
// it is an audited cert_required deny, detail "plaintext", and the connection
// is closed unread.
func (p *Proxy) admitPlaintext(pc *peekConn, cc *ClientCerts, zci connIdentity, port int) (net.Conn, connIdentity, bool) {
	ci := zci
	ci.cert = anonymousCert
	if cc.require {
		p.cfg.Metrics.RecordIdentitySource(certResultDenied)
		p.emitDenyEventDetail(ci, analytics.Event{
			Timestamp: time.Now(), Port: port, Protocol: "tcp", Reason: string(denyreason.CertRequired),
		}, "plaintext")
		return pc, ci, false
	}
	if err := pc.SetDeadline(time.Time{}); err != nil {
		return pc, ci, false
	}
	p.cfg.Metrics.RecordIdentitySource(certResultAnonymous)
	return pc, ci, true
}

// certConnectConflict refuses a CONNECT whose Warden token is bound to another
// certificate (cert_binding_mismatch), or whose verified Warden token names a
// different agent than the connection's certificate (403 identity_conflict, as
// for any identity conflict), before challenge, the block list, policy and any
// dial. A certificate authenticates the machine and a token the workload on
// it: they must describe the same agent. An IdP (user) token carries no agent
// and never conflicts, so a user can sign in from an identified machine.
func (p *Proxy) certConnectConflict(conn net.Conn, ci connIdentity, domain string, port int) bool {
	if ci.status() == identity.StatusInvalid && ci.Reason == identity.ReasonCertBindingMismatch {
		// The token names a certificate this connection did not present: refused
		// in every identity mode (cnf x5t#S256).
		p.cfg.Metrics.RecordIdentitySource(certResultDenied)
		p.denyConnect(conn, ci, domain, port, denyreason.CertBindingMismatch)
		return true
	}
	if !certTokenConflict(ci.cert, ci.Claims, ci.status()) {
		return false
	}
	p.cfg.Metrics.RecordIdentitySource(certResultDenied)
	p.denyConnect(conn, ci, domain, port, denyreason.IdentityConflict)
	return true
}

// certTokenConflict reports a verified token naming an agent other than the
// certificate's.
func certTokenConflict(t *certTag, claims identity.Claims, st identity.Status) bool {
	return t != nil && t.agent != "" && st == identity.StatusValid && claims.Act != "" && claims.Act != t.agent
}

// certRefused is the per-request re-check of a connection's certificate
// identity: a fingerprint revoked since accept, or an agent disabled since
// accept, refuses the connection's next request. A handful of atomic loads and
// map lookups; no allocation.
func (p *Proxy) certRefused(ci connIdentity) denyreason.Reason {
	t := ci.cert
	if t == nil || (t.agent == "" && !t.verified) {
		return ""
	}
	// A verified certificate that maps to no agent is still revocable: a token
	// bound to it must not outlive its revocation either.
	if p.certRevoked(t.fp) {
		return denyreason.CertUntrusted
	}
	if t.agent != "" && p.registryAgentDisabled(t.agent) {
		return denyreason.AgentDisabled
	}
	return ""
}

// certRefusalBody is the JSON body of a per-request certificate refusal.
func certRefusalBody(r denyreason.Reason) string { return `{"error":"` + string(r) + `"}` }
