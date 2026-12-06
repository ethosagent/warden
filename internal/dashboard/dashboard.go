// Package dashboard provides an HTTP handler that serves a read-only
// operational dashboard for the Warden proxy. It exposes JSON APIs for
// traffic events, policy inspection, secret references, and aggregate
// stats, plus a single embedded HTML page that consumes them.
package dashboard

import (
	"context"
	"crypto/ed25519"
	"embed"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ethosagent/warden/internal/agentid"
	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/integration"
	"github.com/ethosagent/warden/internal/mcp"
	"github.com/ethosagent/warden/internal/mcp/gateway"
	"github.com/ethosagent/warden/internal/secrets"
)

//go:embed index.html
var indexHTML []byte

// DataSource is a narrow read-only view of the analytics store used by the
// dashboard. It intentionally excludes write methods so the dashboard can
// never mutate event data.
type DataSource interface {
	GetEvents(filter analytics.EventFilter) ([]analytics.Event, error)
}

// MCPProvider is the read-only view of the MCP gateway the dashboard needs to
// render the MCP Tools view. The gateway satisfies it directly. It is optional:
// when nil, the dashboard reports MCP as disabled. Both methods return
// content-free metadata only — a tool catalog and the observed field schema with
// sensitivity classes, never any argument or result value.
type MCPProvider interface {
	Inventory() []gateway.InventoryItem
	SchemaSnapshot() map[string]mcp.ToolProfileView
}

// Server holds the dependencies needed by the dashboard HTTP handlers.
type Server struct {
	data       DataSource
	policy     config.Policy
	secrets    secrets.SecretProvider
	mcp        MCPProvider          // nil when the MCP gateway is disabled
	livePolicy func() config.Policy // nil = serve the static startup policy
	// policyDrift reports served-YAML drift (SetPolicyDrift); nil = never.
	policyDrift func() bool
	// policyWriter applies an edited allow/deny policy; nil = read-only (worker /
	// no editor).
	policyWriter func(context.Context, config.Policy, WriteMeta) error
	// policyVersion returns the head policy version shared by the policy,
	// settings and llmProviders documents; nil or 0 = file mode (no versions).
	policyVersion func(context.Context) (int64, error)
	// policyHistory serves the policy history routes; nil = they answer 404
	// (a worker, or a control plane in file mode).
	policyHistory PolicyHistory
	// changeDrafts serves the change draft routes; nil = they answer 404
	// (W-P2-APPR-04).
	changeDrafts ChangeDrafts
	// approvalsReplayTimeout is console.approvals.replayTimeout, for the setup response.
	approvalsReplayTimeout time.Duration
	// liveSettings returns the behavioral settings currently in force (nil = none);
	// settingsWriter applies an edited settings document. Both are control-plane-
	// only: a worker leaves settingsWriter nil so its settings panel is read-only.
	liveSettings   func() *config.SettingsWire
	settingsWriter func(context.Context, config.SettingsWire, WriteMeta) error
	workersFn      func() []WorkerView // nil = no fleet worker registry
	bundlesServed  func() bool         // nil = the control plane serves no signed bundles
	// workerTokens serves the worker token admin routes; nil = they answer 404
	// (a worker, or a control plane without a state dir).
	workerTokens WorkerTokenAdmin
	// workerCerts backs the worker certificate revoke route (nil: 404).
	workerCerts WorkerCertAdmin
	// enrollments serves the enrollment token admin routes (nil: 404).
	enrollments EnrollmentAdmin
	// keys serves the signing-key admin routes; nil = they answer 404 (a
	// worker, or a control plane without keys.enabled).
	keys KeysSource
	// mcpFleet, when set (control plane), returns the inventory + observed schema
	// for a given worker (empty proxyID = most-recent worker). It takes precedence
	// over the single-node mcp gateway.
	mcpFleet func(proxyID string) ([]gateway.InventoryItem, map[string]mcp.ToolProfileView)
	// queryEngine, when set (control plane with a SQL-backed store), powers the
	// read-only Query Builder. nil = the Query Builder reports "unavailable".
	queryEngine analytics.AnalyticsQuery
	// sqlGen, when set, is the LLM used to translate a plain-English question into
	// a read-only SQL query for the Explore tab. It reuses the SAME provider the
	// judge uses (wired from the effective judge config). nil (no LLM configured,
	// or the node's key env is empty) makes /query/generate report
	// "llm_not_configured" so the UI points the user at Settings → LLM Providers.
	sqlGen SQLGenerator
	// now is the clock used by the response caches; it defaults to time.Now and
	// is overridable in tests so cache expiry can be asserted without real sleeps.
	now func() time.Time
	// analyticsCache and mcpCache memoize the two heavy, unbounded, 5s-auto-
	// refreshed aggregate payloads (handleAnalytics, handleMCP) keyed on the
	// request inputs that determine their output, so a refresh burst collapses to
	// one aggregation pass per distinct key per TTL.
	analyticsCache *respCache
	mcpCache       *respCache
	// auditCache memoizes the audit payload (compliance event scan + receipts
	// tail read) so the dashboard's 5s auto-refresh collapses to one pass per TTL.
	auditCache *respCache
	// userUsageCache memoizes the per-user usage payload for 30s, keyed by
	// window, sort and limit (W-P3-PUL-05).
	userUsageCache *respCache
	// usagePolicy and costBlockStatus feed the usage view: the served user
	// limit rules and cost block list, and the cost block computation state.
	usagePolicy     func() config.Policy
	costBlockStatus func() CostBlockStatus
	// secretStore lists managed secret KEY metadata (never values) for the
	// secretstore endpoint; nil = no store (endpoint reports backend "none").
	// secretBackend names the active backend (echo/aws/env) for display.
	secretStore   secrets.SecretStore
	secretBackend string
	// reservedLog is the once-a-minute-per-route log of refused cp/ keys.
	reservedLog *secrets.ReservedKeyLog
	// authMode is the console sign-in mode reported by /dashboard/api/setup
	// (SetAuthMode); empty on a worker.
	authMode string
	// backupFn reports the scheduled-backup status for /dashboard/api/setup (nil
	// off the control plane); set through SetBackupStatus.
	backupFn func(*http.Request) *BackupStatus
	// alertsFn returns integration alerts (bounded, egress-safe metadata) for the
	// alerts endpoint; nil (a worker with no integrations) = [].
	alertsFn func(limit int) []integration.Alert
	// auditReceiptLog is the signed-receipts JSONL path and auditTrustedKey the
	// Ed25519 public key receipts are verified against. Empty path / nil key
	// (receipts disabled, or the control plane which does not sign) leaves the
	// audit receipts block zeroed; compliance aggregation is always available.
	auditReceiptLog string
	auditTrustedKey ed25519.PublicKey
	// integrationsSource lists the configured integration instances + their live
	// runtime status for the integrations endpoint; nil (a worker) = no instances.
	// integrationsWriter persists+reloads an edited instance list; nil = read-only
	// (worker) so POST/DELETE return 405. Both are control-plane-only.
	integrationsSource func() []IntegrationInstanceStatus
	integrationsWriter func([]config.IntegrationInstance) error
	// detectionSource returns the current detection config + live engine status for
	// the detection endpoint; nil (a node not hosting the alert pipeline) → the
	// endpoint reports an empty, read-only config. detectionWriter persists+reloads
	// an edited detection document; nil = read-only (PUT → 405). Both are set only
	// where the pipeline is hosted (control plane in fleet, the worker in local-only).
	detectionSource func() DetectionView
	detectionWriter func(config.DetectionConfig) error
	// llmProvidersSource lists the configured llmProviders registry + per-node
	// resolution status (is each provider's key env present on the hosting node)
	// for the llmproviders endpoint; nil → an empty, read-only list.
	// llmProvidersWriter persists+reloads the FULL provider list; nil = read-only
	// (PUT/POST → 405). The writer is control-plane/local-only; a managed worker
	// gets only the source.
	llmProvidersSource func() LLMProvidersView
	llmProvidersWriter func(context.Context, []config.LLMProvider, WriteMeta) error
	// sqlGenMu guards sqlGen, which — unlike the other set-once wiring — can be
	// RE-INJECTED at runtime when a provider/Explore selection edit reloads the CP
	// dashboard's generator. The read path (handleQueryGenerate) takes the read
	// lock so a concurrent re-inject never races the 409 nil-check + Evaluate.
	sqlGenMu sync.RWMutex
	// writeGuard, when set (control plane), gates every state-changing API call.
	writeGuardMu sync.RWMutex
	writeGuard   WriteGuard
	// adminAudit, when set (control plane with console.adminAudit enabled),
	// serves the admin audit log API; nil makes those routes 404.
	// adminAuditVerifying admits one verify run at a time.
	adminAudit          AdminAuditSource
	adminAuditVerifying atomic.Bool
	// backup, when set (control plane with --backup-dir), starts an on-demand
	// backup; nil makes POST /dashboard/api/backup 404.
	backup BackupStarter
	// blockList, when set (control plane), serves the block list admin API; nil
	// makes those routes 404.
	blockList BlockListStore
	// agents is the agent registry admin API (W-P2-AREG-02); nil on a worker.
	agents AgentRegistry
	// apiKeys feeds the API Keys tab (W-P2-APIK-04); nil hides the tab.
	apiKeys APIKeySource
}

// analyticsCacheTTL is how long a computed analytics/MCP payload is reused
// before recomputation. The dashboard auto-refreshes every 5s, so a matching
// window collapses each refresh burst (across all concurrent viewers sharing a
// key) into a single aggregation pass while keeping the data at most one refresh
// interval stale.
const analyticsCacheTTL = 5 * time.Second

// maxRespCacheEntries caps each response cache so a fleet browsed across many
// distinct proxy selectors cannot grow the map without bound. Entries expire
// within analyticsCacheTTL, so the realistic live set is tiny (range tokens ×
// selected proxies); this is a generous hard ceiling, not the expected size.
const maxRespCacheEntries = 64

// cachedResponse is one memoized, already-serialized JSON body plus its expiry.
type cachedResponse struct {
	body    []byte
	expires time.Time
}

// respCache is a small, mutex-guarded, filter-keyed TTL cache of serialized
// response bodies. It is intentionally private to the dashboard: no exported
// surface, one lock, lazy eviction.
type respCache struct {
	mu      sync.Mutex
	entries map[string]cachedResponse
}

func newRespCache() *respCache {
	return &respCache{entries: make(map[string]cachedResponse)}
}

// getOrCompute returns the cached body for key when it is still fresh at now,
// otherwise it computes a new body via fn, stores it for ttl, and returns it.
// The whole compute runs under the lock: for the short TTL window this collapses
// a concurrent burst of identical requests to a single fn call (a cheap
// stand-in for singleflight) and keeps the cache race-free. fn errors are never
// cached. Expired and surplus entries are evicted lazily on every miss so the
// map stays bounded.
func (c *respCache) getOrCompute(key string, now time.Time, ttl time.Duration, fn func() ([]byte, error)) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[key]; ok && now.Before(e.expires) {
		return e.body, nil
	}
	body, err := fn()
	if err != nil {
		return nil, err
	}
	c.evict(now)
	c.entries[key] = cachedResponse{body: body, expires: now.Add(ttl)}
	return body, nil
}

// evict drops every expired entry, then — if the map is still at the hard cap —
// discards the entry expiring soonest to make room for the incoming one. Because
// all entries expire within the TTL, eviction only ever discards near-dead
// payloads. Callers hold c.mu.
func (c *respCache) evict(now time.Time) {
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
	for len(c.entries) >= maxRespCacheEntries {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, e := range c.entries {
			if first || e.expires.Before(oldestExp) {
				oldestKey, oldestExp, first = k, e.expires, false
			}
		}
		delete(c.entries, oldestKey)
	}
}

// WorkerView is one connected data-plane worker in the control plane's fleet
// view: its id, when it was first/last heard from, when it last pulled policy,
// how many analytics events it has forwarded, and whether it is currently online.
type WorkerView struct {
	ProxyID         string `json:"proxyID"`
	FirstSeen       string `json:"firstSeen"`
	LastSeen        string `json:"lastSeen"`
	LastPolicyPull  string `json:"lastPolicyPull,omitempty"`
	EventsForwarded int64  `json:"eventsForwarded"`
	// PolicyETag is the worker's current policy version; Behind is true when it
	// differs from the policy the control plane is currently serving.
	PolicyETag string `json:"policyETag,omitempty"`
	// PolicyVersion is the policy version PolicyETag maps to in the control
	// plane's versioned store; 0 (omitted) when unknown or in file mode.
	PolicyVersion int64 `json:"policyVersion,omitempty"`
	Behind        bool  `json:"behind"`
	Online        bool  `json:"online"`
	// AuthKind is how the worker last authenticated: cert (a worker CA
	// certificate; ProxyID is the id in its SAN), token (a per-worker
	// token; ProxyID is the token's bound id), legacy (the shared token; the
	// id is the worker's unverified header) or none (open control plane).
	// Empty until the worker has made an authenticated request.
	AuthKind string `json:"authKind,omitempty"`
	// TokenName and TokenLastUsed describe the token behind a token worker;
	// TokenLastUsed is the token's last-use time, flushed to the store at most
	// once a minute, so it can trail LastSeen.
	TokenName     string `json:"tokenName,omitempty"`
	TokenLastUsed string `json:"tokenLastUsed,omitempty"`
	// CertSerial (lowercase hex) and CertNotAfter (RFC 3339) describe the worker
	// certificate behind an authKind=cert worker. CertRevoked is true when that
	// certificate is revoked: the worker is cut off until it re-enrolls.
	CertSerial   string `json:"certSerial,omitempty"`
	CertNotAfter string `json:"certNotAfter,omitempty"`
	CertRevoked  bool   `json:"certRevoked,omitempty"`
	// CertExpiring is true when less than 25% of the certificate's life remains
	// (a renewal is overdue): the worker_cert_expiring Finding is raised for it
	// and clears when the worker authenticates with a renewed certificate.
	CertExpiring bool `json:"certExpiring,omitempty"`
	// LegacyRequests counts the worker's requests authenticated with the shared
	// token since the control plane started (in memory; a restart resets it).
	LegacyRequests int64 `json:"legacyRequests"`
	// Caps are the capabilities the worker advertised on its latest heartbeat
	// (display only; the control plane never acts on them in P1).
	Caps []string `json:"caps,omitempty"`
	// NoGroupPolicy is true when the served policy has identity-scoped rules
	// and the worker does not advertise grouppolicy/v1: it denies those
	// destinations (fail closed). Set by the control plane per snapshot.
	NoGroupPolicy bool `json:"noGroupPolicy"`
	// NoUserLimits is true when the served policy has per-user limits and the
	// worker does not advertise userlimits/v1: it does not enforce them. Set by
	// the control plane per snapshot (W-P3-PUL-05).
	NoUserLimits bool `json:"noUserLimits"`
	// NoIdentityChallenge is true when the served settings turn identity
	// challenge mode on and the worker does not advertise identity/challenge-v1:
	// it cannot apply the mode and keeps allowing callers it should challenge.
	// Set by the control plane per snapshot.
	NoIdentityChallenge bool `json:"noIdentityChallenge"`
	// NoIdentityRequire is true when the served settings put the worker's agent
	// (or, for a worker with no agent id, the default mode) in require mode and
	// the worker does not advertise identity/require-v1: it keeps attribute mode
	// and lets token-less traffic through. Set by the control plane per snapshot.
	NoIdentityRequire bool `json:"noIdentityRequire"`
	// SignedBundleAsked is true when the worker sent the signed-bundle Accept
	// header to a control plane that serves no bundles (the input of
	// NoSignedBundles).
	SignedBundleAsked bool `json:"-"`
	// NoSignedBundles is true when the worker asked for a signed bundle and the
	// control plane serves none (--bundles=off): the worker cannot load policy
	// until the control plane signs or the worker drops its pins. Set by the
	// control plane per snapshot.
	NoSignedBundles bool `json:"noSignedBundles"`
	// NoSourceZones is true when the served settings carry a strict source-IP
	// fence (identity.unmappedSource: deny) and the worker does not advertise
	// identity/source-zones-v1: it ignores the fence and admits unmapped sources.
	// Set by the control plane per snapshot.
	NoSourceZones bool `json:"noSourceZones"`
	// NoClientCertRegistry is true when the registry holds machine certificate
	// thumbprints (#378) and the worker does not advertise
	// identity/client-cert-registry-v1: it ignores a registry revocation and
	// treats a certificate-bound token as a plain bearer token. Set by the
	// control plane per snapshot.
	NoClientCertRegistry bool `json:"noClientCertRegistry"`
	// NoUserSecrets is true when the served bundle carries per-user secret
	// mappings for the worker's agent and the worker does not advertise
	// usersecrets/v1: it forwards the placeholder and may keep serving a cached
	// per-user token after a revoke. Set by the control plane per snapshot.
	NoUserSecrets bool `json:"noUserSecrets"`
	// AgentID is the registered agent the worker's latest heartbeat says it
	// serves, and IdentityMode the identity mode it says it runs. Both are
	// validated by the control plane and empty for a worker that reports none.
	AgentID      string `json:"agentID,omitempty"`
	IdentityMode string `json:"identityMode,omitempty"`
	// The signed-bundle state the worker's latest heartbeat reported
	// (W-P2-SBND-05), validated by the control plane. All empty for a worker
	// that sends none (no pins, or an old worker). BundleSeq is the seq of the
	// bundle it enforces; PinnedKIDs the key ids it trusts; LastRejectReason
	// (a closed set) and LastRejectAt describe its newest rejection since its
	// last apply. Behind then compares BundleSeq with the control plane's head
	// seq, and BundleSeqAhead is set when the worker reports a seq above it
	// (the control plane was restored to an older state).
	BundleSeq        int64    `json:"bundleSeq,omitempty"`
	BundleKID        string   `json:"bundleKid,omitempty"`
	BundleIssuedAt   string   `json:"bundleIssuedAt,omitempty"`
	PinnedKIDs       []string `json:"pinnedKids,omitempty"`
	BundleStale      bool     `json:"bundleStale,omitempty"`
	LastRejectReason string   `json:"lastRejectReason,omitempty"`
	LastRejectAt     string   `json:"lastRejectAt,omitempty"`
	BundleSeqAhead   bool     `json:"bundleSeqAhead,omitempty"`
}

// WorkersMissingBundleCap counts the online workers that do not advertise
// config.CapBundleV1, so they apply the unsigned wire.
func WorkersMissingBundleCap(ws []WorkerView) int {
	n := 0
	for _, w := range ws {
		if w.Online && !slices.Contains(w.Caps, config.CapBundleV1) {
			n++
		}
	}
	return n
}

// SetClock makes the server read time from now (the response caches and the
// usage window's UTC day). nil keeps the default, time.Now. The control plane
// wires its own clock here so a fake clock drives the dashboard too.
func (s *Server) SetClock(now func() time.Time) {
	if now != nil {
		s.now = now
	}
}

// NewServer constructs a dashboard Server. The policy argument is the static
// startup policy used for the secret-usage view; for the allow/deny policy
// panel prefer SetLivePolicy so the dashboard reflects hot-reloaded policy.
func NewServer(data DataSource, policy config.Policy, sec secrets.SecretProvider) *Server {
	return &Server{
		data:           data,
		policy:         policy,
		secrets:        sec,
		now:            time.Now,
		analyticsCache: newRespCache(),
		mcpCache:       newRespCache(),
		auditCache:     newRespCache(),
		userUsageCache: newRespCache(),
	}
}

// SetMCPProvider attaches the MCP gateway view to the dashboard. Passing nil (or
// never calling it) leaves the MCP view in its disabled state.
func (s *Server) SetMCPProvider(p MCPProvider) {
	s.mcp = p
}

// SetLivePolicy supplies a function returning the allow/deny policy currently in
// force, so the policy panel reflects control-plane hot-reloads instead of the
// startup snapshot. The function must return allow/deny only (no secrets).
func (s *Server) SetLivePolicy(fn func() config.Policy) {
	s.livePolicy = fn
}

// SetPolicyDrift supplies a function reporting whether the served YAML's
// policy blocks differ from the head version (a hand edit that is not served),
// for the drift banner. Unset, drift is always false.
func (s *Server) SetPolicyDrift(fn func() bool) {
	s.policyDrift = fn
}

// WriteMeta is the write metadata a dashboard writer receives with an edit:
// the policy version the edit was based on (0 = whatever the head is when the
// write runs) and an optional version message. In versioned mode the handlers
// fill ExpectedHead from If-Match (writeMeta).
type WriteMeta struct {
	ExpectedHead int64
	Message      string
}

// SetPolicyWriter enables editing allow/deny policy from the dashboard. It is a
// control-plane-only capability: when set, POST /dashboard/api/policy validates
// and applies the new policy via fn (which persists it so workers pull it on
// their next poll). fn receives the request context, which carries the caller's
// identity. Workers never set this, so they expose no policy-write path.
func (s *Server) SetPolicyWriter(fn func(context.Context, config.Policy, WriteMeta) error) {
	s.policyWriter = fn
}

// SetLiveSettings supplies a function returning the behavioral worker-config
// settings currently in force, so the settings panel reflects control-plane
// hot-reloads. Returning nil means "no settings distributed". The returned value
// is secret-free (config.SettingsWire carries env-name references only).
func (s *Server) SetLiveSettings(fn func() *config.SettingsWire) {
	s.liveSettings = fn
}

// SetSettingsWriter enables editing behavioral settings from the dashboard. Like
// SetPolicyWriter it is a control-plane-only capability: when set,
// POST /dashboard/api/settings validates and applies the new settings via fn
// (which persists them so workers pull them on their next poll). fn receives
// the request context, for example to authorize the edit against the caller's
// console role; a *RoleRequiredError from fn is answered with 403. Workers
// never set this, so they expose no settings-write path.
func (s *Server) SetSettingsWriter(fn func(context.Context, config.SettingsWire, WriteMeta) error) {
	s.settingsWriter = fn
}

// RoleRequiredError is returned by a context-aware writer when the caller's
// console role may not make the edit. Need is the role required ("editor",
// "admin"); Fields names the settings fields that need it, when the refusal is
// per field. The dashboard answers it with 403
// {"error":"role_required","need":...,"fields":[...]}.
type RoleRequiredError struct {
	Need   string
	Fields []string
}

func (e *RoleRequiredError) Error() string {
	if len(e.Fields) == 0 {
		return "role " + e.Need + " required"
	}
	return "role " + e.Need + " required to change " + strings.Join(e.Fields, ", ")
}

// roleRequiredResponse is the 403 body for a RoleRequiredError.
type roleRequiredResponse struct {
	Error  string   `json:"error"`
	Need   string   `json:"need"`
	Fields []string `json:"fields,omitempty"`
}

// SetWorkers supplies the "connected workers" rows for the fleet view. Set only
// on the control plane; when unset, the workers endpoint returns an empty list
// and the UI hides the panel.
func (s *Server) SetWorkers(fn func() []WorkerView) {
	s.workersFn = fn
}

// SetBundlesServed tells the dashboard whether the control plane is serving
// signed bundles. Only then does the setup status count connected workers that
// do not verify them; without it the count is always 0.
func (s *Server) SetBundlesServed(fn func() bool) {
	s.bundlesServed = fn
}

// SetMCPFleet supplies a per-worker MCP source for the control-plane fleet view:
// fn(proxyID) returns that worker's inventory + observed schema (empty proxyID =
// most-recent worker). When set it supersedes the single-node MCP gateway, so the
// MCP panel follows the dashboard's worker selector.
func (s *Server) SetMCPFleet(fn func(proxyID string) ([]gateway.InventoryItem, map[string]mcp.ToolProfileView)) {
	s.mcpFleet = fn
}

// SetQueryEngine attaches the read-only analytics query surface that powers the
// Query Builder. It is control-plane-only (a SQL-backed fleet store); leaving it
// nil keeps the Query Builder disabled (the endpoints report "unavailable").
func (s *Server) SetQueryEngine(q analytics.AnalyticsQuery) {
	s.queryEngine = q
}

// --- JSON response types ---

type secretEntry struct {
	Placeholder string   `json:"placeholder"`
	Ref         *refJSON `json:"ref,omitempty"`
	Error       string   `json:"error,omitempty"`
}

type refJSON struct {
	SHA256 string `json:"sha256"`
	Last4  string `json:"last4"`
	Length int    `json:"length"`
}

type blockedGroup struct {
	Domain    string `json:"domain"`
	Count     int    `json:"count"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
}

// endpointGroup is one aggregated (method, url) row in the endpoints response.
type endpointGroup struct {
	URL          string `json:"url"`
	Method       string `json:"method"`
	Domain       string `json:"domain"`
	Count        int    `json:"count"`
	FirstSeen    string `json:"firstSeen"`
	LastSeen     string `json:"lastSeen"`
	LastDecision string `json:"lastDecision"`
	LastStatus   int    `json:"lastStatus"`
}

// endpointsResponse is the paginated payload for /dashboard/api/endpoints.
type endpointsResponse struct {
	Items      []endpointGroup `json:"items"`
	Page       int             `json:"page"`
	PageSize   int             `json:"pageSize"`
	Total      int             `json:"total"`
	TotalPages int             `json:"totalPages"`
}

type policyResponse struct {
	Allowlist []allowEntryView       `json:"allowlist"`
	Denylist  []config.DenylistEntry `json:"denylist"`
	// Lint is the shadow warnings config.LintScoped finds in the allowlist (a
	// global entry that makes a scoped one unreachable). Always an array; the
	// text carries indexes and domain patterns, never a group or user value.
	Lint []string `json:"lint"`
	// Editable reports whether this dashboard can save policy changes (true only
	// on the control plane, where a policy writer is configured).
	Editable bool `json:"editable"`
	// Version is the head policy version in versioned mode; absent in file mode.
	Version int64 `json:"version,omitempty"`
	// Drift is true when the control plane's served YAML policy/settings blocks
	// were edited by hand and differ from the head version it serves
	// (--policy-store=versioned); the edit is not served.
	Drift bool `json:"drift"`
}

// allowEntryView is an allow entry as the dashboard reads it: the config entry
// plus Scoped, true when it carries groups/users, so every policy view can show
// the badge without client-side logic (W-P1-GPOL-08). The POST body ignores it.
type allowEntryView struct {
	config.AllowlistEntry
	Scoped bool `json:"scoped,omitempty"`
}

func allowViews(in []config.AllowlistEntry) []allowEntryView {
	out := make([]allowEntryView, len(in))
	for i, e := range in {
		out[i] = allowEntryView{AllowlistEntry: e, Scoped: len(e.Groups) > 0 || len(e.Users) > 0}
	}
	return out
}

// policyEditRequest is the body accepted by POST /dashboard/api/policy.
type policyEditRequest struct {
	Allowlist []config.AllowlistEntry `json:"allowlist"`
	Denylist  []config.DenylistEntry  `json:"denylist"`
}

// settingsResponse is the payload for GET /dashboard/api/settings. Settings is
// nil when no behavioral settings are distributed. Editable reports whether this
// dashboard can save settings changes (true only on the control plane, where a
// settings writer is configured).
type settingsResponse struct {
	Settings *settingsView `json:"settings"`
	Editable bool          `json:"editable"`
	// Version is the head policy version in versioned mode; absent in file mode.
	Version int64 `json:"version,omitempty"`
}

// settingsView is the dashboard-facing projection of a SettingsWire. It embeds
// the wire document (so every non-secret block serializes unchanged) but SHADOWS
// the secrets block with a masked view: the outer Secrets field is strictly
// shallower than the embedded SettingsWire.Secrets, so encoding/json always emits
// the outer one and NEVER the embedded raw secretAccessKey. That makes the
// no-raw-secret guarantee structural — a future block cannot accidentally leak it.
type settingsView struct {
	*config.SettingsWire
	Secrets *secretsSettingsView `json:"secrets,omitempty"`
	// MCP shadows the embedded mcp block the same way, so each tool constraint
	// carries `scoped` (its allowWhen has groups/users) without client logic.
	MCP *mcpSettingsView `json:"mcp,omitempty"`
}

type mcpSettingsView struct {
	*config.MCPSettings
	Tools *mcpToolsView `json:"tools,omitempty"`
}

type mcpToolsView struct {
	*config.MCPToolsSettings
	Constraints map[string]mcpConstraintView `json:"constraints,omitempty"`
}

type mcpConstraintView struct {
	config.MCPToolConstraints
	Scoped bool `json:"scoped,omitempty"`
}

// newSettingsView builds the dashboard view of a live settings document.
func newSettingsView(s *config.SettingsWire) *settingsView {
	v := &settingsView{SettingsWire: s, Secrets: maskSecretsSettings(s.Secrets)}
	if s.MCP == nil {
		return v
	}
	v.MCP = &mcpSettingsView{MCPSettings: s.MCP}
	if t := s.MCP.Tools; t != nil {
		tv := &mcpToolsView{MCPToolsSettings: t}
		if len(t.Constraints) > 0 {
			tv.Constraints = make(map[string]mcpConstraintView, len(t.Constraints))
			for name, c := range t.Constraints {
				tv.Constraints[name] = mcpConstraintView{MCPToolConstraints: c,
					Scoped: c.AllowWhen != nil && (len(c.AllowWhen.Groups) > 0 || len(c.AllowWhen.Users) > 0)}
			}
		}
		v.MCP.Tools = tv
	}
	return v
}

// secretsSettingsView is the masked, dashboard-facing form of SecretsSettings. It
// surfaces the backend selector, region/namePrefix, and the accessKeyId
// IDENTIFIER as-is, but replaces the raw secretAccessKey with a value-free
// indicator (configured + last-4) so the UI can show "a key is set" without the
// secret ever crossing the GET response.
type secretsSettingsView struct {
	Backend                   string `json:"backend,omitempty"`
	Region                    string `json:"region,omitempty"`
	NamePrefix                string `json:"namePrefix,omitempty"`
	AccessKeyID               string `json:"accessKeyId,omitempty"`
	SecretAccessKeyConfigured bool   `json:"secretAccessKeyConfigured"`
	SecretAccessKeyLast4      string `json:"secretAccessKeyLast4,omitempty"`
}

// maskSecretsSettings builds the masked view: it copies the value-free selector
// fields and the accessKeyId, and derives the configured/last-4 indicator from the
// secret WITHOUT copying the raw value.
func maskSecretsSettings(s *config.SecretsSettings) *secretsSettingsView {
	if s == nil {
		return nil
	}
	v := &secretsSettingsView{
		Backend:     s.Backend,
		Region:      s.Region,
		NamePrefix:  s.NamePrefix,
		AccessKeyID: s.AccessKeyID,
	}
	if s.SecretAccessKey != "" {
		v.SecretAccessKeyConfigured = true
		v.SecretAccessKeyLast4 = lastN(s.SecretAccessKey, 4)
	}
	return v
}

// lastN returns the last n runes of s (fewer if shorter). Used only for a masked
// credential indicator; the full value is never returned.
func lastN(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return string(r)
	}
	return string(r[len(r)-n:])
}

// apiPrefix is the path prefix of every dashboard API route. The write guard
// covers every method but GET/HEAD on every path under it, registered or not, so
// a new writer is guarded by default.
const apiPrefix = "/dashboard/api/"

// WriteGuard decides whether a state-changing dashboard API request may proceed.
// It returns status 0 to allow it, or the HTTP status and message to refuse with.
type WriteGuard func(r *http.Request) (status int, msg string)

// SetWriteGuard installs the guard run before every non-GET/HEAD request under
// /dashboard/api/. With none set, every write is refused (403): the default is
// deny, so a host that forgets to wire a guard cannot ship an open writer.
func (s *Server) SetWriteGuard(g WriteGuard) {
	s.writeGuardMu.Lock()
	defer s.writeGuardMu.Unlock()
	s.writeGuard = g
}

// AllowUngatedWritesForTests is a WriteGuard that lets every write through. It
// exists only so tests can exercise writers without auth; production code must
// never install it (grep for it in review).
func AllowUngatedWritesForTests(*http.Request) (int, string) { return 0, "" }

// Route is one {method, path} the dashboard serves. Action is a stable dotted
// name for the operation (for example "policy.write"); the control plane keys
// its authorization table on {Method, Path} and carries Action into audit.
type Route struct {
	Method, Path, Action string
}

// Routes lists every method each dashboard handler accepts, plus GET
// /dashboard/. Handler registers its mux from this list, so a route cannot be
// served without an entry here, and the control plane's authz coverage test
// walks it. It returns a fresh slice on each call.
func Routes() []Route {
	const (
		get  = http.MethodGet
		post = http.MethodPost
		put  = http.MethodPut
		del  = http.MethodDelete
	)
	return []Route{
		{get, "/dashboard/", "ui.read"},
		{get, "/dashboard/api/traffic", "traffic.read"},
		{get, "/dashboard/api/policy", "policy.read"},
		{post, "/dashboard/api/policy", "policy.write"},
		{put, "/dashboard/api/policy", "policy.write"},
		{get, "/dashboard/api/settings", "settings.read"},
		{post, "/dashboard/api/settings", "settings.write"},
		{put, "/dashboard/api/settings", "settings.write"},
		{get, "/dashboard/api/secrets", "secrets.read"},
		{get, "/dashboard/api/endpoints", "endpoints.read"},
		{get, "/dashboard/api/analytics", "analytics.read"},
		{get, "/dashboard/api/usage/users", "usage.users.read"},
		{get, "/dashboard/api/mcp", "mcp.read"},
		{get, "/dashboard/api/workers", "workers.read"},
		{get, "/dashboard/api/query/schema", "query.schema"},
		{post, "/dashboard/api/query", "query.run"},
		{post, "/dashboard/api/query/generate", "query.generate"},
		{get, "/dashboard/api/secretstore", "secretstore.read"},
		{post, "/dashboard/api/secretstore", "secretstore.write"},
		{del, "/dashboard/api/secretstore", "secretstore.delete"},
		{get, "/dashboard/api/alerts", "alerts.read"},
		{get, "/dashboard/api/integrations", "integrations.read"},
		{post, "/dashboard/api/integrations", "integrations.write"},
		{del, "/dashboard/api/integrations", "integrations.delete"},
		{get, "/dashboard/api/detection", "detection.read"},
		{post, "/dashboard/api/detection", "detection.write"},
		{put, "/dashboard/api/detection", "detection.write"},
		{get, "/dashboard/api/llmproviders", "llmproviders.read"},
		{post, "/dashboard/api/llmproviders", "llmproviders.write"},
		{put, "/dashboard/api/llmproviders", "llmproviders.write"},
		{get, "/dashboard/api/audit", "audit.read"},
		{post, "/dashboard/api/audit/verify", "audit.verify"},
		{get, "/dashboard/api/admin-audit", "adminaudit.read"},
		{post, "/dashboard/api/admin-audit/verify", "adminaudit.verify"},
		{get, "/dashboard/api/admin-audit/pubkey", "adminaudit.pubkey"},
		{get, "/dashboard/api/setup", "setup.read"},
		{get, "/dashboard/api/policy/versions", "policy.versions.read"},
		{get, "/dashboard/api/policy/versions/{v}", "policy.version.read"},
		{get, "/dashboard/api/policy/versions/{v}/diff", "policy.diff"},
		{post, "/dashboard/api/policy/versions/{v}/rollback", "policy.rollback"},
		{post, "/dashboard/api/backup", "backup.run"},
		{post, "/dashboard/api/workers/{id}/revoke", "worker.revoked"},
		{get, "/dashboard/api/worker-enrollments", "worker_enroll_token.read"},
		{post, "/dashboard/api/worker-enrollments", "worker_enroll_token.create"},
		{del, "/dashboard/api/worker-enrollments/{id}", "worker_enroll_token.revoke"},
		{get, "/dashboard/api/worker-tokens", "worker_token.read"},
		{post, "/dashboard/api/worker-tokens", "worker_token.create"},
		{del, "/dashboard/api/worker-tokens/{id}", "worker_token.revoke"},
		{get, "/dashboard/api/blocked-users", "blocked_users.read"},
		{post, "/dashboard/api/blocked-users", "blocked_users.add"},
		{del, "/dashboard/api/blocked-users/{id}", "blocked_users.remove"},
		{get, "/dashboard/api/keys", "keys.read"},
		{post, "/dashboard/api/keys/rotate", "keys.rotate_requested"},
		{get, "/dashboard/api/agents", "agent.list"},
		{post, "/dashboard/api/agents", "agent.create"},
		{get, "/dashboard/api/agents/{id}", "agent.read"},
		{put, "/dashboard/api/agents/{id}", "agent.update"},
		{post, "/dashboard/api/agents/{id}/disable", "agent.disable"},
		{post, "/dashboard/api/agents/{id}/enable", "agent.enable"},
		{get, "/dashboard/api/changes", "change.draft.list"},
		{post, "/dashboard/api/changes", "change.draft.create"},
		{get, "/dashboard/api/changes/{id}", "change.draft.read"},
		{put, "/dashboard/api/changes/{id}", "change.draft.update"},
		{get, "/dashboard/api/changes/{id}/diff", "change.draft.diff"},
		{post, "/dashboard/api/changes/{id}/submit", "change.draft.submit"},
		{post, "/dashboard/api/changes/{id}/withdraw", "change.draft.withdraw"},
		{post, "/dashboard/api/changes/{id}/rebase", "change.draft.rebase"},
		{post, "/dashboard/api/changes/{id}/approve", "change.draft.approve"},
		{post, "/dashboard/api/changes/{id}/reject", "change.draft.reject"},
		{post, "/dashboard/api/changes/{id}/replay", "change.draft.replay"},
		{post, "/dashboard/api/changes/{id}/emergency-apply", "change.draft.emergency_apply"},
		{post, "/dashboard/api/changes/{id}/review", "change.draft.review"},
	}
}

// routeMux is the Handler's mux. It refuses to register a path that Routes() does
// not list, so a route cannot be served without an entry the control plane's
// authorization table is checked against. A templated path
// (/dashboard/api/policy/versions/{v}) lists the subtree pattern up to its
// first segment variable (/dashboard/api/policy/versions/). The patterns stay
// string literals at each call so the route-table walks in the control-plane
// and worker tests see them.
type routeMux struct {
	*http.ServeMux
	listed map[string]bool
}

func newRouteMux() *routeMux {
	m := &routeMux{ServeMux: http.NewServeMux(), listed: map[string]bool{}}
	for _, rt := range Routes() {
		if i := strings.Index(rt.Path, "{"); i >= 0 {
			m.listed[rt.Path[:i]] = true
			continue
		}
		m.listed[rt.Path] = true
	}
	return m
}

// HandleFunc registers pattern and panics, at construction, if Routes() does not
// list it.
func (m *routeMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	if !m.listed[pattern] {
		panic("dashboard: " + pattern + " is registered but missing from Routes()")
	}
	m.ServeMux.HandleFunc(pattern, h)
}

// Handler returns an http.Handler that serves the dashboard routes. Every path
// it registers must appear in Routes().
func (s *Server) Handler() http.Handler {
	mux := newRouteMux()
	mux.HandleFunc("/dashboard/api/traffic", s.handleTraffic)
	mux.HandleFunc("/dashboard/api/policy", s.handlePolicy)
	mux.HandleFunc("/dashboard/api/settings", s.handleSettings)
	mux.HandleFunc("/dashboard/api/secrets", s.handleSecrets)
	mux.HandleFunc("/dashboard/api/endpoints", s.handleEndpoints)
	mux.HandleFunc("/dashboard/api/analytics", s.handleAnalytics)
	mux.HandleFunc("/dashboard/api/mcp", s.handleMCP)
	mux.HandleFunc("/dashboard/api/workers", s.handleWorkers)
	mux.HandleFunc("/dashboard/api/query", s.handleQuery)
	mux.HandleFunc("/dashboard/api/query/schema", s.handleQuerySchema)
	mux.HandleFunc("/dashboard/api/query/generate", s.handleQueryGenerate)
	mux.HandleFunc("/dashboard/api/secretstore", s.handleSecretStore)
	mux.HandleFunc("/dashboard/api/alerts", s.handleAlerts)
	mux.HandleFunc("/dashboard/api/integrations", s.handleIntegrations)
	mux.HandleFunc("/dashboard/api/detection", s.handleDetection)
	mux.HandleFunc("/dashboard/api/llmproviders", s.handleLLMProviders)
	mux.HandleFunc("/dashboard/api/audit", s.handleAudit)
	mux.HandleFunc("/dashboard/api/audit/verify", s.handleAuditVerify)
	// New routes are registered in routes.go (rule X9; see registerRoutes).
	s.registerRoutes(mux)
	mux.HandleFunc("/dashboard/api/setup", s.handleSetup)
	mux.HandleFunc("/dashboard/", s.handleIndex)
	return s.guardWrites(mux)
}

// guardWrites runs the write guard ahead of the mux. It keys on the cleaned path
// and fails closed on the method: anything but GET/HEAD is a write.
func (s *Server) guardWrites(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && strings.HasPrefix(path.Clean("/"+r.URL.Path)+"/", apiPrefix) {
			s.writeGuardMu.RLock()
			g := s.writeGuard
			s.writeGuardMu.RUnlock()
			if g == nil {
				writeError(w, http.StatusForbidden, "dashboard writes are disabled: no write guard configured")
				return
			}
			if status, msg := g(r); status != 0 {
				writeError(w, status, msg)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// rangeWindows maps a ?range= token to a finite lookback duration. Only these
// tokens are honored; "all", empty, or anything else means no time filter.
var rangeWindows = map[string]time.Duration{
	"15m": 15 * time.Minute,
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

// rangeCutoff maps a ?range= token to a cutoff time relative to now.
// It returns (cutoff, true) for a known finite range, or (zero, false)
// for "all", missing, or any unrecognized value (meaning: no time filter).
func rangeCutoff(rangeParam string, now time.Time) (time.Time, bool) {
	if d, ok := rangeWindows[rangeParam]; ok {
		return now.Add(-d), true
	}
	return time.Time{}, false
}

// writeError writes a JSON error response.
func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// writeJSON marshals v and writes it as a JSON response.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		// Header already sent; nothing useful we can do.
		_ = err
	}
}

// marshalJSONLine serializes v exactly as writeJSON's json.Encoder would —
// HTML-escaped with a trailing newline — so a cached body written by
// writeJSONBytes is byte-identical to a freshly-encoded one.
func marshalJSONLine(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// writeJSONBytes writes an already-serialized JSON body (from marshalJSONLine,
// possibly cached) with the same headers writeJSON sets.
func writeJSONBytes(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// maxUserParamLen bounds ?user= (an email address is at most 320 characters).
const maxUserParamLen = 320

// userParam reads the optional ?user= filter: trimmed, and rejected when longer
// than maxUserParamLen characters. ok is false when the value is too long; the
// caller answers 400. The value is only ever bound as an SQL parameter.
func userParam(q url.Values) (user string, ok bool) {
	user = strings.TrimSpace(q.Get("user"))
	// NUL is the analytics cache-key separator, so it can never be part of a value.
	if utf8.RuneCountInString(user) > maxUserParamLen || strings.ContainsRune(user, 0) {
		return "", false
	}
	return user, true
}

// actParam reads the optional ?act= filter (an agent id): trimmed, then
// rejected (ok false, the caller answers 400) when non-empty and not a valid
// agent id (agentid.ValidID, at most 64 characters). A NUL byte, the analytics
// cache-key separator, is rejected the same way. Empty means no filter.
func actParam(q url.Values) (act string, ok bool) {
	act = strings.TrimSpace(q.Get("act"))
	if act == "" {
		return "", true
	}
	if strings.ContainsRune(act, 0) || agentid.ValidID(act) != nil {
		return "", false
	}
	return act, true
}

// handleTraffic serves GET /dashboard/api/traffic.
func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	q := r.URL.Query()
	user, ok := userParam(q)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid user parameter")
		return
	}
	act, ok := actParam(q)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid act parameter")
		return
	}
	filter := analytics.EventFilter{
		Domain:   q.Get("domain"),
		Decision: q.Get("decision"),
		User:     user,
		Act:      act,
	}
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid since parameter")
			return
		}
		filter.Since = t
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid limit parameter")
			return
		}
		filter.Limit = n
	} else {
		// Default to 1000 when no limit is specified.
		filter.Limit = 1000
	}

	events, err := s.data.GetEvents(filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if events == nil {
		events = []analytics.Event{}
	}
	writeJSON(w, events)
}

// handlePolicy serves GET /dashboard/api/policy.
func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.getPolicy(w, r)
	case http.MethodPost, http.MethodPut:
		s.putPolicy(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	version, ok := s.versionForGet(w, r)
	if !ok {
		return
	}
	// Prefer the live (hot-reloadable) policy so the panel matches what is
	// actually being enforced; fall back to the startup snapshot.
	pol := s.policy
	if s.livePolicy != nil {
		pol = s.livePolicy()
	}
	resp := policyResponse{
		Allowlist: allowViews(pol.Allowlist),
		Denylist:  pol.Denylist,
		Lint:      append([]string{}, config.LintScoped(pol)...),
		Editable:  s.policyWriter != nil,
		Version:   version,
		Drift:     s.policyDrift != nil && s.policyDrift(),
	}
	if resp.Denylist == nil {
		resp.Denylist = []config.DenylistEntry{}
	}
	writeJSON(w, resp)
}

// putPolicy applies an edited allow/deny policy. It exists only where a policy
// writer is configured (the control plane); on a worker it returns 405 so policy
// is never mutable from the data plane. The writer validates and persists, so an
// invalid edit is rejected here with the validation error.
func (s *Server) putPolicy(w http.ResponseWriter, r *http.Request) {
	if s.policyWriter == nil {
		writeError(w, http.StatusMethodNotAllowed, "policy editing is not available on this dashboard")
		return
	}
	var req policyEditRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	meta, ok := s.writeMeta(w, r)
	if !ok {
		return
	}
	pol := config.Policy{Allowlist: req.Allowlist, Denylist: req.Denylist}
	// ?force=true reaches the writer, as for settings: the cost-cap rollout
	// guard (W-P3-PUL-08) honours it for an admin once limits are editable here.
	if err := s.policyWriter(withForce(r.Context(), r), pol, meta); err != nil {
		writeWriterError(w, err)
		return
	}
	// Echo back the now-current policy so the UI can refresh from the response.
	s.getPolicy(w, r)
}

// handleSettings serves GET/POST/PUT /dashboard/api/settings: the behavioral
// worker-config (mcp/judge/observability/…) editor. GET returns the live
// settings plus an editable flag; POST/PUT applies a full settings document. The
// POST carries the WHOLE document (the UI does read-modify-write) so later phases
// add blocks to the same endpoint without a new route.
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.getSettings(w, r)
	case http.MethodPost, http.MethodPut:
		s.putSettings(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	version, ok := s.versionForGet(w, r)
	if !ok {
		return
	}
	var settings *config.SettingsWire
	if s.liveSettings != nil {
		settings = s.liveSettings()
	}
	var view *settingsView
	if settings != nil {
		// Wrap the live wire in the masking view. maskSecretsSettings ALWAYS runs
		// when a secrets block is present, so the outer (masked) Secrets field is set
		// and the embedded raw secretAccessKey can never be serialized.
		view = newSettingsView(settings)
	}
	writeJSON(w, settingsResponse{
		Settings: view,
		Editable: s.settingsWriter != nil,
		Version:  version,
	})
}

// putSettings applies an edited settings document. Like putPolicy it exists only
// where a writer is configured (the control plane); on a worker it returns 405 so
// settings are never mutable from the data plane. The writer validates and
// persists, so an invalid edit is rejected here with the validation error.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	if s.settingsWriter == nil {
		writeError(w, http.StatusMethodNotAllowed, "settings editing is not available on this dashboard")
		return
	}
	var settings config.SettingsWire
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&settings); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	meta, ok := s.writeMeta(w, r)
	if !ok {
		return
	}
	if err := s.settingsWriter(withForce(r.Context(), r), settings, meta); err != nil {
		writeWriterError(w, err)
		return
	}
	// Echo back the now-current settings so the UI can refresh from the response.
	s.getSettings(w, r)
}

// handleWorkers serves GET /dashboard/api/workers: the connected-workers list
// for the fleet view. Empty (non-nil) on a worker dashboard, which hides the panel.
func (s *Server) handleWorkers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	workers := []WorkerView{}
	if s.workersFn != nil {
		workers = s.workersFn()
	}
	writeJSON(w, workers)
}

// queryRequest is the body of POST /dashboard/api/query.
type queryRequest struct {
	SQL     string `json:"sql"`
	MaxRows int    `json:"maxRows,omitempty"`
}

// handleQuerySchema serves GET /dashboard/api/query/schema: the queryable table
// schema + SQL dialect that the Query Builder uses to build queries. Returns 404
// when no query engine is configured (non-SQL store / worker dashboard).
func (s *Server) handleQuerySchema(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.queryEngine == nil {
		writeError(w, http.StatusNotFound, "query builder unavailable: the analytics store is not SQL-backed")
		return
	}
	writeJSON(w, s.queryEngine.Schema())
}

// handleQuery serves POST /dashboard/api/query: run a READ-ONLY SQL query against
// the fleet store and return a bounded result set. The store enforces read-only
// (SELECT/WITH-only guard + read-only connection), a row cap, and a timeout — the
// dashboard just forwards the request. Returns 404 when no query engine exists.
func (s *Server) handleQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.queryEngine == nil {
		writeError(w, http.StatusNotFound, "query builder unavailable: the analytics store is not SQL-backed")
		return
	}
	var req queryRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	res, err := s.queryEngine.Query(r.Context(), req.SQL, req.MaxRows)
	if err != nil {
		// A rejected/failed read-only query is a client error (bad SQL / not a
		// SELECT), not a server fault.
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, res)
}

// handleSecrets serves GET /dashboard/api/secrets.
func (s *Server) handleSecrets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	entries := make([]secretEntry, 0, len(s.policy.Secrets))
	for _, m := range s.policy.Secrets {
		se := secretEntry{Placeholder: m.Placeholder}
		val, err := s.secrets.GetSecret(m.Placeholder)
		if err != nil {
			se.Error = err.Error()
		} else {
			ref := secrets.Ref(val)
			se.Ref = &refJSON{
				SHA256: ref.SHA256,
				Last4:  ref.Last4,
				Length: ref.Length,
			}
		}
		entries = append(entries, se)
	}
	writeJSON(w, entries)
}

// handleEndpoints serves GET /dashboard/api/endpoints. It collapses repeated
// hits to the same (method, url) into a single aggregated, paginated row so a
// polling agent that hammers one endpoint shows up as one informative entry
// rather than flooding the traffic view.
//
// Aggregation runs in-Go over all events; this is fine for a single-node local
// dashboard. A SQL GROUP BY in the analytics store would be the future
// optimization at large scale.
func (s *Server) handleEndpoints(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	q := r.URL.Query()
	page := 1
	if n, err := strconv.Atoi(q.Get("page")); err == nil && n > 0 {
		page = n
	}
	pageSize := 50
	if n, err := strconv.Atoi(q.Get("pageSize")); err == nil && n > 0 {
		pageSize = n
	}
	if pageSize < 1 {
		pageSize = 1
	}
	if pageSize > 200 {
		pageSize = 200
	}

	// Optional domain filter for the domain→endpoints drill-down.
	domainFilter := q.Get("domain")
	user, ok := userParam(q)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid user parameter")
		return
	}

	// Optional time-window filter, mirroring handleAnalytics.
	cutoff, finite := rangeCutoff(q.Get("range"), time.Now())

	// Limit 0 means no cap — aggregate over every recorded event.
	f := analytics.EventFilter{Domain: domainFilter, ProxyID: q.Get("proxy"), User: user, Limit: 0}
	if finite {
		f.Since = cutoff
	}
	events, err := s.data.GetEvents(f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	type groupInfo struct {
		domain       string
		method       string
		url          string
		count        int
		firstSeen    time.Time
		lastSeen     time.Time
		lastDecision string
		lastStatus   int
	}
	grouped := make(map[string]*groupInfo)
	for _, e := range events {
		key := e.Method + " " + e.URL
		info, ok := grouped[key]
		if !ok {
			grouped[key] = &groupInfo{
				domain:       e.Domain,
				method:       e.Method,
				url:          e.URL,
				count:        1,
				firstSeen:    e.Timestamp,
				lastSeen:     e.Timestamp,
				lastDecision: e.Decision,
				lastStatus:   e.ResponseStatus,
			}
			continue
		}
		info.count++
		if e.Timestamp.Before(info.firstSeen) {
			info.firstSeen = e.Timestamp
		}
		if !e.Timestamp.Before(info.lastSeen) {
			// On ties keep the latest-iterated event as "most recent".
			info.lastSeen = e.Timestamp
			info.lastDecision = e.Decision
			info.lastStatus = e.ResponseStatus
		}
	}

	groups := make([]*groupInfo, 0, len(grouped))
	for _, info := range grouped {
		groups = append(groups, info)
	}
	sort.Slice(groups, func(i, j int) bool {
		if !groups[i].lastSeen.Equal(groups[j].lastSeen) {
			return groups[i].lastSeen.After(groups[j].lastSeen)
		}
		return groups[i].count > groups[j].count
	})

	all := make([]endpointGroup, 0, len(groups))
	for _, info := range groups {
		all = append(all, endpointGroup{
			URL:          info.url,
			Method:       info.method,
			Domain:       info.domain,
			Count:        info.count,
			FirstSeen:    info.firstSeen.Format(time.RFC3339),
			LastSeen:     info.lastSeen.Format(time.RFC3339),
			LastDecision: info.lastDecision,
			LastStatus:   info.lastStatus,
		})
	}

	total := len(all)
	totalPages := (total + pageSize - 1) / pageSize
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	items := all[start:end]
	if items == nil {
		items = []endpointGroup{}
	}

	writeJSON(w, endpointsResponse{
		Items:      items,
		Page:       page,
		PageSize:   pageSize,
		Total:      total,
		TotalPages: totalPages,
	})
}

// --- analytics aggregate types ---

type analyticsTotals struct {
	Requests        int `json:"requests"`
	Allowed         int `json:"allowed"`
	Denied          int `json:"denied"`
	UniqueDomains   int `json:"uniqueDomains"`
	UniqueEndpoints int `json:"uniqueEndpoints"`
	Writes          int `json:"writes"`
	NewDomainsToday int `json:"newDomainsToday"`
	NewDenials      int `json:"newDenials"`
}

type statusClasses struct {
	C2xx  int `json:"2xx"`
	C3xx  int `json:"3xx"`
	C4xx  int `json:"4xx"`
	C5xx  int `json:"5xx"`
	Other int `json:"other"`
}

type methodCount struct {
	Method string `json:"method"`
	Count  int    `json:"count"`
}

type protocolCount struct {
	Protocol string `json:"protocol"`
	Count    int    `json:"count"`
}

type timelineBucket struct {
	Bucket string `json:"bucket"`
	Allow  int    `json:"allow"`
	Deny   int    `json:"deny"`
}

type hourlyBucket struct {
	Hour  int `json:"hour"`
	Count int `json:"count"`
}

type topDomain struct {
	Domain    string `json:"domain"`
	Count     int    `json:"count"`
	Endpoints int    `json:"endpoints"`
	Allowed   int    `json:"allowed"`
	Denied    int    `json:"denied"`
	LastSeen  string `json:"lastSeen"`
}

type topEndpoint struct {
	Method     string `json:"method"`
	URL        string `json:"url"`
	Domain     string `json:"domain"`
	Count      int    `json:"count"`
	LastStatus int    `json:"lastStatus"`
	LastSeen   string `json:"lastSeen"`
}

type secretUsage struct {
	Ref     string   `json:"ref"`
	Count   int      `json:"count"`
	Domains []string `json:"domains"`
}

type judgeEntry struct {
	Time     string `json:"time"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

type writeEntry struct {
	Method     string `json:"method"`
	Domain     string `json:"domain"`
	URL        string `json:"url"`
	Count      int    `json:"count"`
	LastStatus int    `json:"lastStatus"`
}

type analyticsResponse struct {
	GeneratedAt   string           `json:"generatedAt"`
	Totals        analyticsTotals  `json:"totals"`
	StatusClasses statusClasses    `json:"statusClasses"`
	Methods       []methodCount    `json:"methods"`
	Protocols     []protocolCount  `json:"protocols"`
	Timeline      []timelineBucket `json:"timeline"`
	Hourly        []hourlyBucket   `json:"hourly"`
	TopDomains    []topDomain      `json:"topDomains"`
	TopEndpoints  []topEndpoint    `json:"topEndpoints"`
	// TopUsers is the per-user breakdown (see analytics.TopUsers). Sub and Email
	// are IdP claim values; the UI renders them as text only. Empty when the
	// store holds no identity data.
	TopUsers   []analytics.UserCount `json:"topUsers"`
	Blocked    []blockedGroup        `json:"blocked"`
	Secrets    []secretUsage         `json:"secrets"`
	Judge      []judgeEntry          `json:"judge"`
	Writes     []writeEntry          `json:"writes"`
	Cost       costSummary           `json:"cost"`
	Compliance []complianceTag       `json:"compliance"`
	// DLP is the outbound-request data-loss-prevention aggregate: by-class,
	// by-action, and the class×destination matrix. Zero-valued (empty slices,
	// zero counts) when no event carries a data class.
	DLP dlpSummary `json:"dlp"`
	// Proxies is the per-worker breakdown for a fleet (aggregator) view. Empty on
	// a single-node dashboard. SelectedProxy echoes the active ?proxy= filter.
	Proxies       []proxyCount `json:"proxies"`
	SelectedProxy string       `json:"selectedProxy"`
	// Identity summarises the stored identity_status / identity_reason fields.
	// Nil (omitted) when no event in the range carries either field.
	Identity *identitySummary `json:"identity,omitempty"`
}

// proxyCount is one worker's contribution to the fleet, for the proxy selector.
type proxyCount struct {
	ProxyID string `json:"proxyID"`
	Count   int    `json:"count"`
	Allowed int    `json:"allowed"`
	Denied  int    `json:"denied"`
}

// costSummary aggregates estimated LLM spend over the selected window. Figures
// are heuristic (bytes/4 ≈ tokens × provider pricing), never billing-grade.
type costSummary struct {
	TotalUSD   float64        `json:"totalUSD"`
	ByProvider []providerCost `json:"byProvider"`
}

// providerCost is the estimated spend attributed to one LLM provider.
type providerCost struct {
	Provider string  `json:"provider"`
	CostUSD  float64 `json:"costUSD"`
	Requests int     `json:"requests"`
}

// complianceTag is one OWASP/MITRE control ID and how many events mapped to it.
type complianceTag struct {
	ControlID string `json:"controlID"`
	Count     int    `json:"count"`
}

// dlpMaxDestinations caps the class×destination matrix to the TOP-N destination
// columns by DLP-event volume. Overflow is surfaced via dlpSummary.MoreDests
// (never a silent drop), matching the dashboard's no-silent-caps ethos.
const dlpMaxDestinations = 20

// dlpSummary is the outbound-request DLP aggregate over the selected window: the
// per-class tally, the per-action breakdown, and the flagship class×destination
// matrix ("what kinds of data are my agents sending where"). Every field is
// bounded metadata — class names, actions, destination domains, counts — and
// never carries matched content or offsets. Only events that detected at least
// one data class contribute (DLP-relevant events only).
type dlpSummary struct {
	// Events is the number of DLP-relevant events (those carrying >=1 data class).
	Events int `json:"events"`
	// Detections is the total per-class detections; a multi-class event counts
	// once per class, so this is >= Events when events carry multiple classes.
	Detections int             `json:"detections"`
	Actions    dlpActionCounts `json:"actions"`
	ByClass    []dlpClassCount `json:"byClass"`
	// Destinations are the TOP-N destination domains (matrix columns), ordered by
	// DLP-event volume desc then name. MoreDests counts destinations dropped past
	// the cap.
	Destinations []string `json:"destinations"`
	MoreDests    int      `json:"moreDests"`
	// Matrix holds one cell per (class, destination) pair for destinations within
	// the cap: the (most-restrictive) action taken and the event count.
	Matrix []dlpMatrixCell `json:"matrix"`
}

// dlpActionCounts tallies DLP-relevant events by the action taken (or, in
// monitor mode, the would-be action). A small closed set — safe as-is.
type dlpActionCounts struct {
	Allow   int `json:"allow"`
	Block   int `json:"block"`
	Redact  int `json:"redact"`
	Monitor int `json:"monitor"`
}

// dlpClassCount is one data class and how many DLP events detected it.
type dlpClassCount struct {
	Class string `json:"class"`
	Count int    `json:"count"`
}

// dlpMatrixCell is one (class, destination) pair: the action taken and how many
// DLP events hit that pair. Destination is the event's domain (metadata, bounded
// by the top-N cap — never a metric label).
type dlpMatrixCell struct {
	Class       string `json:"class"`
	Destination string `json:"destination"`
	Action      string `json:"action"`
	Count       int    `json:"count"`
}

// dlpActionRank orders DLP actions from most to least restrictive so a
// (class, destination) matrix cell that saw mixed actions across events reports
// the worst-case ("deny wins") — block > redact > monitor > allow. An empty or
// unknown action ranks below all real actions, so the first real action always
// wins the initial assignment.
func dlpActionRank(a string) int {
	switch a {
	case config.DLPActionBlock:
		return 4
	case config.DLPActionRedact:
		return 3
	case config.DLPActionMonitor:
		return 2
	case config.DLPActionAllow:
		return 1
	default:
		return 0
	}
}

// isWriteMethod reports whether an HTTP method mutates remote state (non-GET,
// non-HEAD). These are the data-modification / exfil-risk egress calls.
func isWriteMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "":
		return false
	default:
		return true
	}
}

// timelineBuckets distributes events across ~30 even buckets spanning the
// min..max timestamp, tallying allow/deny per bucket. It handles the 0-event
// and single-instant cases gracefully (returns one bucket when the span is
// zero or there is only one event).
func timelineBuckets(events []analytics.Event) []timelineBucket {
	out := []timelineBucket{}
	if len(events) == 0 {
		return out
	}
	minT, maxT := events[0].Timestamp, events[0].Timestamp
	for _, e := range events {
		if e.Timestamp.Before(minT) {
			minT = e.Timestamp
		}
		if e.Timestamp.After(maxT) {
			maxT = e.Timestamp
		}
	}
	const nBuckets = 30
	span := maxT.Sub(minT)
	if span <= 0 {
		// All events share ~one instant: a single bucket.
		b := timelineBucket{Bucket: minT.Format(time.RFC3339)}
		for _, e := range events {
			if e.Decision == "deny" {
				b.Deny++
			} else {
				b.Allow++
			}
		}
		return append(out, b)
	}
	step := span / nBuckets
	if step <= 0 {
		step = 1
	}
	buckets := make([]timelineBucket, nBuckets)
	for i := range buckets {
		buckets[i].Bucket = minT.Add(time.Duration(i) * step).Format(time.RFC3339)
	}
	for _, e := range events {
		idx := int(e.Timestamp.Sub(minT) / step)
		if idx < 0 {
			idx = 0
		}
		if idx >= nBuckets {
			idx = nBuckets - 1
		}
		if e.Decision == "deny" {
			buckets[idx].Deny++
		} else {
			buckets[idx].Allow++
		}
	}
	return append(out, buckets...)
}

// timelineBucketsWindow distributes events across ~30 even buckets spanning the
// FIXED window [start, end], tallying allow/deny per bucket. Unlike
// timelineBuckets it does not derive the span from the events, so the x-axis
// covers the whole selected range and sparse periods render as gaps. Events
// outside [start, end] are clamped into the first/last bucket.
func timelineBucketsWindow(events []analytics.Event, start, end time.Time) []timelineBucket {
	out := []timelineBucket{}
	const nBuckets = 30
	span := end.Sub(start)
	if span <= 0 {
		// Degenerate window: a single bucket holding every event.
		b := timelineBucket{Bucket: start.Format(time.RFC3339)}
		for _, e := range events {
			if e.Decision == "deny" {
				b.Deny++
			} else {
				b.Allow++
			}
		}
		return append(out, b)
	}
	step := span / nBuckets
	if step <= 0 {
		step = 1
	}
	buckets := make([]timelineBucket, nBuckets)
	for i := range buckets {
		buckets[i].Bucket = start.Add(time.Duration(i) * step).Format(time.RFC3339)
	}
	for _, e := range events {
		idx := int(e.Timestamp.Sub(start) / step)
		if idx < 0 {
			idx = 0
		}
		if idx >= nBuckets {
			idx = nBuckets - 1
		}
		if e.Decision == "deny" {
			buckets[idx].Deny++
		} else {
			buckets[idx].Allow++
		}
	}
	return append(out, buckets...)
}

// handleAnalytics serves GET /dashboard/api/analytics: a single aggregate
// payload computed in one pass over all recorded events. Empty DB yields zeroed
// totals and empty (non-nil) arrays.
// proxyBreakdown tallies events per originating worker for the fleet selector,
// sorted by count desc then id. Events with no proxy id (single node) are
// ignored, so the result is empty for a non-fleet dashboard.
func proxyBreakdown(events []analytics.Event) []proxyCount {
	byProxy := make(map[string]*proxyCount)
	for _, e := range events {
		if e.ProxyID == "" {
			continue
		}
		pc, ok := byProxy[e.ProxyID]
		if !ok {
			pc = &proxyCount{ProxyID: e.ProxyID}
			byProxy[e.ProxyID] = pc
		}
		pc.Count++
		switch e.Decision {
		case "allow":
			pc.Allowed++
		case "deny":
			pc.Denied++
		}
	}
	out := make([]proxyCount, 0, len(byProxy))
	for _, pc := range byProxy {
		out = append(out, *pc)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ProxyID < out[j].ProxyID
	})
	return out
}

// filterByProxy returns only the events from the named worker.
func filterByProxy(events []analytics.Event, proxyID string) []analytics.Event {
	out := make([]analytics.Event, 0, len(events))
	for _, e := range events {
		if e.ProxyID == proxyID {
			out = append(out, e)
		}
	}
	return out
}

func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// The payload is a pure function of the time window, the proxy selector and
	// the user filter — the only query params computeAnalytics reads — plus the
	// event store and the wall clock. Key on exactly those params (NUL-separated
	// so no tuple of distinct values can alias) and serve a cached body within
	// the TTL; a different range, proxy or user is a different key, so one
	// filter never returns another's data.
	q := r.URL.Query()
	user, ok := userParam(q)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid user parameter")
		return
	}
	key := q.Get("range") + "\x00" + q.Get("proxy") + "\x00" + user
	now := s.now()
	body, err := s.analyticsCache.getOrCompute(key, now, analyticsCacheTTL, func() ([]byte, error) {
		return s.computeAnalytics(q.Get("range"), q.Get("proxy"), user, now)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONBytes(w, body)
}

// computeAnalytics builds the full analytics aggregate payload for the given
// time-range token, proxy selector and user filter, evaluated at now, and returns it
// serialized. It is the cache-miss path for handleAnalytics: byte-for-byte the
// payload the dashboard has always returned for a given (range, proxy) filter.
func (s *Server) computeAnalytics(rangeParam, selectedProxy, user string, now time.Time) ([]byte, error) {
	cutoff, finite := rangeCutoff(rangeParam, now)

	f := analytics.EventFilter{Limit: 0, User: user}
	if finite {
		f.Since = cutoff
	}
	events, err := s.data.GetEvents(f)
	if err != nil {
		return nil, err
	}

	// Fleet per-proxy breakdown is computed across ALL in-range events so the
	// selector always lists every worker; the rest of the view then reflects the
	// selected proxy (empty = whole fleet). On a single-node dashboard no event
	// carries a proxy id, so proxies is empty and the UI hides the selector.
	proxies := proxyBreakdown(events)
	if selectedProxy != "" {
		events = filterByProxy(events, selectedProxy)
	}

	dayAgo := now.Add(-24 * time.Hour)

	resp := analyticsResponse{
		GeneratedAt:  now.Format(time.RFC3339),
		Methods:      []methodCount{},
		Protocols:    []protocolCount{},
		Timeline:     []timelineBucket{},
		Hourly:       make([]hourlyBucket, 24),
		TopDomains:   []topDomain{},
		TopEndpoints: []topEndpoint{},
		TopUsers:     analytics.TopUsers(events),
		Blocked:      []blockedGroup{},
		Secrets:      []secretUsage{},
		Judge:        []judgeEntry{},
		Writes:       []writeEntry{},
		Cost:         costSummary{ByProvider: []providerCost{}},
		Compliance:   []complianceTag{},
		DLP: dlpSummary{
			ByClass:      []dlpClassCount{},
			Destinations: []string{},
			Matrix:       []dlpMatrixCell{},
		},
		Proxies:       proxies,
		SelectedProxy: selectedProxy,
		Identity:      summarizeIdentity(events),
	}
	providerCosts := make(map[string]*providerCost)
	complianceCounts := make(map[string]int)

	// DLP aggregation state (populated only by events carrying >=1 data class).
	dlpClassCounts := make(map[string]int) // class -> DLP-event count
	dlpDestVolume := make(map[string]int)  // destination domain -> DLP-event count
	type dlpCellAgg struct {
		action string // most-restrictive action seen for this (class,dest) pair
		count  int
	}
	dlpCells := make(map[string]*dlpCellAgg) // "class\x00dest" -> cell
	for h := 0; h < 24; h++ {
		resp.Hourly[h].Hour = h
	}

	methodCounts := make(map[string]int)
	protocolCounts := make(map[string]int)

	type domAgg struct {
		count      int
		allowed    int
		denied     int
		firstSeen  time.Time
		lastSeen   time.Time
		endpoints  map[string]struct{}
		firstIsDen bool // decision of the chronologically-first event
	}
	domains := make(map[string]*domAgg)

	type endpAgg struct {
		method     string
		url        string
		domain     string
		count      int
		lastSeen   time.Time
		lastStatus int
	}
	endpoints := make(map[string]*endpAgg)

	type blockedAgg struct {
		count     int
		firstSeen time.Time
		lastSeen  time.Time
	}
	blocked := make(map[string]*blockedAgg)

	type secretAgg struct {
		count   int
		domains map[string]struct{}
	}
	secretMap := make(map[string]*secretAgg)

	type writeAgg struct {
		method     string
		domain     string
		url        string
		count      int
		lastSeen   time.Time
		lastStatus int
	}
	writeMap := make(map[string]*writeAgg)

	var judges []judgeEntry

	for _, e := range events {
		resp.Totals.Requests++
		switch e.Decision {
		case "allow":
			resp.Totals.Allowed++
		case "deny":
			resp.Totals.Denied++
		}

		// Status classes.
		switch {
		case e.ResponseStatus >= 200 && e.ResponseStatus < 300:
			resp.StatusClasses.C2xx++
		case e.ResponseStatus >= 300 && e.ResponseStatus < 400:
			resp.StatusClasses.C3xx++
		case e.ResponseStatus >= 400 && e.ResponseStatus < 500:
			resp.StatusClasses.C4xx++
		case e.ResponseStatus >= 500 && e.ResponseStatus < 600:
			resp.StatusClasses.C5xx++
		default:
			resp.StatusClasses.Other++
		}

		methodCounts[strings.ToUpper(e.Method)]++
		protocolCounts[e.Protocol]++

		resp.Hourly[e.Timestamp.Local().Hour()].Count++

		// Domains.
		d, ok := domains[e.Domain]
		if !ok {
			d = &domAgg{firstSeen: e.Timestamp, lastSeen: e.Timestamp, endpoints: map[string]struct{}{}, firstIsDen: e.Decision == "deny"}
			domains[e.Domain] = d
		}
		d.count++
		switch e.Decision {
		case "allow":
			d.allowed++
		case "deny":
			d.denied++
		}
		if e.Timestamp.Before(d.firstSeen) {
			d.firstSeen = e.Timestamp
			d.firstIsDen = e.Decision == "deny"
		}
		if e.Timestamp.After(d.lastSeen) {
			d.lastSeen = e.Timestamp
		}
		d.endpoints[e.Method+" "+e.URL] = struct{}{}

		// Endpoints.
		ekey := e.Method + " " + e.URL
		ep, ok := endpoints[ekey]
		if !ok {
			ep = &endpAgg{method: e.Method, url: e.URL, domain: e.Domain, lastSeen: e.Timestamp, lastStatus: e.ResponseStatus}
			endpoints[ekey] = ep
		}
		ep.count++
		if !e.Timestamp.Before(ep.lastSeen) {
			ep.lastSeen = e.Timestamp
			ep.lastStatus = e.ResponseStatus
		}

		// Blocked (denied) grouped by domain.
		if e.Decision == "deny" {
			b, ok := blocked[e.Domain]
			if !ok {
				b = &blockedAgg{firstSeen: e.Timestamp, lastSeen: e.Timestamp}
				blocked[e.Domain] = b
			}
			b.count++
			if e.Timestamp.Before(b.firstSeen) {
				b.firstSeen = e.Timestamp
			}
			if e.Timestamp.After(b.lastSeen) {
				b.lastSeen = e.Timestamp
			}
		}

		// Secrets by reference.
		if e.SecretRef != "" {
			sa, ok := secretMap[e.SecretRef]
			if !ok {
				sa = &secretAgg{domains: map[string]struct{}{}}
				secretMap[e.SecretRef] = sa
			}
			sa.count++
			sa.domains[e.Domain] = struct{}{}
		}

		// Judge log.
		if e.JudgeReason != "" {
			judges = append(judges, judgeEntry{
				Time:     e.Timestamp.Format(time.RFC3339),
				Method:   e.Method,
				URL:      e.URL,
				Decision: e.Decision,
				Reason:   e.JudgeReason,
			})
		}

		// Writes (non-GET/HEAD egress).
		if isWriteMethod(e.Method) {
			wkey := e.Method + " " + e.URL
			wa, ok := writeMap[wkey]
			if !ok {
				wa = &writeAgg{method: e.Method, domain: e.Domain, url: e.URL, lastSeen: e.Timestamp, lastStatus: e.ResponseStatus}
				writeMap[wkey] = wa
			}
			wa.count++
			if !e.Timestamp.Before(wa.lastSeen) {
				wa.lastSeen = e.Timestamp
				wa.lastStatus = e.ResponseStatus
			}
		}

		// Estimated cost by provider.
		if e.Provider != "" {
			resp.Cost.TotalUSD += e.CostUSD
			pc, ok := providerCosts[e.Provider]
			if !ok {
				pc = &providerCost{Provider: e.Provider}
				providerCosts[e.Provider] = pc
			}
			pc.CostUSD += e.CostUSD
			pc.Requests++
		}

		// Compliance control-ID tally.
		for _, id := range e.Compliance {
			complianceCounts[id]++
		}

		// DLP aggregation — only events that detected at least one data class are
		// DLP-relevant. All bounded metadata: class names, action, destination.
		if len(e.DataClasses) > 0 {
			resp.DLP.Events++
			switch e.DLPAction {
			case config.DLPActionAllow:
				resp.DLP.Actions.Allow++
			case config.DLPActionBlock:
				resp.DLP.Actions.Block++
			case config.DLPActionRedact:
				resp.DLP.Actions.Redact++
			case config.DLPActionMonitor:
				resp.DLP.Actions.Monitor++
			}
			// The destination gets one increment per DLP event (not per class), so
			// the top-N column ranking reflects traffic volume, not class breadth.
			dlpDestVolume[e.Domain]++
			for _, cls := range e.DataClasses {
				dlpClassCounts[cls]++
				ckey := cls + "\x00" + e.Domain
				cell, ok := dlpCells[ckey]
				if !ok {
					cell = &dlpCellAgg{}
					dlpCells[ckey] = cell
				}
				cell.count++
				if dlpActionRank(e.DLPAction) > dlpActionRank(cell.action) {
					cell.action = e.DLPAction
				}
			}
		}
	}

	resp.Totals.UniqueDomains = len(domains)
	resp.Totals.UniqueEndpoints = len(endpoints)
	resp.Totals.Writes = len(writeMap)

	// New domains today / new denials in last 24h.
	for _, d := range domains {
		if d.firstSeen.After(dayAgo) {
			resp.Totals.NewDomainsToday++
			if d.firstIsDen {
				resp.Totals.NewDenials++
			}
		}
	}

	// Status timeline. For a finite range, bucket across the fixed [cutoff, now]
	// window so the x-axis spans the whole selection; otherwise bucket across
	// the events' own min..max span.
	if finite {
		resp.Timeline = timelineBucketsWindow(events, cutoff, now)
	} else {
		resp.Timeline = timelineBuckets(events)
	}

	// Methods sorted by count desc, then name.
	for m, c := range methodCounts {
		resp.Methods = append(resp.Methods, methodCount{Method: m, Count: c})
	}
	sort.Slice(resp.Methods, func(i, j int) bool {
		if resp.Methods[i].Count != resp.Methods[j].Count {
			return resp.Methods[i].Count > resp.Methods[j].Count
		}
		return resp.Methods[i].Method < resp.Methods[j].Method
	})

	// Protocols sorted by count desc, then name.
	for p, c := range protocolCounts {
		resp.Protocols = append(resp.Protocols, protocolCount{Protocol: p, Count: c})
	}
	sort.Slice(resp.Protocols, func(i, j int) bool {
		if resp.Protocols[i].Count != resp.Protocols[j].Count {
			return resp.Protocols[i].Count > resp.Protocols[j].Count
		}
		return resp.Protocols[i].Protocol < resp.Protocols[j].Protocol
	})

	// Top domains (top 12 by count).
	allDomains := make([]topDomain, 0, len(domains))
	for name, d := range domains {
		allDomains = append(allDomains, topDomain{
			Domain:    name,
			Count:     d.count,
			Endpoints: len(d.endpoints),
			Allowed:   d.allowed,
			Denied:    d.denied,
			LastSeen:  d.lastSeen.Format(time.RFC3339),
		})
	}
	sort.Slice(allDomains, func(i, j int) bool {
		if allDomains[i].Count != allDomains[j].Count {
			return allDomains[i].Count > allDomains[j].Count
		}
		return allDomains[i].Domain < allDomains[j].Domain
	})
	if len(allDomains) > 12 {
		allDomains = allDomains[:12]
	}
	resp.TopDomains = allDomains

	// Top endpoints (top 12 by count).
	allEndpoints := make([]topEndpoint, 0, len(endpoints))
	for _, ep := range endpoints {
		allEndpoints = append(allEndpoints, topEndpoint{
			Method:     ep.method,
			URL:        ep.url,
			Domain:     ep.domain,
			Count:      ep.count,
			LastStatus: ep.lastStatus,
			LastSeen:   ep.lastSeen.Format(time.RFC3339),
		})
	}
	sort.Slice(allEndpoints, func(i, j int) bool {
		if allEndpoints[i].Count != allEndpoints[j].Count {
			return allEndpoints[i].Count > allEndpoints[j].Count
		}
		if allEndpoints[i].URL != allEndpoints[j].URL {
			return allEndpoints[i].URL < allEndpoints[j].URL
		}
		return allEndpoints[i].Method < allEndpoints[j].Method
	})
	if len(allEndpoints) > 12 {
		allEndpoints = allEndpoints[:12]
	}
	resp.TopEndpoints = allEndpoints

	// Blocked groups sorted by count desc, then domain.
	for name, b := range blocked {
		resp.Blocked = append(resp.Blocked, blockedGroup{
			Domain:    name,
			Count:     b.count,
			FirstSeen: b.firstSeen.Format(time.RFC3339),
			LastSeen:  b.lastSeen.Format(time.RFC3339),
		})
	}
	sort.Slice(resp.Blocked, func(i, j int) bool {
		if resp.Blocked[i].Count != resp.Blocked[j].Count {
			return resp.Blocked[i].Count > resp.Blocked[j].Count
		}
		return resp.Blocked[i].Domain < resp.Blocked[j].Domain
	})

	// Secrets grouped by ref, each with distinct destination domains (sorted).
	for ref, sa := range secretMap {
		doms := make([]string, 0, len(sa.domains))
		for d := range sa.domains {
			doms = append(doms, d)
		}
		sort.Strings(doms)
		resp.Secrets = append(resp.Secrets, secretUsage{Ref: ref, Count: sa.count, Domains: doms})
	}
	sort.Slice(resp.Secrets, func(i, j int) bool {
		if resp.Secrets[i].Count != resp.Secrets[j].Count {
			return resp.Secrets[i].Count > resp.Secrets[j].Count
		}
		return resp.Secrets[i].Ref < resp.Secrets[j].Ref
	})

	// Judge log: most-recent first, capped at 20. events arrive newest-first
	// from GetEvents, but we sort defensively to guarantee ordering.
	sort.SliceStable(judges, func(i, j int) bool {
		return judges[i].Time > judges[j].Time
	})
	if len(judges) > 20 {
		judges = judges[:20]
	}
	if judges != nil {
		resp.Judge = judges
	}

	// Writes (top 12 by count).
	allWrites := make([]writeEntry, 0, len(writeMap))
	for _, wa := range writeMap {
		allWrites = append(allWrites, writeEntry{
			Method:     wa.method,
			Domain:     wa.domain,
			URL:        wa.url,
			Count:      wa.count,
			LastStatus: wa.lastStatus,
		})
	}
	sort.Slice(allWrites, func(i, j int) bool {
		if allWrites[i].Count != allWrites[j].Count {
			return allWrites[i].Count > allWrites[j].Count
		}
		if allWrites[i].URL != allWrites[j].URL {
			return allWrites[i].URL < allWrites[j].URL
		}
		return allWrites[i].Method < allWrites[j].Method
	})
	if len(allWrites) > 12 {
		allWrites = allWrites[:12]
	}
	resp.Writes = allWrites

	// Estimated cost by provider, sorted by spend desc then name.
	for _, pc := range providerCosts {
		resp.Cost.ByProvider = append(resp.Cost.ByProvider, *pc)
	}
	sort.Slice(resp.Cost.ByProvider, func(i, j int) bool {
		if resp.Cost.ByProvider[i].CostUSD != resp.Cost.ByProvider[j].CostUSD {
			return resp.Cost.ByProvider[i].CostUSD > resp.Cost.ByProvider[j].CostUSD
		}
		return resp.Cost.ByProvider[i].Provider < resp.Cost.ByProvider[j].Provider
	})

	// Compliance control IDs, sorted by count desc then ID.
	for id, c := range complianceCounts {
		resp.Compliance = append(resp.Compliance, complianceTag{ControlID: id, Count: c})
	}
	sort.Slice(resp.Compliance, func(i, j int) bool {
		if resp.Compliance[i].Count != resp.Compliance[j].Count {
			return resp.Compliance[i].Count > resp.Compliance[j].Count
		}
		return resp.Compliance[i].ControlID < resp.Compliance[j].ControlID
	})

	// DLP by-class, sorted by count desc then class name; Detections is the sum.
	for cls, c := range dlpClassCounts {
		resp.DLP.ByClass = append(resp.DLP.ByClass, dlpClassCount{Class: cls, Count: c})
		resp.DLP.Detections += c
	}
	sort.Slice(resp.DLP.ByClass, func(i, j int) bool {
		if resp.DLP.ByClass[i].Count != resp.DLP.ByClass[j].Count {
			return resp.DLP.ByClass[i].Count > resp.DLP.ByClass[j].Count
		}
		return resp.DLP.ByClass[i].Class < resp.DLP.ByClass[j].Class
	})

	// DLP destination columns: rank every destination by DLP-event volume, keep
	// the top-N, and surface the overflow count (no silent drop).
	type destVol struct {
		dest string
		vol  int
	}
	allDests := make([]destVol, 0, len(dlpDestVolume))
	for d, v := range dlpDestVolume {
		allDests = append(allDests, destVol{dest: d, vol: v})
	}
	sort.Slice(allDests, func(i, j int) bool {
		if allDests[i].vol != allDests[j].vol {
			return allDests[i].vol > allDests[j].vol
		}
		return allDests[i].dest < allDests[j].dest
	})
	if len(allDests) > dlpMaxDestinations {
		resp.DLP.MoreDests = len(allDests) - dlpMaxDestinations
		allDests = allDests[:dlpMaxDestinations]
	}
	keptDests := make(map[string]struct{}, len(allDests))
	for _, dv := range allDests {
		resp.DLP.Destinations = append(resp.DLP.Destinations, dv.dest)
		keptDests[dv.dest] = struct{}{}
	}

	// DLP matrix cells — only for kept (in-cap) destinations. Sorted by class then
	// destination for a stable, testable payload.
	for ckey, cell := range dlpCells {
		sep := strings.IndexByte(ckey, 0)
		cls, dest := ckey[:sep], ckey[sep+1:]
		if _, ok := keptDests[dest]; !ok {
			continue
		}
		resp.DLP.Matrix = append(resp.DLP.Matrix, dlpMatrixCell{
			Class:       cls,
			Destination: dest,
			Action:      cell.action,
			Count:       cell.count,
		})
	}
	sort.Slice(resp.DLP.Matrix, func(i, j int) bool {
		if resp.DLP.Matrix[i].Class != resp.DLP.Matrix[j].Class {
			return resp.DLP.Matrix[i].Class < resp.DLP.Matrix[j].Class
		}
		return resp.DLP.Matrix[i].Destination < resp.DLP.Matrix[j].Destination
	})

	return marshalJSONLine(resp)
}

// --- MCP view types ---

// mcpFieldView is one observed field path in a tool's request or response
// schema: its structural types, how many times it was seen, and the sensitivity
// classes it has ever carried. Value-free — paths and class tags only.
type mcpFieldView struct {
	Types       []string       `json:"types"`
	SeenCount   int            `json:"seenCount"`
	Sensitivity []string       `json:"sensitivity"`
	Detectors   []detectorView `json:"detectors,omitempty"`
}

// detectorView is one specific detector that fired at a field path: the pattern
// (e.g. "github_token"), its category + severity, and an optional MASKED evidence
// sample (never the raw value).
type detectorView struct {
	Category string `json:"category"`
	Pattern  string `json:"pattern"`
	Severity string `json:"severity"`
	Evidence string `json:"evidence,omitempty"`
}

// mcpToolView is one tool's combined row: identity from the inventory, call
// counts from mcp-tagged events, and the observed request/response schema with
// per-field sensitivity from the SchemaProfiler.
type mcpToolView struct {
	Tool           string                  `json:"tool"`
	Server         string                  `json:"server"` // MCP server domain(s) the tool was called on
	Present        bool                    `json:"present"`
	HasDescription bool                    `json:"hasDescription"`
	SchemaHash     string                  `json:"schemaHash"`
	FirstSeen      string                  `json:"firstSeen"`
	LastSeen       string                  `json:"lastSeen"`
	Calls          int                     `json:"calls"`
	Allowed        int                     `json:"allowed"`
	Denied         int                     `json:"denied"`
	Sensitive      []string                `json:"sensitive"`
	Findings       []string                `json:"findings"`
	RequestSchema  map[string]mcpFieldView `json:"requestSchema"`
	ResponseSchema map[string]mcpFieldView `json:"responseSchema"`
}

// mcpResponse is the payload for /dashboard/api/mcp.
type mcpResponse struct {
	Enabled bool          `json:"enabled"`
	Tools   []mcpToolView `json:"tools"`
}

// mcpAgg accumulates one tool's call counts and findings from mcp-tagged events.
type mcpAgg struct {
	calls     int
	allowed   int
	denied    int
	firstSeen time.Time
	lastSeen  time.Time
	findings  map[string]struct{}
	servers   map[string]struct{} // MCP server domain(s) this tool was seen on
}

// handleMCP serves GET /dashboard/api/mcp: a per-tool view joining call counts
// (from mcp-tagged events), the gateway tool inventory, and the observed
// request/response schema with per-field sensitivity. It is metadata-only —
// every source is value-free, so nothing here can leak a tool argument or
// result. When no MCP provider is attached the schema/inventory sources are
// empty, but event-derived counts (if any) are still reported.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// The request inputs to the MCP payload are the ?proxy= selector and the
	// optional ?user= filter, so together they are the whole cache key (NUL-
	// separated, as in handleAnalytics; userParam rejects NUL so no tuple can
	// alias). A different worker or user is a different key and can never be
	// served another's data, and the unfiltered view is its own key. Like
	// handleAnalytics this is one of the two heavy, unbounded, 5s-auto-refreshed
	// endpoints, so a matching TTL collapses the refresh burst to one pass.
	q := r.URL.Query()
	user, ok := userParam(q)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid user parameter")
		return
	}
	proxyID := q.Get("proxy")
	key := proxyID + "\x00" + user
	body, err := s.mcpCache.getOrCompute(key, s.now(), analyticsCacheTTL, func() ([]byte, error) {
		return s.computeMCP(proxyID, user)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONBytes(w, body)
}

// computeMCP builds the per-tool MCP view for the given proxy selector and
// user filter and returns it serialized. It is the cache-miss path for
// handleMCP: with an empty user, byte-for-byte the payload the dashboard has
// always returned for a given ?proxy= value.
//
// A user filter narrows the event-derived data (calls, allowed/denied, first
// and last seen, findings, servers seen); first/last seen come only from the
// filtered events because the inventory's timestamps are fleet-wide. The
// gateway inventory and the observed schema are per tool, not per user, so they
// are never filtered; instead they only enrich tools the user actually called. Tools that appear solely in the
// inventory or schema (the user never called them) are omitted, so the view
// reads as "the tools this user used", with the same tool-level metadata.
func (s *Server) computeMCP(proxyID, user string) ([]byte, error) {
	// Inventory + observed schema source: a worker's own gateway, or — on the
	// control plane — the per-worker fleet store selected by ?proxy=.
	var (
		inv     []gateway.InventoryItem
		schema  map[string]mcp.ToolProfileView
		enabled bool
	)
	switch {
	case s.mcpFleet != nil:
		inv, schema = s.mcpFleet(proxyID)
		enabled = true
	case s.mcp != nil:
		inv, schema = s.mcp.Inventory(), s.mcp.SchemaSnapshot()
		enabled = true
	}

	// Counts + findings from mcp-tagged events, aggregated in-Go by tool. On the
	// control plane the proxy filter scopes counts to the selected worker.
	events, err := s.data.GetEvents(analytics.EventFilter{Protocol: "mcp", ProxyID: proxyID, User: user, Limit: 0})
	if err != nil {
		return nil, err
	}
	aggs := make(map[string]*mcpAgg)
	for _, e := range events {
		if e.Tool == "" {
			continue
		}
		a, ok := aggs[e.Tool]
		if !ok {
			a = &mcpAgg{findings: map[string]struct{}{}, servers: map[string]struct{}{}}
			aggs[e.Tool] = a
		}
		if e.Domain != "" {
			a.servers[e.Domain] = struct{}{}
		}
		a.calls++
		switch e.Decision {
		case "allow":
			a.allowed++
		case "deny":
			a.denied++
		}
		if a.firstSeen.IsZero() || e.Timestamp.Before(a.firstSeen) {
			a.firstSeen = e.Timestamp
		}
		if e.Timestamp.After(a.lastSeen) {
			a.lastSeen = e.Timestamp
		}
		if e.Reason != "" {
			a.findings[e.Reason] = struct{}{}
		}
	}

	// Build the per-tool rows, keyed by tool name across all three sources.
	rows := make(map[string]*mcpToolView)
	row := func(tool string) *mcpToolView {
		v, ok := rows[tool]
		if !ok {
			v = &mcpToolView{
				Tool:           tool,
				Sensitive:      []string{},
				Findings:       []string{},
				RequestSchema:  map[string]mcpFieldView{},
				ResponseSchema: map[string]mcpFieldView{},
			}
			rows[tool] = v
		}
		return v
	}

	// Inventory (present-but-uncalled tools appear here with 0 calls).
	for _, it := range inv {
		if _, called := aggs[it.Name]; user != "" && !called {
			continue // not per-user data: only enrich tools this user called
		}
		v := row(it.Name)
		v.Present = true
		v.HasDescription = it.HasDescription
		v.SchemaHash = it.InputSchemaHash
		if it.Server != "" {
			v.Server = it.Server // the MCP server that declared this tool
		}
		// The inventory's first/last seen are refreshed fleet-wide on every
		// tools/list, so under a user filter they would leak fleet timing into a
		// per-user field: there they come from the filtered events only.
		if user == "" {
			if !it.FirstSeen.IsZero() {
				v.FirstSeen = it.FirstSeen.Format(time.RFC3339)
			}
			if !it.LastSeen.IsZero() {
				v.LastSeen = it.LastSeen.Format(time.RFC3339)
			}
		}
	}

	// Counts + findings.
	for tool, a := range aggs {
		v := row(tool)
		v.Calls = a.calls
		v.Allowed = a.allowed
		v.Denied = a.denied
		if user != "" && !a.firstSeen.IsZero() {
			v.FirstSeen = a.firstSeen.Format(time.RFC3339)
		}
		if !a.lastSeen.IsZero() {
			ls := a.lastSeen.Format(time.RFC3339)
			// Prefer the most recent of inventory vs event last-seen.
			if v.LastSeen == "" || ls > v.LastSeen {
				v.LastSeen = ls
			}
		}
		findings := make([]string, 0, len(a.findings))
		for f := range a.findings {
			findings = append(findings, f)
		}
		sort.Strings(findings)
		v.Findings = findings

		// Fall back to the server(s) seen on this tool's events when the gateway
		// inventory didn't supply one (e.g. a tools/call with no prior tools/list).
		if v.Server == "" {
			servers := make([]string, 0, len(a.servers))
			for s := range a.servers {
				servers = append(servers, s)
			}
			sort.Strings(servers)
			v.Server = strings.Join(servers, ", ")
		}
	}

	// Observed schema + per-field sensitivity. Keys are "tool\x00direction".
	for key, prof := range schema {
		tool, dir, ok := splitProfileKey(key)
		if !ok {
			continue
		}
		if _, called := aggs[tool]; user != "" && !called {
			continue
		}
		v := row(tool)
		dst := v.RequestSchema
		if dir == string(mcp.DirResponse) {
			dst = v.ResponseSchema
		}
		sensitive := map[string]struct{}{}
		for path, fp := range prof.Fields {
			var dets []detectorView
			for _, d := range fp.Detectors {
				dets = append(dets, detectorView{
					Category: d.Category, Pattern: d.Pattern, Severity: d.Severity, Evidence: d.Evidence,
				})
			}
			dst[path] = mcpFieldView{
				Types:       fp.Types,
				SeenCount:   fp.SeenCount,
				Sensitivity: fp.Sensitivity,
				Detectors:   dets,
			}
			for _, c := range fp.Sensitivity {
				sensitive[c] = struct{}{}
			}
		}
		// Union the tool-level sensitive classes across request + response.
		merged := map[string]struct{}{}
		for _, c := range v.Sensitive {
			merged[c] = struct{}{}
		}
		for c := range sensitive {
			merged[c] = struct{}{}
		}
		classes := make([]string, 0, len(merged))
		for c := range merged {
			classes = append(classes, c)
		}
		sort.Strings(classes)
		v.Sensitive = classes
	}

	tools := make([]mcpToolView, 0, len(rows))
	for _, v := range rows {
		tools = append(tools, *v)
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Tool < tools[j].Tool })

	return marshalJSONLine(mcpResponse{
		Enabled: enabled,
		Tools:   tools,
	})
}

// splitProfileKey splits a SchemaSnapshot key of the form "tool\x00direction"
// into its parts. It returns ok=false for a malformed key.
func splitProfileKey(key string) (tool, direction string, ok bool) {
	i := strings.IndexByte(key, '\x00')
	if i < 0 {
		return "", "", false
	}
	return key[:i], key[i+1:], true
}

// handleIndex serves the embedded HTML dashboard page.
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

// Ensure embed import is used.
var _ embed.FS
