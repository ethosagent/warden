package worker

import (
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/audit"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/mcp"
	"github.com/ethosagent/warden/internal/mcp/gateway"
	"github.com/ethosagent/warden/internal/observability"
	"github.com/ethosagent/warden/internal/proxy"
	"github.com/ethosagent/warden/internal/scan"
	"github.com/ethosagent/warden/internal/secrets"
)

// SettingsApplier is the named hot-reload seam: it rebuilds + atomically swaps the
// proxy's MCP gateway, inline judge, DLP scanner, log level, compliance tagging
// layer, and secret cache TTL from the control-plane-distributed settings. It runs
// only for MANAGED workers, so a local-only worker's seeded gateway/judge/DLP
// scanner are never touched.
//
// It replaces the anonymous `applySettings` closure that previously lived in
// cmd/proxy: the captured locals become fields set at construction, and Apply
// holds the exact same rebuild+swap logic (unchanged behavior).
type SettingsApplier struct {
	// cp supplies the currently-distributed behavioral settings.
	cp ControlPlaneClient

	// Data-plane target and its live-rebuild inputs. mcpScanner, mcpStore, and
	// agentID are LOCAL — never distributed — and are reused on every gateway/judge
	// rebuild. mcpStore is the gateway-owned MCP persistence store, sharing the
	// analytics events store's single SQLite handle (see worker assembly).
	p          *proxy.Proxy
	mcpScanner scan.Scanner
	mcpStore   *gateway.SQLiteStore
	agentID    string
	logger     *slog.Logger
	logCtrl    *observability.LogControl
	// identity owns the user-token verifier and this agent's identity mode. Nil
	// leaves identity untouched (tests that build an applier without one).
	identity *identityWiring
	// serial is the lock every evaluator apply goes through. The Warden token
	// snapshot is installed under it; nil (tests that build an applier without
	// one) installs without a lock.
	serial *serialEvaluator

	// Compliance tagging is rebuilt around this stable base signed store using the
	// reusable mapper, so a toggle never disturbs the signing layer or base store.
	signedStore      analytics.AnalyticsStore
	complianceMapper *audit.Mapper

	// Secret cache rebuild inputs (fetcher + placeholders are LOCAL).
	secretFetcher secrets.Fetcher
	placeholders  []string
	// secretsUnavailable is set for a worker booted from the bundle cache with
	// no AWS credentials: a TTL rebuild then builds another unhealthy cache, so
	// secret resolution keeps failing closed until a restart.
	secretsUnavailable bool

	// pol is the worker's LOCAL boot policy (observability fallback + judge agents
	// come from settings, but the pending-restart comparison uses local fallback).
	pol config.Policy
	// obsCfg is the observability config OTel actually booted from, compared against
	// the distributed one so a change is surfaced once as a pending-restart log.
	obsCfg config.ObservabilityConfig

	// Live-state trackers. mcpMu guards liveMCPGW against the shutdown defer; the
	// others are touched only from the single apply goroutine.
	mcpMu     *sync.Mutex
	liveMCPGW **gateway.Gateway
	// mcpClosed is set (under mcpMu) by the shutdown defer once it has taken the
	// final liveMCPGW. An Apply still in flight past that point must not install
	// a new gateway: nothing would ever Close it and its flusher would leak.
	mcpClosed      *bool
	liveCompliance bool
	liveCacheTTL   time.Duration
}

// Apply rebuilds + atomically swaps the proxy's MCP gateway AND its inline judge
// (plus log level, compliance tagging, and secret cache TTL) from the
// control-plane-distributed settings. It is the long-poll onApply callback.
func (a *SettingsApplier) Apply() { a.apply(false) }

// ApplyBoot applies the settings of the boot pull before the proxy serves, so
// a restarted worker never serves under its local config while the control
// plane distributes another (the first long-poll answers 304: the boot pull
// already set the ETag). It differs from Apply in one way: a block the control
// plane does not distribute (judge, DLP, compliance) leaves the local boot
// config of that block in place instead of turning it off. Identity and agents
// go together, at boot and on every changed poll: when the CP distributes no
// identity block and no identity mode for this worker's agent, the worker keeps (or returns
// to) its local identity and agents; otherwise the CP's block and agents are
// applied (which may replace a stricter local per-agent mode: that is the CP's
// intent). The first changed long-poll then applies the full Apply
// semantics for the other blocks. The MCP gateway is skipped: Run builds the boot gateway from the distributed
// block already, and rebuilding it here would orphan the handle the dashboard
// and the MCP snapshot push hold.
func (a *SettingsApplier) ApplyBoot() { a.apply(true) }

func (a *SettingsApplier) apply(boot bool) {
	settings := a.cp.Settings()
	if boot && settings == nil {
		// Nothing distributed: the local config stands. The token keys come
		// from the bundle, not the settings, and were installed at boot.
		return
	}
	if !boot {
		a.applyMCP(settings)
	}
	a.applyRest(settings, boot)
}

// applyMCP rebuilds and swaps the MCP gateway from settings.
func (a *SettingsApplier) applyMCP(settings *config.SettingsWire) {

	// --- MCP gateway swap ---
	// newGW is the concrete gateway (or nil) used for lifecycle (Close via
	// liveMCPGW). swapGW is the interface value handed to the proxy: it MUST
	// stay an untyped-nil proxy.MCPGateway when disabled — assigning a
	// typed-nil *gateway.Gateway would make the proxy's mcpGateway() return a
	// non-nil interface wrapping a nil pointer and panic on the hot path.
	var newGW *gateway.Gateway
	var swapGW proxy.MCPGateway
	if settings != nil && settings.MCP != nil && settings.MCP.Enabled {
		// Fail closed on an unknown chain pattern: keep the live gateway rather
		// than build one with a different detector set than the operator chose.
		var names []string
		if settings.MCP.Chain != nil {
			names = settings.MCP.Chain.Patterns
		}
		if _, err := mcp.SelectChainPatterns(names); err != nil {
			a.logger.Error("control-plane MCP settings rejected; MCP gateway left as is", "error", err)
			return
		}
		newGW = gateway.New(config.MCPConfigFromSettings(settings.MCP), a.mcpScanner, a.logger,
			gateway.WithStore(a.mcpStore), gateway.WithAgentID(a.agentID))
		swapGW = newGW
	}
	a.mcpMu.Lock()
	if a.mcpClosed != nil && *a.mcpClosed {
		// Shutdown already took the live gateway; installing newGW would orphan it.
		a.mcpMu.Unlock()
		if newGW != nil {
			_ = newGW.Close()
		}
		a.logger.Debug("control-plane settings arrived during shutdown; MCP gateway left as is")
		return
	}
	a.p.SetMCPGateway(swapGW)
	old := *a.liveMCPGW
	*a.liveMCPGW = newGW
	a.mcpMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	switch {
	case newGW != nil:
		a.logger.Info("MCP gateway swapped from control-plane settings", "mode", settings.MCP.Mode)
	case old != nil:
		a.logger.Info("MCP gateway disabled by control-plane settings")
	default:
		a.logger.Debug("control-plane settings applied; MCP remains disabled")
	}
}

// applyRest applies every block but the MCP gateway. With boot set, a block
// absent from settings keeps the local boot config; identity and agents are
// chosen together by the identity block, on boot and changed polls alike (see
// ApplyBoot).
func (a *SettingsApplier) applyRest(settings *config.SettingsWire, boot bool) {
	// --- Judge swap ---
	// The API key is resolved LOCALLY inside buildJudgeFrom (the distributed
	// settings carry only the env NAME). agentID is the worker's LOCAL
	// identity and stays fixed across rebuilds.
	switch {
	case boot && settings.Judge == nil:
		// Not distributed: the local judge stands until a changed long-poll.
	case settings != nil && settings.Judge != nil && settings.Judge.Enabled:
		// Reconstruct the named-provider registry from the wire-delivered settings
		// (LLMProvidersFromSettings — the live consumer M1 deferred) and rebuild the
		// client map from THIS worker's OWN env, so a managed worker resolves the
		// judge's named client against its local credentials. Per-name build errors
		// are logged (metadata only, never a key) and the provider is simply absent.
		clients, errs := BuildLLMClients(config.LLMProvidersFromSettings(settings.LLMProviders))
		logLLMClientErrs(a.logger, errs)
		newJudge, jErr := buildJudgeFrom(
			config.JudgeConfigFromSettings(settings.Judge),
			config.AgentsFromSettings(settings.Agents),
			a.agentID,
			clients,
		)
		if jErr != nil {
			// Fail-safe: the judge is advisory (NoMatch default-denies without
			// it), not default-deny. A transient build error (e.g. bad client
			// config, momentarily-unset key) must NOT nil out a working judge,
			// so leave the current judge in place and retry on the next apply.
			a.logger.Warn("judge rebuild from control-plane settings failed; keeping current judge", "error", jErr)
		} else {
			a.p.SetJudge(newJudge)
			a.logger.Info("inline judge swapped from control-plane settings", "model", settings.Judge.Model)
		}
	default:
		// No judge distributed (or explicitly disabled): disable it.
		a.p.SetJudge(nil)
		a.logger.Debug("control-plane settings applied; judge disabled")
	}

	// --- DLP scanner swap ---
	// Rebuild the outbound request-body DLP scanner from the distributed settings
	// and atomic-swap it in. Like the judge, the DLP scanner holds no lifecycle
	// resource (nothing to Close), so a swap needs no old-handle cleanup: a nil
	// scanner disables the stage (byte-identical to a worker that never configured
	// DLP). Build only when the distributed DLP block resolves to an ACTIVE mode
	// (monitor/enforce); an absent block, mode off, or an inactive config all leave
	// DLP disabled. phonePII is a LOCAL wiring knob and stays false here (never
	// distributed); evidence=true captures the SAFE MASKED sample only ("••••<last4>
	// (len N)", never the raw match), matching the boot wiring in Run.
	if !boot || settings.DLP != nil {
		var newDLP *proxy.DLPScanner
		if settings != nil && settings.DLP != nil {
			if dcfg := config.DLPConfigFromSettings(settings.DLP); dcfg.Active() {
				newDLP = proxy.NewDLPScanner(dcfg, false, true)
			}
		}
		a.p.SetDLP(newDLP)
		if newDLP != nil {
			a.logger.Info("DLP scanner swapped from control-plane settings", "mode", settings.DLP.Mode)
		} else {
			a.logger.Debug("control-plane settings applied; DLP remains disabled")
		}
	}

	// --- Logging level (live) + format (restart-only) ---
	// Level rides a *slog.LevelVar so changing it does NOT swap the
	// widely-captured logger instance. Format is the handler TYPE, baked in
	// at construction; with the logger captured everywhere a live handler
	// swap is unsafe, so a format change is applied on the NEXT RESTART only.
	if settings != nil && settings.Logging != nil {
		if settings.Logging.Level != "" {
			a.logCtrl.SetLevel(settings.Logging.Level)
			a.logger.Debug("logging level applied from control-plane settings", "level", settings.Logging.Level)
		}
		if f := settings.Logging.Format; f != "" && !strings.EqualFold(strings.TrimSpace(f), a.logCtrl.Format()) {
			a.logger.Info("logging format change pending restart",
				"requested", f, "running", a.logCtrl.Format())
		}
	}

	// --- Secret cache TTL (live) ---
	// Rebuild the cache with the new TTL and atomic-swap it in. Rebuilding
	// drops cached entries (they re-fetch on next use — acceptable). Only
	// rebuild when the distributed TTL actually differs from the running one.
	if settings != nil && settings.CacheTTLSeconds != nil {
		newTTL := time.Duration(*settings.CacheTTLSeconds) * time.Second
		if newTTL != a.liveCacheTTL {
			var newCache *secrets.Cache
			var cErr error
			if a.secretsUnavailable {
				// No credentials: stay unhealthy, never a prefetch that would
				// look healthy over a fetcher that fails every lookup.
				newCache = secrets.NewUnhealthyCache(a.secretFetcher, newTTL, a.placeholders)
			} else {
				newCache, cErr = secrets.NewCache(a.secretFetcher, newTTL, a.placeholders)
			}
			if cErr != nil {
				// Fail-safe: a rebuild error (e.g. an env var transiently unset
				// at prefetch) must NOT drop a working provider. Keep the current
				// cache and retry on the next apply.
				a.logger.Warn("secret cache rebuild from control-plane settings failed; keeping current cache", "error", cErr)
			} else {
				newCache.SetReservedKeyLog(secrets.NewReservedKeyLog(a.logger, nil))
				a.p.SetSecrets(newCache)
				a.liveCacheTTL = newTTL
				a.logger.Info("secret cache TTL applied from control-plane settings", "ttlSeconds", *settings.CacheTTLSeconds)
			}
		}
	}

	// --- Compliance tagging (live) ---
	// A clean live toggle is safe here: the dashboard and central forwarding
	// hold the BASE store directly, never this wrapped chain, so rebuilding
	// ONLY the tagging layer around the shared signedStore and swapping the
	// proxy's analytics pointer leaves those consumers untouched. Only swap
	// when the desired state actually changes.
	// The wire carries the block only when enabled, so at boot an absent block
	// keeps the local toggle.
	wantCompliance := settings != nil && settings.Compliance != nil && settings.Compliance.Enabled
	if boot && settings.Compliance == nil {
		wantCompliance = a.liveCompliance
	}
	if wantCompliance != a.liveCompliance {
		if wantCompliance {
			a.p.SetAnalytics(audit.NewTaggingStore(a.signedStore, a.complianceMapper))
			a.logger.Info("compliance tagging enabled by control-plane settings")
		} else {
			a.p.SetAnalytics(a.signedStore)
			a.logger.Info("compliance tagging disabled by control-plane settings")
		}
		a.liveCompliance = wantCompliance
	}

	// --- Identity verifier + mode (live) ---
	// The wiring rebuilds the verifier only when an issuer, internalIssuerURL,
	// audience, JWKS, azp, groupsClaim, skew or TTL input moved; a mode-only change swaps the mode. A rebuild
	// failure or an unknown mode keeps the previous config.
	// Identity and agents go together, at boot and on every changed poll. The
	// control plane manages identity when it distributes an identity block or
	// a per-agent identity mode for this worker's agent (a require-only agents
	// entry needs no issuer): then the CP's block and agents are applied, so a CP-set mode is
	// never dropped. Only when it distributes neither does the worker serve its
	// LOCAL boot identity block and agents (a.pol): a dashboard policy save
	// never turns a locally configured identity off, and a CP that stops
	// distributing identity returns the worker to its local config instead of
	// leaving the last distributed one in place.
	if settings != nil && a.identity != nil {
		if cpManagesIdentity(settings, a.agentID) {
			a.identity.apply(config.IdentityFromSettings(settings.Identity), config.AgentsFromSettings(settings.Agents))
		} else {
			a.identity.apply(a.pol.Identity, a.pol.Agents)
		}
	}

	// --- Warden token keys (live) ---
	// The verified bundle's token JWKS, issuer and registered agents become the
	// Warden verifier's snapshot, read in one atomic call on this goroutine and
	// installed under the apply lock with the policy that came with them. The
	// keys come from nothing else.
	if a.identity != nil {
		a.bindTokens()
	}

	// --- Observability (apply-on-RESTART, NOT live) ---
	// OTel meter/exporter providers init ONCE at boot and cannot be safely
	// hot-swapped, so a distributed observability change is NOT applied live.
	// Surface it as an operator signal: the new config takes effect on the
	// next (re)start, when the worker re-pulls settings and boots OTel from
	// resolveObservability. Compared against the boot config so the line logs
	// once per distinct change, not on every poll.
	if settings != nil {
		wantObs := resolveObservability(settings, a.pol)
		if !observabilityConfigsEqual(wantObs, a.obsCfg) {
			a.logger.Info("observability change pending restart",
				"runningEnabled", a.obsCfg.Enabled, "requestedEnabled", wantObs.Enabled,
				"runningOTLPEndpoint", a.obsCfg.OTLPEndpoint, "requestedOTLPEndpoint", wantObs.OTLPEndpoint)
		}
	}
}

// cpManagesIdentity reports whether the settings carry identity config for
// this worker: an identity block, or an agents entry for THIS worker's agent id
// with its own identity mode. A worker serves exactly one agent id (the one
// identityWiring resolves its mode with), so no other id is considered: a mode
// the control plane sets for another agent must not discard this worker's local
// identity config (EffectiveIdentityMode would resolve an unlisted agent to off).
func cpManagesIdentity(s *config.SettingsWire, agentID string) bool {
	if s.Identity != nil {
		return true
	}
	for _, ag := range s.Agents {
		if ag.ID == agentID && ag.Identity != "" {
			return true
		}
	}
	return false
}

// bindTokens installs the Warden verifier snapshot from the verified bundle
// under the serial evaluator's lock.
func (a *SettingsApplier) bindTokens() {
	if a.serial == nil {
		a.identity.applyBinding(a.cp)
		return
	}
	a.serial.locked(func() { a.identity.applyBinding(a.cp) })
}
