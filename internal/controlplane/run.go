package controlplane

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	_ "github.com/ethosagent/warden/internal/integration/webhook" // register the webhook sink

	"github.com/ethosagent/warden/internal/adminaudit"
	"github.com/ethosagent/warden/internal/agentreg"
	agentregsqlite "github.com/ethosagent/warden/internal/agentreg/adapters/sqlite"
	"github.com/ethosagent/warden/internal/alertpipeline"
	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/apikeys"
	"github.com/ethosagent/warden/internal/auditlog"
	"github.com/ethosagent/warden/internal/clock"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/cpstate"
	"github.com/ethosagent/warden/internal/dashboard"
	"github.com/ethosagent/warden/internal/detect"
	"github.com/ethosagent/warden/internal/integration"
	"github.com/ethosagent/warden/internal/keys"
	"github.com/ethosagent/warden/internal/oauthbroker"
	oauthexchange "github.com/ethosagent/warden/internal/oauthbroker/adapters/exchange"
	oauthhttpclient "github.com/ethosagent/warden/internal/oauthbroker/adapters/httpclient"
	oauthbrokersqlite "github.com/ethosagent/warden/internal/oauthbroker/adapters/sqlite"
	"github.com/ethosagent/warden/internal/observability"
	"github.com/ethosagent/warden/internal/secrets"
)

// Params are the flag-derived inputs the control plane boots from. cmd/ fills
// them from parsed flags (rule C1: cmd/ holds only flag parsing and wiring);
// tests pass a Listener on port 0 to run a real control plane in-process.
type Params struct {
	// checkpointHooks is a test seam over the admin audit checkpoint loop.
	checkpointHooks checkpointLoopHooks
	// KeysReady, when set, is called with the key manager once Init has run, for
	// tests and the harness (keys.enabled only).
	KeysReady func(*keys.Manager)
	// APIKeysReady, when set, is called once the server is built with the
	// reader of warden_cp_apikey_auth_total by outcome, for tests and the
	// harness (console.apiKeys.enabled only).
	APIKeysReady func(counts func() map[string]int64)

	ConfigPath, ListenAddr string
	// TokenEnv is the deprecated --token-env, an alias of LegacyTokenEnv.
	TokenEnv                         string
	CACert, CAKey, TLSHost, StateDir string
	MaxEvents, RetentionDays         int
	AnalyticsProvider, AnalyticsDB   string
	AlertsDB                         string

	// LegacyTokenEnv names the env var holding the shared worker token
	// (--legacy-token-env). Unset (with TokenEnv) = no shared token. It feeds
	// worker authentication and, while AdminTokenEnv is unset, the dashboard
	// write guard.
	LegacyTokenEnv string
	// RequireWorkerTokens (--require-worker-tokens) is strict worker auth:
	// wwt_ tokens only. It needs StateDir and no legacy token, and TLS unless
	// AllowInsecureWorkerAuth is set; Run checks all three before listening.
	RequireWorkerTokens bool
	// RequireWorkerCerts (--require-worker-certs) is strict-certs worker auth:
	// worker certificates only. It needs workerCA.enabled, StateDir and TLS (the
	// insecure escape hatch does not apply), and no legacy token and no
	// RequireWorkerTokens; Run checks all of them before listening.
	RequireWorkerCerts bool
	// AllowInsecureWorkerAuth (--allow-insecure-worker-auth) lets strict mode
	// run without TLS (development; tokens then travel in clear text).
	AllowInsecureWorkerAuth bool

	// AdminTokenEnv names the env var holding the CP's own admin bearer
	// (--admin-token-env) for dashboard writes and /central/secrets. Empty =
	// unset: they fall back to the legacy token.
	AdminTokenEnv string

	// Listener, when set, replaces ListenAddr. Tests pass a loopback listener on
	// port 0. Run closes it on a boot error and, on the serving path, on
	// shutdown (via httpSrv.Shutdown, which closes listeners Serve registered).
	Listener net.Listener
	// OnReady is called once with the bound address, after the listener is bound
	// (injected, or bound by Run) but just before Serve starts accepting.
	// Probing during that gap is safe: the kernel queues connections in the
	// listener's accept backlog and Serve drains them the moment it starts, so
	// nothing is refused. Nil is allowed (production never sets it).
	OnReady func(addr string)
	// OnServer, when set, is called once with the built Server before it
	// serves: a test seam (the in-process harness reads counters through it).
	OnServer func(*Server)

	// Clock is the CP's time port (nil = clock.Real()). The console
	// query/generate rate limit ticks on it; the detection engine migrates in its
	// own phase (rule L3, #349).
	Clock clock.Clock

	// PolicyStore is --policy-store: "file" (or "", the default) serves the
	// YAML; "versioned" serves the head of the versioned policy store and
	// requires StateDir. Any other value is a startup error.
	PolicyStore string

	// Bundles is --bundles: "" (BundlesDefault, the default) is "require" when
	// StateDir, PolicyStore versioned and keys.enabled are all present and "off"
	// with a startup WARN when one is missing; "off" is the explicit, temporary
	// opt-out and leaves /policy exactly as it was; "offer" serves the signed
	// bundle envelope to workers that ask for it with the bundle Accept header
	// and the legacy policy to everyone else; "require" answers a request without that header with 406. Offer and
	// require need StateDir, PolicyStore versioned and keys.enabled; Run
	// refuses to start without them.
	Bundles string
	// BundleMaxAge is --bundle-max-age: how long a signed bundle is valid, and
	// four times the re-sign interval (0 = DefaultBundleMaxAge, minimum
	// MinBundleMaxAge).
	BundleMaxAge time.Duration
	// BundleSeqFloor is --bundle-seq-floor: with bundles on, a restore row is
	// appended to the publish log at this seq at startup when the log is below
	// it (0 = never).
	BundleSeqFloor int64

	// RequireConsoleAuth refuses to start when console.auth is none, so an
	// operator can make an open console a startup error
	// (--require-console-auth).
	RequireConsoleAuth bool

	// AdminAuditKeyFile is the admin audit signing key (--admin-audit-key-file;
	// empty = <state-dir>/cp-audit.key). The HMAC key sits beside it. Used only
	// when console.adminAudit.enabled is true.
	AdminAuditKeyFile string
	// AdminAuditNewSegment (--admin-audit-new-segment) is the key_id of a new
	// signing key to start a chain segment for; it must equal the loaded key's
	// key_id and is a no-op once the head is on that key.
	AdminAuditNewSegment string
	// AdminAuditCheckpointInterval is how often the admin audit chain head is
	// logged as an admin_audit.checkpoint line (0 = every 5 minutes). Tests
	// drive it with Clock.
	AdminAuditCheckpointInterval time.Duration

	// KeyStore, when set, replaces the configured private-key store (tests and
	// the harness inject a fake; nil = the keys.store backend: the file
	// backend, or AWS Secrets Manager with keys.store.backend: aws).
	// It is only used when keys.enabled is true.
	KeyStore keys.PrivateKeyStore

	// KeysAWSClient, when set, is the AWS Secrets Manager client the keys
	// store uses instead of one built from the environment or the instance
	// role (tests and the harness inject a fake). It is only read when
	// keys.enabled is true and keys.store.backend is aws, and KeyStore is nil.
	KeysAWSClient secrets.AWSSecretsClient

	// UserStoreAWSClient, when set, is the AWS Secrets Manager client
	// consent.store uses instead of one built from the CP environment or
	// instance role (tests and the harness inject a fake). It is only read when
	// consent is enabled with consent.store.backend aws.
	UserStoreAWSClient secrets.AWSSecretsClient

	// OAuthAllowPrivateCIDRs exempts CIDRs from the SSRF blocklist for the OAuth
	// broker's provider calls (the code exchange): a GitHub Enterprise Server on
	// a private network, or a loopback provider fake in the harness. It is a
	// test and lab seam with no flag or config key yet, empty in a normal
	// deployment, and the control plane logs a WARN when it is set.
	OAuthAllowPrivateCIDRs []string

	// Dev (--dev) is development mode. Today it only allows the
	// non-production echo consent.store backend.
	Dev bool

	// ErrOut receives the operational log while audit.jsonLog writes to
	// stdout (the log moves off stdout so it carries only warden.admin.v1
	// lines). Nil means os.Stderr. Tests pass a buffer.
	ErrOut io.Writer
	// Backup is the --backup-* settings; Backup.Dir == "" (the default) turns
	// backups off. Run validates it against StateDir and the stores it opens.
	Backup BackupConfig
	// Findings, when set, receives every Finding instead of the alert pipeline
	// (tests and the harness inject a fake; nil = the pipeline).
	Findings FindingPublisher
	// BackupReporter receives each backup run's outcome (nil = none).
	BackupReporter BackupReporter
	// Version is the warden version recorded in backup manifests and the OTel
	// resource.
	Version string

	// MetricsListen (--metrics-listen) is the address of the control plane's
	// own Prometheus /metrics listener. It is bound only when observability is
	// enabled with metrics on; with an empty value the endpoint is not served
	// (the OTLP push, if configured, still runs). It is never the --listen
	// address, which workers and browsers reach.
	MetricsListen string
	// MetricsListener, when set, replaces MetricsListen (tests pass a loopback
	// listener on port 0). Run closes it when it is not used.
	MetricsListener net.Listener
	// MetricsReader, when set, is attached to the control plane's OTel meter
	// provider as an extra reader so a test can collect its metrics in-process
	// (an sdk/metric ManualReader). Assembly-only, like worker.Overrides: no
	// flag or config key sets it.
	MetricsReader sdkmetric.Reader
}

// activeTestHooks names the key-store seams set on p.
func activeTestHooks(p Params) []string {
	var hooks []string
	if p.KeyStore != nil {
		hooks = append(hooks, "KeyStore")
	}
	if p.KeysAWSClient != nil {
		hooks = append(hooks, "KeysAWSClient")
	}
	if p.UserStoreAWSClient != nil {
		hooks = append(hooks, "UserStoreAWSClient")
	}
	if len(p.OAuthAllowPrivateCIDRs) > 0 {
		hooks = append(hooks, "OAuthAllowPrivateCIDRs")
	}
	return hooks
}

// Run boots a control plane from Params and serves until ctx is cancelled. It
// is the moved body of cmd/proxy's runControlPlane (rule C1 in #349): the same
// config resolution, stores, and server wiring, now callable in-process — the
// seam the L1 harness (parent #350) starts a real control plane through.
func Run(ctx context.Context, out io.Writer, p Params) error {
	configPath, listenAddr := p.ConfigPath, p.ListenAddr
	caCert, caKey, tlsHost, stateDir := p.CACert, p.CAKey, p.TLSHost, p.StateDir
	maxEvents := p.MaxEvents
	// fail closes an injected listener on a boot error. httpSrv.Shutdown only
	// closes listeners Serve has registered, so a return before the serve
	// goroutine starts would otherwise leak the harness's bound port. Every
	// early return below precedes that goroutine, so this close never races
	// with — nor duplicates — the serving path's Shutdown close.
	fail := func(err error) error {
		if p.Listener != nil {
			_ = p.Listener.Close()
		}
		if p.MetricsListener != nil {
			_ = p.MetricsListener.Close()
		}
		return err
	}
	policyStore, err := resolvePolicyStore(p.PolicyStore, stateDir)
	if err != nil {
		return fail(err)
	}
	tokenEnv, err := validateWorkerAuth(p)
	if err != nil {
		return fail(err)
	}
	// With a state dir, hold the instance lock before any database is opened or
	// the served config is seeded. Registered first, so it is released last,
	// after the servers and stores below have closed. No state dir, no lock.
	if stateDir != "" {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return fail(fmt.Errorf("control-plane: create state dir %s: %w", stateDir, err))
		}
		release, lerr := cpstate.AcquireDirLock(stateDir)
		if errors.Is(lerr, cpstate.ErrLocked) {
			return fail(fmt.Errorf("control plane: state dir %s is in use by another control plane (lock %s)",
				stateDir, filepath.Join(stateDir, cpstate.LockFileName)))
		}
		if lerr != nil {
			return fail(fmt.Errorf("control plane: %w", lerr))
		}
		defer func() { _ = release() }()
	}
	if p.Backup.Enabled() {
		if err := p.Backup.Validate(stateDir); err != nil {
			return fail(fmt.Errorf("control-plane: %w", err))
		}
	}
	// Resolve the SERVED path. With no --state-dir we serve+edit --config in place
	// (unchanged behavior). With --state-dir we serve+edit a writable copy seeded
	// once from --config, so the dashboard can persist edits even when --config is
	// a read-only mount and the container runs as a non-root user.
	servedPath := configPath
	seeded := false
	if stateDir != "" {
		servedPath = filepath.Join(stateDir, "config.yaml")
		var serr error
		seeded, serr = seedServedConfig(servedPath, configPath)
		if serr != nil {
			return fail(fmt.Errorf("control-plane: %w", serr))
		}
	}

	// Validate the SERVED file up front so the control plane fails loudly on a
	// bad/corrupt config (incl. a corrupt persisted copy) rather than only when a
	// worker first polls.
	prov, err := config.NewLocalYAMLProvider(servedPath)
	if err != nil {
		return fail(fmt.Errorf("control-plane: %w", err))
	}
	pol, err := prov.GetPolicy()
	if err != nil {
		return fail(err)
	}
	// audit.jsonLog on stdout reserves stdout for the warden.admin.v1 lines:
	// the operational log moves to stderr.
	jsonLog := pol.Audit.JSONLog
	logOut := out
	if jsonLogOnStdout(jsonLog) {
		logOut = p.ErrOut
		if logOut == nil {
			logOut = os.Stderr
		}
	}
	logger, _ := observability.NewLogger(logOut, pol.LogLevel, pol.LogFormat)
	// Go-only collaborator seams (KeyStore, KeysAWSClient) replace the
	// configured key store. No flag or YAML key can set them, so this WARN only
	// appears when Go code embeds the control plane; it names the hooks alone.
	if hooks := activeTestHooks(p); len(hooks) > 0 {
		logger.Warn("test hooks active: Go-only key-store seams replace the configured store",
			"hooks", strings.Join(hooks, ","))
	}
	if jsonLogOnStdout(jsonLog) {
		logger.Info("audit.jsonLog.output is stdout: operational logs moved to stderr so stdout carries only warden.admin.v1 lines")
	}

	if stateDir != "" {
		if seeded {
			logger.Info("control plane serving writable config", "served", servedPath, "seededFrom", configPath)
		} else {
			logger.Info("control plane serving writable config", "served", servedPath, "reused", true)
		}
	} else {
		logger.Info("control plane serving config in place", "served", servedPath)
	}

	// Dashboard policy/settings editing writes a temp file next to the served file
	// then atomic-renames it into place. If that directory is not writable the edit
	// fails at runtime; warn now (actionably) but keep serving — read/serve is fine.
	if dir := filepath.Dir(servedPath); !dirWritable(dir) {
		logger.Warn("control-plane: served-config directory is not writable; dashboard policy/settings editing will FAIL",
			"dir", dir,
			"hint", "pass --state-dir pointing at a writable, container-user-owned volume (e.g. /data) so the control plane can seed and edit a writable copy")
	}

	// The console block comes from the operator-owned --config file only; the
	// served copy is seeded once and rewritten by the dashboard.
	consoleCfg, err := resolveConsole(logger, configPath, servedPath, stateDir, os.Getenv)
	if err != nil {
		return fail(err)
	}
	if consoleCfg.Auth != config.ConsoleAuthOIDC {
		if p.RequireConsoleAuth {
			return fail(errors.New("control-plane: console.auth is none and --require-console-auth is set; configure console.auth: oidc"))
		}
		logger.Warn("console.auth=none: dashboard reads are unauthenticated; writes need the admin bearer",
			"hint", "set console.auth: oidc (see docs/control-plane.md, \"Migrating from none to oidc\")")
	}

	// The consent block, like console:, comes from --config only. Nil (absent or
	// enabled: false) means no portal route, table or goroutine below.
	consentCfg, err := resolveConsent(logger, configPath, servedPath, stateDir, consoleCfg, pol.Identity.Issuer, os.Getenv)
	if err != nil {
		return fail(err)
	}

	if err := checkAdminAuditFlags(consoleCfg, stateDir, p); err != nil {
		return fail(err)
	}
	if err := checkApprovalsStartup(consoleCfg, policyStore, stateDir); err != nil {
		return fail(err)
	}
	// The keys block, like console:, comes from --config only. Disabled (the
	// default) means nothing below creates a table, file, goroutine or route.
	keysCfg, err := resolveKeys(configPath, stateDir)
	if err != nil {
		return fail(err)
	}
	// The tokenService block, like keys:, comes from --config only. Disabled
	// (the default) means no table, migration, route or goroutine below.
	tokenCfg, err := resolveTokenService(logger, configPath, stateDir, pol.Identity, keysCfg)
	if err != nil {
		return fail(err)
	}
	bundlesCfg, err := resolveBundles(p, stateDir, policyStore, keysCfg)
	if err != nil {
		return fail(err)
	}
	logBundlesMode(logger, bundlesCfg)
	bindAddr := listenAddr
	if p.Listener != nil {
		bindAddr = p.Listener.Addr().String()
	}
	if err := ValidateBreakGlassStartup(consoleCfg, p, bindAddr); err != nil {
		return fail(err)
	}

	var token string
	if p.TokenEnv != "" {
		logger.Warn("control-plane: --token-env is deprecated; use --legacy-token-env", "env", p.TokenEnv)
	}
	switch {
	case p.RequireWorkerTokens || p.RequireWorkerCerts:
		// strict: validateWorkerAuth proved there is no shared token
	case tokenEnv != "":
		token = strings.TrimSpace(os.Getenv(tokenEnv))
		if token == "" {
			logger.Warn("control-plane: legacy token env set but empty; serving WITHOUT shared-token auth", "env", tokenEnv)
		}
	default:
		logger.Warn("control-plane: no token configured; serving WITHOUT auth (issue worker tokens, or set --legacy-token-env)")
	}
	adminToken := resolveAdminToken(logger, p.AdminTokenEnv, consoleCfg.Auth, os.Getenv)

	// Durable CP state (sessions, audit, tokens, ... register migrations here as
	// they land). Only with --state-dir; a corrupt file stops startup so state is
	// never silently replaced. Closed after the HTTP server drains (defers run
	// after Shutdown returns).
	var state *cpstate.DB
	if stateDir != "" {
		statePath := filepath.Join(stateDir, "warden-cp.db")
		// Every mode registers every migration (StateMigrations: sessions,
		// policy store, admin audit, ...), so switching console.auth,
		// --policy-store or console.adminAudit never trips the downgrade guard.
		// The open is not cancellable: a shutdown signal must not abandon a
		// migration half way through boot.
		state, err = cpstate.Open(context.WithoutCancel(ctx), statePath, stateMigrationsWithBroker(stateMigrationsWithApprovals(stateMigrationsFor(keysCfg, consoleCfg, tokenCfg), consoleCfg.Approvals), oauthBrokerWanted(consentCfg)))
		if err != nil {
			return fail(fmt.Errorf("control-plane: state db: %w", err))
		}
		defer func() { _ = state.Close() }()
		logger.Info("control plane state db", "db", statePath, "applied", state.Applied())
	}
	if policyStore == PolicyStoreVersioned {
		// Fail closed: never fall back to the possibly older YAML. Not
		// cancellable, like the open above: a shutdown signal during boot must
		// not read as a broken store.
		head, err := checkPolicyStoreStartup(context.WithoutCancel(ctx), newSQLitePolicyStore(state.SQL(), nil, logger), state.Path())
		if err != nil {
			return fail(err)
		}
		logger.Info("control plane policy store", "mode", policyStore, "head", head)
	}

	// The JSON admin stream (audit.jsonLog): off by default, in which case no
	// file or directory is created. It is closed after the checkpoint loop's
	// shutdown checkpoint (defers run last-in first-out).
	var sink *auditlog.Sink
	if jsonLog.Enabled {
		var sinkOpts []auditlog.Option
		if jsonLogOnStdout(jsonLog) {
			sinkOpts = append(sinkOpts, auditlog.WithWriter(out))
		}
		sink, err = newAuditSink(jsonLog, logger, sinkOpts...)
		if err != nil {
			return fail(fmt.Errorf("control-plane: audit.jsonLog: %w", err))
		}
		defer func() {
			cctx, cancel := context.WithTimeout(context.Background(), jsonLogCloseTimeout)
			defer cancel()
			_ = sink.Close(cctx)
		}()
		if !consoleCfg.AdminAudit.Enabled {
			logger.Warn("audit.jsonLog is enabled but console.adminAudit is not: no admin lines will be written")
		}
	}

	// Admin audit (console.adminAudit.enabled): off by default, in which case no
	// key file, store or rows exist. On, a key that does not match the chain
	// stops startup here, before anything is served.
	var (
		adminAudit   *adminaudit.Store
		auditEmitter adminaudit.Emitter
	)
	if consoleCfg.AdminAudit.Enabled {
		auditClk := p.Clock
		if auditClk == nil {
			auditClk = clock.Real()
		}
		// One emitter for entries and checkpoints (slog anchor, plus the JSON line).
		auditEmitter = newAdminAuditEmitter(logger, sink)
		adminAudit, err = openAdminAudit(context.WithoutCancel(ctx), logger, state, stateDir, p, auditClk, auditEmitter)
		if err != nil {
			return fail(err)
		}
	}

	// Build the fleet analytics store. sqlite (default) persists events and powers
	// the read-only Query Builder; memory is ephemeral. The DB path defaults under
	// --state-dir (a writable volume) when set, else the working directory.
	dbPath := p.AnalyticsDB
	if dbPath == "" {
		if stateDir != "" {
			dbPath = filepath.Join(stateDir, "warden-fleet.db")
		} else {
			dbPath = "warden-fleet.db"
		}
	}
	var storeNow func() time.Time // nil = time.Now (production)
	if p.Clock != nil {
		storeNow = p.Clock.Now
	}
	store, err := analytics.NewFleetStore(analytics.FleetConfig{
		Provider:      p.AnalyticsProvider,
		SQLitePath:    dbPath,
		RetentionDays: p.RetentionDays,
		MaxEvents:     maxEvents,
		Now:           storeNow,
	})
	if err != nil {
		return fail(fmt.Errorf("control-plane: analytics store: %w", err))
	}
	defer func() { _ = store.Close() }()
	if p.AnalyticsProvider == "memory" {
		logger.Info("control plane analytics store", "provider", "memory", "persistent", false)
	} else {
		logger.Info("control plane analytics store", "provider", "sqlite", "db", dbPath, "retentionDays", p.RetentionDays)
	}

	// Alert store path: an explicit --alerts-db wins; otherwise a sibling of the
	// analytics DB (which already encodes --state-dir vs the working dir), named
	// warden-alerts.db. The CP builds no manager when no integrations are
	// configured, so this path is unused in that case.
	alertDBPath := p.AlertsDB
	if alertDBPath == "" {
		alertDBPath = filepath.Join(filepath.Dir(dbPath), "warden-alerts.db")
	}
	integrations := toInstanceConfigs(pol.Integrations)
	if len(integrations) > 0 {
		logger.Info("control plane integrations", "count", len(integrations), "alertsDB", alertDBPath)
	}

	// Temporal detection: convert the CP-local detection config into the engine
	// config (starting from detect.DefaultConfig() so unset fields keep the engine
	// defaults — no default numbers are duplicated in internal/config). Detection is
	// ON by default; when enabled it makes the Alert Store always-on so findings
	// land even with zero integrations configured.
	detectCfg, detectionEnabled, detectionTick := toDetectConfig(pol.Detection)
	if detectionEnabled {
		logger.Info("control plane detection", "enabled", true, "tick", detectionTick.String(), "alertsDB", alertDBPath)
	}

	// Build the WRITE-scoped secret store from the CP's OWN secretStore.backend.
	// echo/aws mount the /central/secrets endpoints; env/none return a nil store so
	// the endpoints stay unmounted — back-compatible. An aws backend with missing
	// ENV credentials fails fast here rather than silently disabling writes.
	secretStore, err := NewSecretStore(pol.SecretStore, logger)
	if err != nil {
		return fail(fmt.Errorf("control-plane: secret store: %w", err))
	}
	// The CP-only user credential store (consent.store). It is checked against
	// the secretStore the CP distributes and is never mounted on a route.
	var userStore secrets.SecretStore
	if consentCfg != nil {
		userStore, err = NewUserStore(ctx, consentCfg.Store, UserStoreOptions{
			Distributed: pol.SecretStore, Keys: keysCfg, Dev: p.Dev,
			AWSClient: p.UserStoreAWSClient, Logger: logger,
		})
		if err != nil {
			return fail(err)
		}
		// BRKR-03: build the OAuth registry with NewClientSecretResolver(userStore).
		if err := checkUserStorePersistent(consentCfg, userStore); err != nil {
			return fail(err)
		}
		// Providers without a persistent consent.store would sign users in and
		// then never keep a token: refuse (W-P3-BRKR-03).
		if err := checkOAuthBrokerStore(consentCfg, userStore); err != nil {
			return fail(err)
		}
	}
	// perUserSecrets (W-P3-PUS-02) needs consent.store, the token service and
	// signed bundles; refuse to start without them rather than serve mappings
	// no request could use safely.
	if err := checkPerUserSecretsStartup(pol.PerUserSecrets, consentCfg, userStore, tokenCfg.Enabled, bundlesCfg); err != nil {
		return fail(err)
	}
	logPerUserSecrets(logger, pol.PerUserSecrets)
	// The signed-bundle sections re-read the block from the served config on
	// every build and re-run the same startup check before serving it
	// (W-P3-PUS-08), so an edit made while running never bypasses it.
	perUserLoad := func() (config.PerUserSecretsConfig, error) { return loadPerUserSecrets(servedPath) }
	perUserCheck := func(c config.PerUserSecretsConfig) error {
		return checkPerUserSecretsStartup(c, consentCfg, userStore, tokenCfg.Enabled, bundlesCfg)
	}

	// clk is the CP's resolved time port (nil = clock.Real(), the production
	// default). Console sessions, pending logins and ID-token checks read it.
	clk := p.Clock
	if clk == nil {
		clk = clock.Real()
	}
	// The workerCA block, like keys:, comes from --config only. Disabled (the
	// default) means nothing below is loaded.
	wcaPlan, err := resolveWorkerCA(configPath, stateDir, caCert, keysCfg, clk, logger)
	if err != nil {
		return fail(err)
	}
	// Enrollment tokens and certificates cross the wire, and a client certificate
	// needs a TLS handshake: workerCA over plain HTTP is a startup error.
	if wcaPlan != nil && (caCert == "" || caKey == "") {
		return fail(errors.New("control-plane: workerCA.enabled requires --ca-cert and --ca-key (enrollment tokens and certificates must not travel over plain HTTP)"))
	}
	if p.RequireWorkerCerts && wcaPlan == nil {
		return fail(errors.New("control-plane: --require-worker-certs requires workerCA.enabled in --config (worker certificates come from the worker CA)"))
	}
	// Per-worker tokens live in the state DB: without --state-dir no store is
	// built and only the shared token (or none) authenticates workers. The loop
	// polls for tokens other processes revoke and flushes last-used times; it
	// stops with Run (the final flush happens in it), before the DB closes.
	var workerTokens *WorkerTokenStore
	if state != nil {
		workerTokens, err = NewWorkerTokenStore(state, StoreOptions{Clock: clk, Logger: logger})
		if err != nil {
			return fail(fmt.Errorf("control-plane: worker tokens: %w", err))
		}
		tokCtx, tokCancel := context.WithCancel(ctx)
		tokDone := make(chan struct{})
		go func() {
			defer close(tokDone)
			workerTokens.Run(tokCtx)
		}()
		defer func() {
			tokCancel()
			<-tokDone
		}()
	}
	// Enrollment tokens and the issued-cert table (W-P2-WCA-02) exist only with
	// workerCA.enabled and a state dir; their index follows the same 2 s poll.
	var enrollStore *EnrollmentStore
	if state != nil && wcaPlan != nil {
		enrollStore, err = NewEnrollmentStore(state, EnrollmentOptions{Clock: clk, Logger: logger,
			DefaultTTL: wcaPlan.cfg.EnrollTokenTTL, MaxTTL: wcaPlan.cfg.EnrollTokenMaxTTL})
		if err != nil {
			return fail(fmt.Errorf("control-plane: enrollment tokens: %w", err))
		}
		enrollCtx, enrollCancel := context.WithCancel(ctx)
		enrollDone := make(chan struct{})
		go func() {
			defer close(enrollDone)
			enrollStore.Run(enrollCtx)
		}()
		defer func() {
			enrollCancel()
			<-enrollDone
		}()
	}
	// API keys (console.apiKeys.enabled): the store and the in-memory Index are
	// built on the state DB, and Index.Run starts here, before the HTTP server
	// exists and so before the authenticator can serve its first request. It runs
	// for the control plane's whole life: it picks up revocations other
	// processes commit (the offline CLI) within one poll and flushes last-use
	// values, and without it the Index refuses every key once its staleness
	// ceiling passes. The deferred stop waits for Run (and its final flush)
	// before the state DB closes. Disabled, nothing here runs.
	var (
		apiKeyIndex    *apikeys.Index
		apiKeyStore    apikeys.Store
		apiKeyRegistry *apikeys.Registry
	)
	if consoleCfg.APIKeys.Enabled {
		apiKeyRegistry = newAPIKeyRegistry() // the one registry of this control plane
		store, ix, stop, err := startAPIKeys(ctx, state, apiKeyRegistry, clk, logger)
		if err != nil {
			return fail(err)
		}
		apiKeyIndex, apiKeyStore = ix, store
		defer stop()
	}
	// Signing keys (keys.enabled): the manager is built here and loads after
	// the server exists, so a load failure can be published as a Finding.
	var (
		keyMgr    *keys.Manager
		keyAlerts *keysAlerts
	)
	if keysCfg.Enabled {
		keyAlerts = &keysAlerts{logger: logger, clk: clk}
		var rec adminaudit.Recorder
		if adminAudit != nil {
			rec = adminAudit
		}
		keyMgr, err = newKeyManager(keysCfg, state, p.KeyStore, p.KeysAWSClient, clk, logger, rec, keyAlerts)
		if err != nil {
			return fail(err)
		}
	}
	var clientSecret string
	if consoleCfg.Auth == config.ConsoleAuthOIDC {
		// resolveConsole already proved the variable is non-empty.
		clientSecret = strings.TrimSpace(os.Getenv(consoleCfg.OIDC.ClientSecretEnv))
	}
	var consentSecret string
	if consentCfg != nil {
		// resolveConsent already proved the variable is non-empty.
		consentSecret = strings.TrimSpace(os.Getenv(consentCfg.OIDC.ClientSecretEnv))
	}

	// Interfaces stay nil (not a typed nil) when the stores were not built.
	var (
		enrollTokens EnrollmentTokenStore
		workerCerts  WorkerCertStore
	)
	if enrollStore != nil {
		enrollTokens, workerCerts = enrollStore, enrollStore
	}

	// The process's one agent registry Store, shared by the dashboard agent API
	// (Config.AgentStore) and the token service, with one Watch (below). Two
	// Stores on the single cpstate connection would keep separate snapshots, so
	// a dashboard disable would not reach the token endpoint until a restart.
	var (
		agents     *agentregsqlite.Store
		agentStore agentreg.Store
	)
	if state != nil {
		agents = agentregsqlite.New(state, agentregsqlite.WithClock(clk), agentregsqlite.WithLogger(logger))
		agentStore = agents
	}

	// The OAuth broker (consent.providers): the provider registry reads every
	// clientSecretEnv now, so a missing variable stops startup; the grant store
	// sits on the state DB opened with the broker migrations above. Without a
	// state dir the broker stays off (no cpstate to hold attempts), loudly.
	var (
		oauthRegistry  *oauthbroker.Registry
		grantStore     oauthbroker.GrantStore
		oauthExchanger oauthbroker.TokenExchanger
	)
	if oauthBrokerWanted(consentCfg) {
		if state == nil {
			logger.Warn("control plane: consent.providers is set but --state-dir is not; the OAuth broker is off (no /connect routes)")
		} else {
			// One SSRF-safe provider client serves refresh and revoke; only an
			// explicit allow-list reaches a private address. (Options.Resolver
			// for clientSecretKey is wired when the client-secret store lands.)
			providerHTTP, herr := oauthhttpclient.New(p.OAuthAllowPrivateCIDRs, nil)
			if herr != nil {
				return fail(fmt.Errorf("control-plane: oauth provider client: %w", herr))
			}
			oauthRegistry, err = oauthbroker.NewRegistry(consentCfg.Providers, oauthbroker.Options{
				LookupEnv: os.LookupEnv, Now: clk.Now, Logger: logger, HTTPClient: providerHTTP,
			})
			if err != nil {
				return fail(fmt.Errorf("control-plane: oauth providers: %w", err))
			}
			grantStore = oauthbrokersqlite.New(state, oauthbrokersqlite.Options{Clock: clk})
			// The code exchange dials through the SSRF-safe dialer; only an
			// explicit allow-list reaches a private address.
			oauthExchanger, err = oauthexchange.New(oauthexchange.Options{AllowPrivate: p.OAuthAllowPrivateCIDRs, Now: clk.Now})
			if err != nil {
				return fail(fmt.Errorf("control-plane: oauth exchange client: %w", err))
			}
		}
	}

	// OTel metrics (off by default), built the way the worker builds them. New
	// returns a nil *Metrics and handler when observability is off; the
	// interface fields below then stay a true nil.
	metrics, metricsHandler, shutdownObs, err := observability.New(observability.Config{
		Enabled:            pol.Observability.Enabled,
		ServiceName:        pol.Observability.ServiceName,
		ServiceVersion:     p.Version,
		MetricsEnabled:     pol.Observability.MetricsEnabled,
		OTLPEndpoint:       pol.Observability.OTLPEndpoint,
		ResourceAttributes: pol.Observability.ResourceAttributes,
		Reader:             p.MetricsReader,
	})
	if err != nil {
		return fail(err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdownObs(sctx)
	}()
	var userTokenMetrics oauthbroker.EngineMetrics
	var ingestMetrics interface{ RecordIngestClamped(kind string, n int) }
	if metrics != nil {
		userTokenMetrics, ingestMetrics = metrics, metrics
	}

	srv := New(Config{
		UserTokenMetrics: userTokenMetrics,
		IngestMetrics:    ingestMetrics,

		AgentStore:  agentStore,
		State:       state,
		PolicyStore: policyStore,
		Keys:        keyMgr,
		Bundles:     bundlesCfg,
		// The CA itself is installed after the key manager loaded (below).
		WorkerCAEnabled:  wcaPlan != nil,
		WorkerCAVerifier: wcaPlan.verifierOrNil(),
		WorkerCertTTL:    wcaPlan.certTTL(),
		Enrollment:       enrollTokens,
		WorkerCerts:      workerCerts,
		AdminAudit:       adminAudit,
		PolicyPath:       servedPath,
		Token:            token,
		WorkerTokens:     workerTokens,
		APIKeyIndex:      apiKeyIndex,
		APIKeyStore:      apiKeyStore, APIKeyRegistry: apiKeyRegistry,

		RequireWorkerTokens: p.RequireWorkerTokens,
		RequireWorkerCerts:  p.RequireWorkerCerts,
		TLS:                 caCert != "" && caKey != "",
		MaxEvents:           maxEvents,
		Store:               store,
		Logger:              logger,
		Integrations:        integrations,
		AlertDBPath:         alertDBPath,
		SecretStore:         secretStore,
		Console:             consoleCfg,
		Consent:             consentCfg,
		OAuthRegistry:       oauthRegistry,
		GrantStore:          grantStore,
		UserStore:           userStore,
		OAuthExchanger:      oauthExchanger,
		PerUserLoad:         perUserLoad,
		PerUserCheck:        perUserCheck,
		ClientSecret:        clientSecret,
		ConsentClientSecret: consentSecret,
		Now:                 clk.Now,

		// The CP's own admin bearer. An explicit --admin-token-env never falls
		// back to the worker token, even when its variable is empty.
		AdminToken:        adminToken,
		RequireAdminToken: p.AdminTokenEnv != "",
		// Report the backend name to the dashboard only when a writable store was
		// actually built (echo/aws); env/none leaves it empty → tab reports "none".
		SecretStoreBackend: secretStoreBackendName(secretStore, pol.SecretStore),
		// Temporal detection: when enabled (the default) the control plane builds
		// the engine AND the always-on Alert Store (Manager built even with zero
		// integrations) so findings land without any sink configured.
		DetectionEnabled: detectionEnabled,
		Detection:        detectCfg,
		DetectionTick:    detectionTick,
		// Typed CP-local detection config for the dashboard editor + WriteDetection
		// round-trip base (the resolved fields above drive the initial engine build).
		DetectionConfig: pol.Detection,
		// The CP's time port (nil = clock.Real() inside New).
		Clock: p.Clock,
	})
	// Fail closed: an enabled approvals gate that could not be built must not
	// leave a control plane that serves writes ungated.
	if err := srv.approvalsErr; err != nil {
		return fail(err)
	}
	if p.OnServer != nil {
		p.OnServer(srv)
	}

	// Running and waiting replays end as interrupted before the state and fleet
	// stores close (defers run last-in first-out).
	if svc := srv.Approvals(); svc != nil && svc.Replayer() != nil {
		defer svc.Replayer().Close()
	}

	if apiKeyIndex != nil && p.APIKeysReady != nil {
		p.APIKeysReady(srv.APIKeyAuthCounts)
	}
	srv.warnBreakGlassSetup(integrations)
	srv.warnEmergencyApplySetup(integrations)

	// The token service (tokenService.enabled): built once the server exists,
	// because the block checker reads the server's block store, and installed
	// before Handler mounts the routes. A build failure stops startup; a token
	// key that is not loaded yet does not (the service answers
	// signer_unavailable and /readyz reports it, like every key consumer).
	if tokenCfg.Enabled {
		if agents == nil {
			return fail(errors.New("control-plane: tokenService needs the state database"))
		}
		// The same Store the dashboard agent API writes through; its one Watch
		// is the agent registry loop below.
		ts, terr := newTokenService(tokenCfg, pol.Identity, state, agents, srv, keyMgr, clk, logger)
		if terr != nil {
			return fail(terr)
		}
		srv.EnableTokens(ts.Service, tokenCfg.Issuer, ts.Edge)
		logTokenService(logger, tokenCfg)
	}

	if p.Findings != nil {
		srv.findings = p.Findings
	}
	srv.alertUnreviewedBypasses(ctx)

	// Load (or, on first start, create) the signing keys and catch up on any
	// transitions a downtime made due, now that a Finding can be delivered. A
	// key that cannot be loaded never stops the control plane: /policy and
	// /healthz keep serving, signing returns ErrNoActiveKey, and Run retries
	// with backoff. Run also schedules rotation; both loops stop before the
	// state DB closes.
	if keyMgr != nil {
		keyAlerts.srv.Store(srv)
		keyMgr.Init(context.WithoutCancel(ctx))
		if p.KeysReady != nil {
			p.KeysReady(keyMgr)
		}
		keyCtx, keyCancel := context.WithCancel(ctx)
		keyDone := make(chan struct{})
		go func() {
			defer close(keyDone)
			keyMgr.Run(keyCtx)
		}()
		defer func() {
			keyCancel()
			<-keyDone
		}()
	}

	// The worker CA key: loaded once the key manager did. A key that does not
	// match its intermediate stops startup; an unreachable key backend starts
	// the control plane degraded (enroll and renew answer 503, /healthz says
	// so) and a retry loop loads it every 30s.
	if wcaPlan != nil {
		// Bounded: a hung key backend must delay startup by seconds, not
		// forever; a timeout is the degraded state.
		loadCtx, loadCancel := context.WithTimeout(context.WithoutCancel(ctx), workerCALoadTimeout)
		ca, werr := wcaPlan.Load(loadCtx, keyMgr)
		loadCancel()
		switch {
		case werr == nil:
			srv.SetWorkerCA(ca)
		case errors.Is(werr, errWorkerCADegraded):
			wcaCtx, wcaCancel := context.WithCancel(ctx)
			wcaDone := make(chan struct{})
			go func() {
				defer close(wcaDone)
				wcaPlan.Retry(wcaCtx, keyMgr, srv.SetWorkerCA)
			}()
			defer func() {
				wcaCancel()
				<-wcaDone
			}()
		default:
			return fail(werr)
		}
	}

	// Bounded chain check (newest rows + head signature) once the alert
	// pipeline exists to carry its Finding. A failure is reported, never fatal.
	srv.verifyAdminAuditAtStartup(context.WithoutCancel(ctx))

	if policyStore == PolicyStoreVersioned {
		if _, _, ok, _ := srv.policy.snapshot(); !ok {
			if srv.integrationsStore != nil {
				_ = srv.integrationsStore.Close() // Start never ran, so nothing else closes it
			}
			return fail(errors.New("control-plane: --policy-store=versioned: the head policy failed to load (see the log above); refusing to start"))
		}
		// Workers get the head from policy_versions, which `warden policy import`
		// can write while the CP is stopped: the issuer bindings checked against
		// the served YAML at startup must hold for the head too.
		wire, _, _, _ := srv.policy.snapshot()
		if err := srv.checkIssuerBindings(wire.Settings); err != nil {
			if srv.integrationsStore != nil {
				_ = srv.integrationsStore.Close() // Start never ran, so nothing else closes it
			}
			return fail(fmt.Errorf("control-plane: --policy-store=versioned: the head policy breaks an identity.issuer binding: %w", err))
		}
		// First versioned start: the served YAML becomes version 1, with the
		// served /policy bytes and ETag unchanged (W-P1-PVER-07). Not
		// cancellable, like the store check above.
		if err := srv.importInitialVersion(context.WithoutCancel(ctx)); err != nil {
			if srv.integrationsStore != nil {
				_ = srv.integrationsStore.Close() // Start never ran, so nothing else closes it
			}
			return fail(err)
		}
	}
	// Signed bundles: the keys are loaded and the first head exists, so the
	// publisher can sign. A mode it cannot honour stops the control plane.
	if bundlesCfg.On() {
		if err := srv.policy.startBundles(context.WithoutCancel(ctx)); err != nil {
			if cause := bundleKeyLoadError(srv.cfg.Keys); cause != "" {
				err = fmt.Errorf("%w (the key manager says: %s)", err, cause)
			}
			if srv.integrationsStore != nil {
				_ = srv.integrationsStore.Close() // Start never ran, so nothing else closes it
			}
			return fail(err)
		}
		logger.Info("control plane bundles mode", "mode", bundlesCfg.Mode)
	}

	httpSrv := &http.Server{
		Addr:    listenAddr,
		Handler: srv.Handler(),
		// ReadHeaderTimeout bounds request-header reads; WriteTimeout is left 0 so
		// long-poll responses (held up to ~60s) are never cut off mid-flight.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	// TLS: mint a server cert from the provided CA so workers trust it via their
	// configured controlPlane.caCert. Both flags required together.
	haveCA := caCert != "" && caKey != ""
	if (caCert != "") != (caKey != "") {
		return fail(fmt.Errorf("control-plane: both --ca-cert and --ca-key must be set together"))
	}
	if err := checkHeadlessMTLSTLS(tokenCfg, haveCA); err != nil {
		return fail(err)
	}
	if haveCA {
		tlsCfg, tErr := MintServerTLS(caCert, caKey, strings.Split(tlsHost, ","))
		if tErr != nil {
			return fail(tErr)
		}
		if wcaPlan != nil || tokenCfg.HeadlessMTLS.Enabled {
			// Ask for a client certificate and verify nothing in the handshake: the
			// authenticator judges it per request (uniform 401, expiry seen on
			// keep-alive connections, pool swappable). The handshake still proves
			// the client holds the certificate's private key. A client that sends
			// none (every human route, bearer workers) connects as before.
			tlsCfg.ClientAuth = tls.RequestClientCert
		}
		httpSrv.TLSConfig = tlsCfg
	} else {
		logger.Warn("control-plane: serving plain HTTP; workers require HTTPS for the policy pull (provide --ca-cert/--ca-key)")
	}

	// The address reported to operators and OnReady: with an injected listener
	// (in-process tests) the bound address is the listener's; otherwise it is the
	// --listen flag value, exactly as before.
	reportedAddr := listenAddr
	if p.Listener != nil {
		reportedAddr = p.Listener.Addr().String()
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Periodic re-read so external edits to the policy file propagate to workers.
	srv.Start(ctx)

	// Worker certificate expiry: a minutely sweep publishes worker_cert_expiring
	// Findings (W-P2-WCA-06). Run waits for the loop on the way out.
	if wcaPlan != nil {
		wCtx, wCancel := context.WithCancel(ctx)
		wDone := make(chan struct{})
		go srv.runWorkerCertExpiry(wCtx, wDone)
		defer func() {
			wCancel()
			<-wDone
		}()
	}

	// API key expiry warnings: an hourly scan publishes api_key_expiring Findings
	// (W-P2-APIK-05). Run waits for the loop before the state DB closes.
	if apiKeyStore != nil {
		eCtx, eCancel := context.WithCancel(ctx)
		eDone := make(chan struct{})
		go srv.runAPIKeyExpiry(eCtx, eDone)
		defer func() {
			eCancel()
			<-eDone
		}()
	}

	// Worker certificate revocations: pick up writes by the offline CLI within
	// the 2 s data_version poll. Run waits for the loop before the state DB
	// closes.
	if srv.certIdx != nil {
		cCtx, cCancel := context.WithCancel(ctx)
		cDone := make(chan struct{})
		go func() {
			defer close(cDone)
			srv.certIdx.Run(cCtx)
		}()
		defer func() {
			cCancel()
			<-cDone
		}()
	}

	// Block list: pick up writes by the offline CLI (`control-plane block`)
	// within BlockWatchInterval. Run waits for the loop before the state DB
	// closes.
	if srv.blocks != nil {
		wCtx, wCancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.blocks.Watch(wCtx, BlockWatchInterval)
		}()
		defer func() {
			wCancel()
			<-done
		}()
	}

	// Agent registry: pick up writes by the offline CLI within the store's own
	// poll interval. Run waits for the loop before the state DB closes.
	if w, ok := srv.agents.(agentWatcher); ok {
		wCtx, wCancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			w.Watch(wCtx, agentregsqlite.DataVersionInterval)
		}()
		defer func() {
			wCancel()
			<-done
		}()
	}

	// Admin audit checkpoints: the chain head is logged at startup, every
	// interval and at shutdown. Run waits for the loop before the state DB
	// closes. With admin audit disabled no goroutine starts.
	if adminAudit != nil {
		cpCtx, cpCancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go runCheckpointLoop(cpCtx, done, adminAudit, auditEmitter, p.AdminAuditCheckpointInterval, clk, p.checkpointHooks)
		defer func() {
			cpCancel()
			<-done
		}()
	}

	// Scheduled backups (--backup-dir): one goroutine on the CP context, never
	// on a request path. Run waits for it before the stores close.
	if p.Backup.Enabled() {
		// The health reporter raises backup_failed / backup_stale Findings; a
		// caller's own reporter (tests) is told of every outcome too.
		var bk *BackupRunner
		health := newBackupHealth(srv.publishFinding, logger, clk, p.Backup.withDefaults().Interval,
			func() BackupStatus { return bk.Status() }, p.BackupReporter)
		p.BackupReporter = health
		bk = newRunBackupRunner(p, clk, logger, state, srv.integrationsStore, store, servedPath, dbPath, alertDBPath, adminAudit)
		bkCtx, bkCancel := context.WithCancel(ctx)
		srv.setBackupStatus(bk)
		bk.Start(bkCtx)
		staleDone := make(chan struct{})
		go health.runStale(bkCtx, staleDone)
		// POST /dashboard/api/backup: the run is bound to the CP context, not
		// the request's, and Wait covers it before the stores close.
		srv.dash.SetBackup(func() error {
			err := bk.StartOnDemand(bkCtx)
			if errors.Is(err, ErrBackupInProgress) {
				return dashboard.ErrBackupInProgress
			}
			return err
		})
		defer func() {
			bkCancel()
			bk.Wait()
			<-staleDone
		}()
	}

	// Prometheus /metrics: its own listener, never the --listen address that
	// workers and browsers reach. Loopback by default (--metrics-listen).
	if metricsHandler != nil {
		defer serveMetrics(p, metricsHandler, logger)()
	} else if p.MetricsListener != nil {
		_ = p.MetricsListener.Close()
	}

	errCh := make(chan error, 1)
	go func() {
		scheme := "http"
		if haveCA {
			scheme = "https"
		}
		logger.Info("control plane listening",
			"addr", reportedAddr,
			"policy", scheme+"://"+reportedAddr+"/policy",
			"dashboard", scheme+"://"+reportedAddr+"/dashboard/")
		ln := p.Listener
		if ln == nil {
			var lerr error
			ln, lerr = net.Listen("tcp", listenAddr)
			if lerr != nil {
				errCh <- lerr
				return
			}
		}
		// The listener is bound, so the kernel already queues connections; Serve
		// (called next) begins accepting them. OnReady hands the harness the
		// address it can start probing.
		if p.OnReady != nil {
			p.OnReady(ln.Addr().String())
		}
		if haveCA {
			errCh <- httpSrv.ServeTLS(ln, "", "")
		} else {
			errCh <- httpSrv.Serve(ln)
		}
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// serveMetrics serves h at /metrics on the metrics listener (the injected
// MetricsListener, else MetricsListen) and returns the stop func. It never
// fails the control plane: with no address it warns and serves nothing (an OTLP
// push keeps working), and a bind failure logs an error and carries on, so a
// port conflict on the metrics port cannot take the control plane down.
func serveMetrics(p Params, h http.Handler, logger *slog.Logger) func() {
	ln := p.MetricsListener
	if ln == nil {
		if p.MetricsListen == "" {
			logger.Warn("control-plane: observability metrics are on but --metrics-listen is empty; /metrics is not served")
			return func() {}
		}
		var err error
		if ln, err = net.Listen("tcp", p.MetricsListen); err != nil {
			logger.Error("control-plane: metrics listener failed; /metrics is not served", "addr", p.MetricsListen, "error", err)
			return func() {}
		}
	}
	if ta, ok := ln.Addr().(*net.TCPAddr); ok && !ta.IP.IsLoopback() {
		logger.Warn("control-plane: /metrics carries no credential and is bound to a non-loopback address; restrict it to a private network",
			"addr", ln.Addr().String())
	}
	ms := &http.Server{Handler: newMetricsMux(h), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = ms.Serve(ln) }()
	logger.Info("metrics endpoint enabled", "path", "/metrics", "addr", ln.Addr().String())
	return func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ms.Shutdown(sctx)
	}
}

// seedServedConfig ensures servedPath exists, seeding it once from seedPath when
// absent. It returns (true, nil) when it created servedPath from the seed, and
// (false, nil) when servedPath already existed (so dashboard edits persist across
// restarts — that is the point of the writable volume). The seed copy is written
// 0600 in a 0700 directory: only the container user can read or edit the served
// config.
func seedServedConfig(servedPath, seedPath string) (bool, error) {
	if _, err := os.Stat(servedPath); err == nil {
		return false, nil // already present — keep persisted edits
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("stat served config %s: %w", servedPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(servedPath), 0o700); err != nil {
		return false, fmt.Errorf("create state dir %s: %w", filepath.Dir(servedPath), err)
	}
	seed, err := os.ReadFile(seedPath)
	if err != nil {
		return false, fmt.Errorf("read seed config %s: %w", seedPath, err)
	}
	if err := os.WriteFile(servedPath, seed, 0o600); err != nil {
		return false, fmt.Errorf("write served config %s: %w", servedPath, err)
	}
	return true, nil
}

// validateWorkerAuth resolves the shared-token env var name from the
// --legacy-token-env flag and its deprecated alias --token-env, and checks the
// strict-mode combinations before anything is bound. Every error names the flag
// at fault. Two different names are an error rather than a silent pick.
func validateWorkerAuth(p Params) (legacyEnv string, err error) {
	legacyEnv = p.LegacyTokenEnv
	if p.TokenEnv != "" {
		if legacyEnv != "" && legacyEnv != p.TokenEnv {
			return "", errors.New("control-plane: --token-env and --legacy-token-env name different variables; --token-env is a deprecated alias, set only --legacy-token-env")
		}
		legacyEnv = p.TokenEnv
	}
	if p.RequireWorkerCerts {
		switch {
		case p.RequireWorkerTokens:
			return "", errors.New("control-plane: --require-worker-certs cannot be combined with --require-worker-tokens: strict-certs accepts certificates only")
		case legacyEnv != "":
			return "", errors.New("control-plane: --require-worker-certs cannot be combined with --legacy-token-env (or its alias --token-env): strict-certs retires the shared token")
		case p.StateDir == "":
			return "", errors.New("control-plane: --require-worker-certs requires --state-dir (issued certificates and their revocations live in its database)")
		case p.CACert == "" || p.CAKey == "":
			return "", errors.New("control-plane: --require-worker-certs requires TLS (--ca-cert and --ca-key): a client certificate needs a TLS handshake")
		}
		return "", nil
	}
	if !p.RequireWorkerTokens {
		return legacyEnv, nil
	}
	switch {
	case p.StateDir == "":
		return "", errors.New("control-plane: --require-worker-tokens requires --state-dir (worker tokens live in its database)")
	case legacyEnv != "":
		return "", errors.New("control-plane: --require-worker-tokens cannot be combined with --legacy-token-env (or its alias --token-env): strict mode retires the shared token")
	case (p.CACert == "" || p.CAKey == "") && !p.AllowInsecureWorkerAuth:
		return "", errors.New("control-plane: --require-worker-tokens requires TLS (--ca-cert and --ca-key) or --allow-insecure-worker-auth")
	}
	return "", nil
}

// resolveAdminToken reads the CP admin bearer from the env var --admin-token-env
// names ("" = flag unset). A named but empty variable is logged by name, never
// value: in console.auth none dashboard writes are then refused (the fallback to
// the worker token is off), in oidc sessions replace the bearer and the token is
// simply unused.
func resolveAdminToken(logger *slog.Logger, env, consoleAuth string, getenv func(string) string) string {
	if env == "" {
		return ""
	}
	token := strings.TrimSpace(getenv(env))
	if token == "" {
		if consoleAuth == config.ConsoleAuthOIDC {
			logger.Warn("control-plane: admin-token-env set but empty; the admin token is unused in console.auth oidc", "env", env)
		} else {
			logger.Warn("control-plane: admin-token-env set but empty; dashboard writes will be refused", "env", env)
		}
	}
	return token
}

// resolveConsole loads the console block from configPath (the operator-owned
// --config file, never the served copy) and checks what oidc mode needs at
// startup: a non-empty client-secret env var and a --state-dir. Error and log
// text name the env var, never its value. When a state dir is set, a served copy
// holding a different console block is ignored with a warning; without one the
// CP serves configPath itself and there is no second copy.
func resolveConsole(logger *slog.Logger, configPath, servedPath, stateDir string, getenv func(string) string) (config.ConsoleConfig, error) {
	cc, err := config.LoadConsole(configPath)
	if err != nil {
		return config.ConsoleConfig{}, fmt.Errorf("control-plane: %w", err)
	}
	if stateDir != "" && servedPath != configPath {
		served, serr := config.LoadConsole(servedPath)
		if serr != nil || !reflect.DeepEqual(served, cc) {
			logger.Warn("control-plane: the served config copy holds a different console block; ignoring it and using --config",
				"served", servedPath, "config", configPath)
		}
	}
	if cc.APIKeys.Enabled && stateDir == "" {
		// Auth oidc is already proved by the config loader. API keys live in the
		// state database, so without --state-dir there is nowhere to keep them.
		return config.ConsoleConfig{}, errors.New("control-plane: console.apiKeys.enabled requires --state-dir (API keys are stored in its database)")
	}
	if cc.Auth != config.ConsoleAuthOIDC {
		return cc, nil
	}
	if strings.TrimSpace(getenv(cc.OIDC.ClientSecretEnv)) == "" {
		return config.ConsoleConfig{}, fmt.Errorf("control-plane: console.auth is oidc but environment variable %s (console.oidc.clientSecretEnv) is empty", cc.OIDC.ClientSecretEnv)
	}
	if stateDir == "" {
		return config.ConsoleConfig{}, errors.New("control-plane: console.auth is oidc and requires --state-dir for session storage")
	}
	if u, perr := url.Parse(cc.OIDC.Issuer); perr == nil && u.Scheme == "http" && cc.OIDC.InternalIssuerURL != "" {
		logger.Warn("control-plane: console oidc is using a plain-http issuer via internalIssuerURL; this is the development profile, use an https issuer in production",
			"issuer", cc.OIDC.Issuer, "internalIssuerURL", cc.OIDC.InternalIssuerURL)
	}
	return cc, nil
}

// toInstanceConfigs maps the CP-local integrations config onto the integration
// package's InstanceConfig, keeping internal/config free of an integration
// import (the mapping is trivial glue). The opaque config map is passed through
// untouched; secrets inside it stay as ${ENV} strings and are expanded later by
// the integration at Start.
func toInstanceConfigs(insts []config.IntegrationInstance) []integration.InstanceConfig {
	if len(insts) == 0 {
		return nil
	}
	out := make([]integration.InstanceConfig, 0, len(insts))
	for _, in := range insts {
		ic := integration.InstanceConfig{Type: in.Type, Name: in.Name, Config: in.Config}
		for _, m := range in.Match {
			ic.Match = append(ic.Match, integration.MatchClause{
				Severity: m.Severity, Category: m.Category, Domain: m.Domain, Rule: m.Rule,
			})
		}
		out = append(out, ic)
	}
	return out
}

// toDetectConfig converts the CP-local detection config into the detect engine
// config, the enabled flag, and the tick interval. It delegates to the shared
// alertpipeline.DetectConfigFrom converter (the single home for this mapping, used
// by both the control plane and the worker's local-only pipeline) so the numeric
// defaults live in exactly one place (internal/detect) and never drift between the
// two hosts. Kept as a thin named wrapper so the call site in Run reads naturally.
func toDetectConfig(dc config.DetectionConfig) (detect.Config, bool, time.Duration) {
	return alertpipeline.DetectConfigFrom(dc)
}

// dirWritable reports whether dir is writable by creating and removing a temp
// file in it. A non-existent dir or one the process cannot write to returns
// false. It is used to warn early when dashboard policy/settings editing (which
// writes a temp file next to the served config, then atomic-renames it) would
// fail at runtime.
func dirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".warden-writecheck-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// secretStoreBackendName returns the backend name to show on the dashboard's
// secretstore tab: the resolved backend only when a writable store was actually
// built (echo/aws), else "" so the tab reports "none". This keeps the tab's
// backend label consistent with whether the /central/secrets endpoints exist.
func secretStoreBackendName(store secrets.SecretStore, cfg config.SecretStoreConfig) string {
	if store == nil {
		return ""
	}
	return cfg.ResolvedBackend()
}
