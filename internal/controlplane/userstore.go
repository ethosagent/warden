package controlplane

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/dashboard"
	"github.com/ethosagent/warden/internal/secrets"
)

// UserStoreOptions is what NewUserStore checks consent.store against.
type UserStoreOptions struct {
	// Distributed is the secretStore whose selector (and, when configured, its
	// explicit credential) the CP hands workers over SettingsWire.Secrets.
	Distributed config.SecretStoreConfig
	// Keys is the CP-local keys block; its AWS namespace must not collide with
	// the user store's either.
	Keys config.KeysConfig
	// Dev is the control plane's --dev flag: only it allows the echo backend.
	Dev bool
	// AWSClient, when set, replaces the client built from the CP environment or
	// instance role (tests and the harness inject a fake).
	AWSClient secrets.AWSSecretsClient
	// VaultClient, when set, is the HTTP client the vault backend uses (tests
	// and the harness; nil = a default client with the system roots). The
	// store copies it, caps its timeout and never follows redirects.
	VaultClient *http.Client
	// Getenv reads the CP environment (nil = os.Getenv): the vault token comes
	// from the variable consent.store.vault.tokenEnv names, never from YAML.
	Getenv func(string) string
	Logger *slog.Logger
}

// vaultProbeTimeout bounds the startup preflight of the vault backend.
const vaultProbeTimeout = 10 * time.Second

// newVaultUserStore builds the Vault KV v2 user store (W-P3-PUS-01) from
// consent.store.vault and probes it before the control plane serves anything.
// The token is read from the CP environment variable cfg.Vault.TokenEnv only;
// no YAML key or wire field carries it, and no error or log line holds it.
//
// The probe is the KV v2 mount preflight (sys/internal/ui/mounts/<mount>) with
// the configured token and namespace. It fails closed: a KV v1 mount
// (secrets.ErrNotKV2), a missing mount or namespace (404, which is never read
// as an empty store), a token without access (403) or an unreachable Vault
// stops startup, because a grant written to the wrong engine would lose its
// compare-and-swap and every later read would look like a missing grant.
func newVaultUserStore(ctx context.Context, cfg *config.ConsentStore, opts UserStoreOptions, logger *slog.Logger) (secrets.SecretStore, error) {
	v := cfg.Vault
	if v == nil {
		return nil, errors.New("control-plane: consent.store.backend vault requires consent.store.vault {addr, mount}")
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	tokenEnv := v.TokenEnv
	if tokenEnv == "" {
		tokenEnv = config.DefaultConsentStoreVaultTokenEnv
	}
	token := strings.TrimSpace(getenv(tokenEnv))
	if token == "" {
		return nil, fmt.Errorf("control-plane: consent.store.backend vault but environment variable %s (consent.store.vault.tokenEnv) is empty", tokenEnv)
	}
	st, err := secrets.NewVaultSecretStore(secrets.VaultStoreConfig{
		Addr: v.Addr, Mount: v.Mount, NamePrefix: cfg.NamePrefix, Token: token, Namespace: v.Namespace,
	}, opts.VaultClient)
	if err != nil {
		return nil, fmt.Errorf("control-plane: consent.store.vault: %w", err)
	}
	p, ok := st.(secrets.Prober)
	if !ok {
		return nil, errors.New("control-plane: consent.store.vault: the store has no startup probe")
	}
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vaultProbeTimeout)
	defer cancel()
	if err := p.Probe(pctx); err != nil {
		return nil, fmt.Errorf("control-plane: consent.store.vault: startup check of mount %q at %s (namespace %q) failed: %w; the mount must be a KV version 2 engine and the token in %s needs a capability on sys/internal/ui/mounts/%s",
			v.Mount, v.Addr, v.Namespace, err, tokenEnv, v.Mount)
	}
	logger.Info("control plane user credential store active",
		"backend", cfg.Backend, "addr", v.Addr, "mount", v.Mount, "namespace", v.Namespace, "namePrefix", cfg.NamePrefix)
	return st, nil
}

// NewUserStore builds the CP-only user credential store from consent.store
// (W-P3-CSIG-06), or returns nil when the block is absent. The store holds
// every per-user credential in P3 under the reserved namespaces (see
// secrets/userkey.go). It is never mounted on /central/secrets or the dashboard
// secret-store tab, and no worker ever gets a credential for it: its client
// takes credentials only from the CP environment or instance role, never from
// YAML or the wire.
//
// It refuses to start (each error naming the keys involved) when:
//   - the backend is echo without --dev;
//   - the backend is vault and its token variable is empty, or the KV v2 mount
//     preflight fails (see newVaultUserStore);
//   - consent.store resolves to the same backend as the distributed secretStore
//     (or keys.store) and either namePrefix is a prefix of the other, so a
//     worker credential scoped to the secretStore namespace could reach it.
func NewUserStore(ctx context.Context, cfg *config.ConsentStore, opts UserStoreOptions) (secrets.SecretStore, error) {
	if cfg == nil {
		return nil, nil
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if err := checkUserStoreOverlap(cfg, opts.Distributed); err != nil {
		return nil, err
	}
	if err := checkUserStoreKeysOverlap(cfg, opts.Keys); err != nil {
		return nil, err
	}
	switch cfg.Backend {
	case config.ConsentStoreBackendEcho:
		if !opts.Dev {
			return nil, errors.New("control-plane: consent.store.backend echo is development only and needs --dev (it keeps no value; use aws or vault)")
		}
		logger.Warn("control plane ECHO user credential store active (--dev) — NON-PRODUCTION: it keeps no value; never use it for real users")
		return secrets.NewEchoStore(), nil
	case config.ConsentStoreBackendAWS:
		if cfg.AWS == nil || cfg.AWS.Region == "" {
			return nil, errors.New("control-plane: consent.store.backend aws requires consent.store.aws.region")
		}
		client := opts.AWSClient
		if client == nil {
			// Credentials from the CP environment or instance role only (env →
			// IMDS): the consent.store block has no credential fields.
			var err error
			if client, err = awsSecretsClientFactory(cfg.AWS.Region, "", ""); err != nil {
				return nil, fmt.Errorf("control-plane: consent.store.aws: %w", err)
			}
		}
		logger.Info("control plane user credential store active",
			"backend", cfg.Backend, "region", cfg.AWS.Region, "namePrefix", cfg.NamePrefix)
		return secrets.NewAWSSecretStore(client, cfg.AWS.Region, cfg.NamePrefix), nil
	case config.ConsentStoreBackendVault:
		return newVaultUserStore(ctx, cfg, opts, logger)
	default:
		return nil, fmt.Errorf("control-plane: consent.store.backend %q is invalid", cfg.Backend)
	}
}

// checkUserStorePersistent refuses to start with consent enabled unless the
// user credential store keeps values. Two rules: consent.providers set (the
// OAuth broker; error "oauth broker requires a persistent consent.store"), and
// the IdP link enabled (the CP would sign users in and then lose the refresh
// token offboarding relies on; the error names both keys). No store
// (consent.store absent) and the echo store are both refused. A nil consent block (consent off) passes.
func checkUserStorePersistent(consent *config.ConsentConfig, st secrets.SecretStore) error {
	if consent == nil || !consent.Enabled {
		return nil
	}
	persistent := st != nil && secrets.IsPersistent(st)
	if persistent {
		return nil
	}
	if len(consent.Providers) > 0 {
		backend := "(none: consent.store is not configured)"
		if consent.Store != nil {
			backend = consent.Store.Backend
		}
		return fmt.Errorf("control-plane: oauth broker requires a persistent consent.store (consent.providers is set but consent.store.backend is %s)", backend)
	}
	if !consent.IdPLink.Enabled {
		return nil
	}
	backend := "(none: consent.store is not configured)"
	if consent.Store != nil {
		backend = consent.Store.Backend
	}
	return fmt.Errorf("control-plane: consent.idpLink.enabled needs a persistent consent.store, but consent.store.backend is %s; configure consent.store with backend aws or vault, or set consent.idpLink.enabled: false", backend)
}

// storeNamespace is one backend namespace: the backend, the identity of the
// backend instance a single credential can span, and the name prefix in it.
type storeNamespace struct {
	backend  string
	identity string
	prefix   string
	key      string // the config key that sets prefix, for error text
}

// userStoreNamespace returns the namespace consent.store writes into; ok is
// false for echo, which has no shared backend (each process keeps its own
// empty in-memory instance, so nothing a worker holds can reach it).
func userStoreNamespace(cfg *config.ConsentStore) (storeNamespace, bool) {
	switch cfg.Backend {
	case config.ConsentStoreBackendAWS:
		return storeNamespace{backend: config.ConsentStoreBackendAWS, identity: awsIdentity, prefix: cfg.NamePrefix, key: "consent.store.namePrefix"}, true
	case config.ConsentStoreBackendVault:
		id := ""
		if cfg.Vault != nil {
			id = vaultIdentity(cfg.Vault.Addr, cfg.Vault.Namespace, cfg.Vault.Mount)
		}
		return storeNamespace{backend: config.ConsentStoreBackendVault, identity: id, prefix: cfg.NamePrefix, key: "consent.store.namePrefix"}, true
	default:
		return storeNamespace{}, false
	}
}

// awsIdentity is the identity of every AWS Secrets Manager namespace. Region
// and account are deliberately NOT part of it: an IAM grant on a name prefix
// usually spans regions (arn:aws:secretsmanager:*:...), and the account behind
// a credential cannot be known before calling AWS, so two AWS namespaces are
// the same backend unless their prefixes are disjoint (fail closed).
const awsIdentity = "aws"

// vaultIdentity normalizes a Vault address, namespace and mount into the
// identity of one KV mount: a token scoped to a path under that mount reaches
// the same names whatever spelling of the address it is used with.
func vaultIdentity(addr, namespace, mount string) string {
	a := strings.ToLower(strings.TrimRight(strings.TrimSpace(addr), "/"))
	if u, err := url.Parse(a); err == nil && u.Host != "" {
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
		}
		a = host + ":" + port
	}
	return a + "|" + strings.Trim(namespace, "/") + "|" + strings.Trim(mount, "/")
}

// distributedNamespaces returns the namespaces the distributed secretStore
// gives workers a credential for: today only an aws secretStore has one (env
// is a local env-var map, echo keeps nothing). When the distributed store
// gains another shared backend it must be added here with its identity.
//
// It normalizes the way parseSecretStore and EncodeSecretStoreNode do (backend
// trimmed and lowercased, namePrefix trimmed and default-filled), so a value
// that only normalizes into an overlap is refused too.
func distributedNamespaces(ss config.SecretStoreConfig) []storeNamespace {
	if strings.ToLower(strings.TrimSpace(ss.ResolvedBackend())) != config.SecretBackendAWS {
		return nil
	}
	prefix := secrets.DefaultAWSNamePrefix
	if ss.AWS != nil {
		if p := strings.TrimSpace(ss.AWS.NamePrefix); p != "" {
			prefix = p
		}
	}
	return []storeNamespace{{backend: config.SecretBackendAWS, identity: awsIdentity, prefix: prefix, key: "secretStore.aws.namePrefix"}}
}

// overlaps reports whether a and b are the same backend instance and one
// prefix nests the other (an empty prefix nests everything). Prefixes are
// compared trimmed and case-insensitively: a backend or an IAM pattern that
// folds case must not turn two "different" prefixes into one namespace, so
// this fails closed.
func (a storeNamespace) overlaps(b storeNamespace) bool {
	if a.backend != b.backend || a.identity != b.identity {
		return false
	}
	ap := strings.ToLower(strings.TrimSpace(a.prefix))
	bp := strings.ToLower(strings.TrimSpace(b.prefix))
	return strings.HasPrefix(ap, bp) || strings.HasPrefix(bp, ap)
}

// checkUserStoreOverlap refuses a distributed secretStore that shares a
// backend namespace with consent.store, in either direction. It is pure, so
// startup, every settings writer and the offline policy import share it. A nil
// store (no consent.store) never overlaps. The error is a
// *dashboard.UserStoreOverlapError (400 user_store_overlap).
func checkUserStoreOverlap(cfg *config.ConsentStore, ss config.SecretStoreConfig) error {
	if cfg == nil {
		return nil
	}
	us, ok := userStoreNamespace(cfg)
	if !ok {
		return nil
	}
	for _, d := range distributedNamespaces(ss) {
		if us.overlaps(d) {
			return &dashboard.UserStoreOverlapError{Err: fmt.Errorf("control-plane: %s %q overlaps %s %q on the same %s backend: workers hold a credential for the secretStore namespace, so it could reach per-user credentials; use a disjoint prefix (the default is %q)",
				us.key, us.prefix, d.key, d.prefix, d.backend, config.DefaultConsentStoreNamePrefix)}
		}
	}
	return nil
}

// checkUserStoreKeysOverlap refuses a consent.store that shares an AWS
// namespace with keys.store: both are CP-only, but a nested prefix would let a
// user key name collide with a signing-key name.
func checkUserStoreKeysOverlap(cfg *config.ConsentStore, k config.KeysConfig) error {
	if cfg == nil || !k.Enabled || k.Store.Backend != config.KeysBackendAWS || k.Store.AWS == nil {
		return nil
	}
	us, ok := userStoreNamespace(cfg)
	if !ok {
		return nil
	}
	ks := storeNamespace{backend: config.SecretBackendAWS, identity: awsIdentity, prefix: k.Store.AWS.NamePrefix, key: "keys.store.aws.namePrefix"}
	if us.overlaps(ks) {
		return fmt.Errorf("control-plane: %s %q overlaps %s %q: use disjoint prefixes", us.key, us.prefix, ks.key, ks.prefix)
	}
	return nil
}

// checkUserStoreBinding refuses settings whose distributed secretStore would
// overlap consent.store while it is configured. Startup checks the served
// file (NewUserStore); this covers secretStore changing at runtime (settings
// writes, versioned publishes, rollbacks, applied drafts, the versioned head
// at startup). nil settings carry no secrets block (the env backend).
func (s *Server) checkUserStoreBinding(settings *config.SettingsWire) error {
	if s.cfg.Consent == nil || s.cfg.Consent.Store == nil {
		return nil
	}
	return checkUserStoreOverlap(s.cfg.Consent.Store, settingsSecretStore(settings))
}

// settingsSecretStore is the secretStore a settings block distributes.
func settingsSecretStore(settings *config.SettingsWire) config.SecretStoreConfig {
	if settings == nil {
		return config.SecretStoreConfig{}
	}
	return config.SecretStoreConfigFromSettings(settings.Secrets)
}
