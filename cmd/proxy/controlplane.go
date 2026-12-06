package main

import (
	"github.com/spf13/cobra"

	"github.com/ethosagent/warden/internal/controlplane"
)

// controlPlaneParams parses the control-plane flags into controlplane.Params.
func controlPlaneParams(cmd *cobra.Command) (controlplane.Params, error) {
	configPath, err := cmd.Flags().GetString("config")
	if err != nil {
		return controlplane.Params{}, err
	}
	listenAddr, _ := cmd.Flags().GetString("listen")
	tokenEnv, _ := cmd.Flags().GetString("token-env")
	legacyTokenEnv, _ := cmd.Flags().GetString("legacy-token-env")
	requireWorkerTokens, _ := cmd.Flags().GetBool("require-worker-tokens")
	requireWorkerCerts, _ := cmd.Flags().GetBool("require-worker-certs")
	allowInsecure, _ := cmd.Flags().GetBool("allow-insecure-worker-auth")
	adminTokenEnv, _ := cmd.Flags().GetString("admin-token-env")
	caCert, _ := cmd.Flags().GetString("ca-cert")
	caKey, _ := cmd.Flags().GetString("ca-key")
	tlsHost, _ := cmd.Flags().GetString("tls-host")
	stateDir, _ := cmd.Flags().GetString("state-dir")
	maxEvents, _ := cmd.Flags().GetInt("central-max-events")
	aProvider, _ := cmd.Flags().GetString("analytics-provider")
	aDB, _ := cmd.Flags().GetString("analytics-db")
	aRetention, _ := cmd.Flags().GetInt("analytics-retention-days")
	alertsDB, _ := cmd.Flags().GetString("alerts-db")
	requireConsoleAuth, _ := cmd.Flags().GetBool("require-console-auth")
	policyStore, _ := cmd.Flags().GetString("policy-store")
	bundles, _ := cmd.Flags().GetString("bundles")
	bundleMaxAge, _ := cmd.Flags().GetDuration("bundle-max-age")
	bundleSeqFloor, _ := cmd.Flags().GetInt64("bundle-seq-floor")
	auditKeyFile, _ := cmd.Flags().GetString("admin-audit-key-file")
	auditNewSegment, _ := cmd.Flags().GetString("admin-audit-new-segment")
	dev, _ := cmd.Flags().GetBool("dev")
	metricsListen, _ := cmd.Flags().GetString("metrics-listen")
	backup, err := backupConfig(cmd)
	if err != nil {
		return controlplane.Params{}, err
	}
	if err := backup.Validate(stateDir); err != nil {
		return controlplane.Params{}, err
	}
	return controlplane.Params{
		Backup: backup, Version: version,
		ConfigPath: configPath, ListenAddr: listenAddr,
		TokenEnv: tokenEnv, LegacyTokenEnv: legacyTokenEnv, AdminTokenEnv: adminTokenEnv,
		RequireWorkerTokens: requireWorkerTokens, RequireWorkerCerts: requireWorkerCerts, AllowInsecureWorkerAuth: allowInsecure,
		CACert: caCert, CAKey: caKey, TLSHost: tlsHost, StateDir: stateDir,
		MaxEvents: maxEvents, AnalyticsProvider: aProvider, AnalyticsDB: aDB,
		RetentionDays: aRetention, AlertsDB: alertsDB,
		RequireConsoleAuth: requireConsoleAuth,
		PolicyStore:        policyStore,
		Bundles:            bundles, BundleMaxAge: bundleMaxAge, BundleSeqFloor: bundleSeqFloor,
		AdminAuditKeyFile: auditKeyFile, AdminAuditNewSegment: auditNewSegment,
		Dev: dev, MetricsListen: metricsListen,
	}, nil
}

// backupConfig reads the --backup-* flags. Validation (and so the error that
// names the flag) is BackupConfig.Validate's.
func backupConfig(cmd *cobra.Command) (controlplane.BackupConfig, error) {
	dir, err := cmd.Flags().GetString("backup-dir")
	if err != nil {
		return controlplane.BackupConfig{}, err
	}
	interval, _ := cmd.Flags().GetDuration("backup-interval")
	keep, _ := cmd.Flags().GetInt("backup-keep")
	include, _ := cmd.Flags().GetStringSlice("backup-include")
	return controlplane.BackupConfig{Dir: dir, Interval: interval, Keep: keep, Include: include}, nil
}

// newControlPlaneCmd builds the `control-plane` subcommand. The control plane
// serves allow/deny policy to data-plane workers and aggregates their analytics
// for a fleet dashboard. It is the same binary as the worker but a distinct
// role and process, so it can later be deployed on a separate host with no code
// change. It deliberately serves policy ONLY — secrets never cross this boundary.
//
// This command stays thin (rule C1 in #349): it parses flags into
// controlplane.Params and hands them to controlplane.Run, which owns all the
// wiring. That seam is also how the L1 harness boots a real control plane
// in-process on an injected listener.
func newControlPlaneCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "control-plane",
		Short: "Serve allow/deny policy to workers and aggregate fleet analytics.",
		Long: "Run Warden as a control plane: it serves allow/deny policy to " +
			"data-plane workers (which pull and hot-reload it) and ingests their " +
			"analytics into a fleet dashboard. Policy only — secrets never cross " +
			"this boundary. Provide --ca-cert/--ca-key to serve HTTPS with a cert " +
			"minted from that CA (workers trust it via controlPlane.caCert).",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := controlPlaneParams(cmd)
			if err != nil {
				return err
			}
			return controlplane.Run(cmd.Context(), cmd.OutOrStdout(), p)
		},
	}
	cmd.Flags().String("listen", "0.0.0.0:7070", "control-plane HTTP(S) listen address")
	cmd.Flags().String("legacy-token-env", "", "env var holding the shared bearer token workers may present next to their own worker tokens (the migration path off WARDEN_CP_TOKEN; unset = no shared token)")
	cmd.Flags().String("token-env", "", "deprecated alias of --legacy-token-env")
	_ = cmd.Flags().MarkDeprecated("token-env", "use --legacy-token-env")
	cmd.Flags().Bool("require-worker-tokens", false, "strict worker auth: accept per-worker wwt_ tokens only and reject the shared token (needs --state-dir, TLS unless --allow-insecure-worker-auth, and no --legacy-token-env)")
	cmd.Flags().Bool("require-worker-certs", false, "strict worker auth: accept worker certificates issued by the worker CA only (needs workerCA.enabled, --state-dir and TLS; cannot be combined with --require-worker-tokens or --legacy-token-env)")
	cmd.Flags().Bool("allow-insecure-worker-auth", false, "let --require-worker-tokens run without TLS (development only: tokens travel in clear text)")
	cmd.Flags().String("admin-token-env", "", "env var holding the control plane's own admin bearer for dashboard writes and /central/secrets (unset = they fall back to --legacy-token-env)")
	cmd.Flags().String("metrics-listen", "127.0.0.1:9464", "address of the control plane's own Prometheus /metrics listener, bound only when observability.enabled and observability.metrics.enabled are on (empty = not served; keep it on loopback or a private network: it is unauthenticated)")
	cmd.Flags().String("ca-cert", "", "CA cert to mint the server TLS cert from (enables HTTPS)")
	cmd.Flags().String("ca-key", "", "CA key to mint the server TLS cert from")
	cmd.Flags().String("tls-host", "localhost,127.0.0.1", "comma-separated SANs for the minted server cert")
	cmd.Flags().String("state-dir", "", "writable directory for the served/editable config (enables dashboard editing; seeded once from --config). Empty = edit --config in place")
	cmd.Flags().Int("central-max-events", 0, "central analytics store retention cap (0 = default)")
	cmd.Flags().String("analytics-provider", "sqlite", "fleet analytics store: sqlite (default, persistent + Query Builder) | memory (ephemeral)")
	cmd.Flags().String("analytics-db", "", "sqlite fleet analytics DB path (default: <state-dir>/warden-fleet.db, else ./warden-fleet.db)")
	cmd.Flags().Int("analytics-retention-days", 30, "prune fleet analytics events older than N days (0 = keep forever)")
	cmd.Flags().String("alerts-db", "", "sqlite alert store DB path (default: sibling of the analytics DB, named warden-alerts.db)")
	cmd.Flags().String("policy-store", controlplane.PolicyStoreFile, "where served policy comes from: file (default, the served YAML) | versioned (append-only versions in <state-dir>/warden-cp.db; requires --state-dir)")
	cmd.Flags().String("bundles", controlplane.BundlesDefault, "signed policy bundles on GET /policy. Unset = require when --state-dir, --policy-store=versioned and keys.enabled are all present (otherwise the legacy unsigned policy and a startup WARN naming what is missing). require = a request without the Accept header "+controlplane.BundleMediaType+" gets 406; offer = envelope for workers that send that header, legacy policy for the rest (use while pinning the fleet); off = legacy policy only, a temporary opt-out that logs a WARN. require and offer need --state-dir, --policy-store=versioned and keys.enabled")
	cmd.Flags().Duration("bundle-max-age", controlplane.DefaultBundleMaxAge, "how long a signed bundle is valid; the control plane re-signs every quarter of it (minimum 1h; with signed bundles on)")
	cmd.Flags().Int64("bundle-seq-floor", 0, "with --bundles offer|require, append a restore row at this seq at startup when the publish log is below it (after restoring a backup; 0 = never)")
	cmd.Flags().Bool("dev", false, "development mode: allows the non-production echo consent.store backend (it keeps no value; never use in production)")
	cmd.Flags().Bool("require-console-auth", false, "refuse to start unless console.auth is oidc (no open dashboard)")
	cmd.Flags().String("admin-audit-key-file", "", "admin audit signing key (default <state-dir>/cp-audit.key; the HMAC key sits beside it); used when console.adminAudit.enabled")
	cmd.Flags().String("admin-audit-new-segment", "", "key_id of a new admin audit signing key: start a new chain segment for it (manual rotation; no-op once the chain head is on that key)")
	cmd.Flags().String("backup-dir", "", "write scheduled backup sets of the CP state and served config here (empty = backups off; requires --state-dir; must not be inside it)")
	cmd.Flags().Duration("backup-interval", controlplane.DefaultBackupInterval, "time between scheduled backups (minimum 1h)")
	cmd.Flags().Int("backup-keep", controlplane.DefaultBackupKeep, "complete backup sets to keep (minimum 1)")
	cmd.Flags().StringSlice("backup-include", controlplane.DefaultBackupInclude, "what a backup set contains, from cp,alerts,config,fleet (fleet is opt-in)")
	// Offline subcommands (admin-audit is read-only over the CP state dir; backup
	// takes the state-dir lock and writes only under --backup-dir; restore takes it
	// and replaces the state dir's files; hash-password touches no state; keys
	// list/export are read-only, rotate writes without the lock and reset takes it; agent list is read-only and
	// agent register/update/disable/enable write without the lock, each in one
	// BEGIN IMMEDIATE transaction).
	cmd.AddCommand(newAdminAuditCmd(), newHashPasswordCmd(), newBackupCmd(), newRestoreCmd(), newControlPlaneTokenCmd(), newControlPlaneEnrollTokenCmd(), newControlPlaneWorkerCmd(), newControlPlaneBlockCmd(), newControlPlaneKeysCmd(), newControlPlaneCACmd(), newControlPlaneAgentCmd(), newControlPlaneAPIKeyCmd())
	return cmd
}
