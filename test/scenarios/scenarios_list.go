package scenarios

import (
	"slices"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/test/harness"
)

// All is the catalog: every scenario #350's harness runs in-process and #351
// runs on compose. One literal, no init() registration: adding a scenario means
// adding a line here, where a reviewer sees it.
var All = slices.Concat(
	[]Scenario{
		// The four ported integration tests (test/integration, pre-harness).
		{Name: "allowlisted_https_succeeds", Run: allowlistedHTTPSSucceeds},
		{Name: "non_allowlisted_blocked", Run: nonAllowlistedBlocked},
		{Name: "secret_swapped", Opts: swapOpts(), Run: secretSwapped},
		{Name: "decision_logging", Opts: swapOpts(), Run: decisionLogging},

		// The manual testing guide, automated (steps 6 is folded into the canary
		// sweep each of these ends with).
		{Name: "allow_with_swap", L2: true, Opts: swapOpts(), Run: allowWithSwap},
		{Name: "default_deny", L2: true, Run: defaultDeny},
		{Name: "swap_in_body", Opts: swapOpts(), Run: swapInBody},
		{Name: "dashboard_traffic_api", Run: dashboardTrafficAPI},
		{Name: "events_recorded", Opts: swapOpts(), Run: eventsRecorded},
		{Name: "refresh_secrets", Opts: swapOpts(), Run: refreshSecrets},
		{Name: "healthz", Run: healthz},
		{Name: "user_filter_api", Opts: []harness.Option{harness.Fleet(1)}, Run: userFilterAPI},
		{Name: "top_users_api", Opts: []harness.Option{harness.Fleet(1)}, Run: topUsersAPI},
		{Name: "fleet_agent_id", Opts: []harness.Option{harness.Fleet(1)}, Run: fleetAgentID},
		{Name: "user_usage_api", Opts: []harness.Option{harness.Fleet(1)}, Run: userUsageAPI},

		// Source-IP zones (#379): attribution by the socket's peer address
		// (longest prefix, forged forwarding headers ignored) and the strict
		// fence that refuses unmapped sources at accept. In-process only: a
		// second loopback source address is a property of the harness's dialer.
		{Name: "source_zone_attribution", Opts: sourceZoneAttributionOpts(), Run: sourceZoneAttribution},
		{Name: "source_zone_strict_deny", Opts: sourceZoneStrictOpts(), Run: sourceZoneStrictDeny},

		// Per-machine client certificates (#378): machines sharing one worker are
		// told apart by the certificate they present to the TLS CONNECT listener.
		// In-process only: proxy.clientCerts is local worker config.
		{Name: "client_cert_require", Opts: clientCertRequireOpts(), Run: clientCertRequire},
		{Name: "client_cert_attribute", Opts: clientCertAttributeOpts(), Run: clientCertAttribute},
		{Name: "client_cert_disabled_agent", Opts: clientCertDisabledOpts(), Run: clientCertDisabledAgent},
		// Registry-held machine certificates, live revocation and token binding.
		{Name: "client_cert_midflight_revocation", Opts: clientCertRegistryRequireOpts(), Run: clientCertMidflightRevocation},
		{Name: "client_cert_token_binding", Opts: clientCertRegistryAttributeOpts(), Run: clientCertTokenBinding},

		// Fail closed: the control plane is down when the worker boots.
		{Name: "fail_closed_at_boot", Opts: []harness.Option{harness.Fleet(1), harness.ControlPlaneDownAtBoot()}, Run: failClosedAtBoot},

		// Transparent interception (#376): the same decisions without any proxy
		// configuration — SNI/Host-gated listeners running the one pipeline.
		// In-process only: the levers (TransparentAgent, loopback port-0
		// interception listeners) are assembly-only; compose proves the mode on
		// real networks in the e2e suite.
		{Name: "transparent_tls_allow_with_swap", Opts: append(swapOpts(), harness.TransparentIntercept()), Run: transparentTLSServeAllowWithSwap},
		{Name: "transparent_tls_deny_parity", Opts: []harness.Option{harness.TransparentIntercept()}, Run: transparentTLSServeDeny},
		{Name: "transparent_plain_http_allow_with_swap", Opts: append(swapOpts(), harness.TransparentIntercept()), Run: transparentPlainHTTPAllowWithSwap},

		// Identity attribution (W-P1-VRFY-05): user tokens verified against the
		// in-process OIDC issuer fake, recorded on events, receipts and decision
		// logs. In-process only (the issuer fake and the settings write are).
		{Name: "identity_connect_h1", Opts: identityOpts(), Run: identityMatrix(idTransports[0])},
		{Name: "identity_connect_h2", Opts: identityOpts(), Run: identityMatrix(idTransports[1])},
		{Name: "identity_header_h1", Opts: identityOpts(), Run: identityMatrix(idTransports[2])},
		{Name: "identity_header_h2", Opts: identityOpts(), Run: identityMatrix(idTransports[3])},
		{Name: "identity_svc_subject_attribute", Opts: identityOpts(), Run: identitySvcSubjectAttribute},
		{Name: "identity_svc_subject_challenge", Opts: challengeOpts(), Run: identitySvcSubjectChallenge},
		{Name: "identity_svc_subject_blocked", Opts: append(identityOpts(), harness.WithControlPlaneAdminToken(), harness.WithAdminAudit()), Run: identitySvcSubjectBlocked},
		{Name: "identity_raw_tunnel", Opts: identityOpts(), Run: identityRawTunnel},
		{Name: "identity_websocket", Opts: identityOpts(), Run: identityWebSocket},
		{Name: "identity_conflict", Opts: identityOpts(), Run: identityConflict},
		{Name: "identity_deny_attributed", Opts: identityOpts(), Run: identityDenyAttributed},
		{Name: "identity_mode_off", Opts: []harness.Option{harness.WithIdentity(config.IdentityModeOff)}, Run: identityOff},
		{Name: "identity_issuer_down", Opts: identityOpts(), Run: identityIssuerDown},
		{Name: "identity_transparent", Opts: append(identityOpts(), harness.TransparentIntercept()), Run: identityTransparent},
		{Name: "identity_hot_reload", Opts: identityOpts(), Run: identityHotReload},

		// Identity challenge mode (#558): a CONNECT with no valid identity gets a
		// 407 with a sign-in URL from the issuer fake's device endpoint.
		{Name: "challenge_no_token", Opts: challengeOpts(), Run: challengeNoToken},
		{Name: "challenge_valid_token", Opts: challengeOpts(), Run: challengeValidToken},
		{Name: "challenge_expired_token", Opts: challengeOpts(), Run: challengeExpiredToken},
		{Name: "challenge_invalid_token", Opts: challengeOpts(), Run: challengeInvalidToken},
		{Name: "challenge_unverified", Opts: challengeOpts(), Run: challengeUnverified},
		{Name: "challenge_issuer_down", Opts: challengeOpts(), Run: challengeIssuerDown},
		{Name: "challenge_singleflight", Opts: challengeOpts(), Run: challengeSingleflight},
		{Name: "challenge_rate_limit", Opts: challengeOpts(harness.WithSignIn(config.SignInSettings{StartsPerMinute: 1})), Run: challengeRateLimit},
		{Name: "challenge_foreign_url", Opts: challengeOpts(), Run: challengeForeignURL},
		{Name: "challenge_signed_in_next", Opts: challengeOpts(), Run: challengeSignedInNext},
		// The challenge inside the tunnel (#621): the agent's own chat shows the
		// link. In-process only: the forwarder and the issuer fake are.
		{Name: "challenge_in_tunnel", Opts: challengeOpts(), Run: challengeInTunnel},
		{Name: "attribute_unchanged", Opts: identityOpts(), Run: attributeUnchanged},
		{Name: "challenge_hot_reload", Opts: identityOpts(), Run: challengeHotReload},
		// Fail-open guard: only a worker without identity/challenge-v1 is flagged
		// while challenge mode is served.
		{Name: "challenge_fleet_flag", Opts: challengeOpts(harness.Fleet(1)), Run: challengeFleetFlag},

		// Console OIDC login (W-P1-SSO-03): a real login through the issuer fake
		// creates a session with the right cookie flags, and the session expires
		// by the control plane's clock. In-process only (issuer fake, fake clock).
		{Name: "console_oidc_login", Opts: consoleOpts(), Run: consoleOIDCLogin},
		// Console enforcement (W-P1-SSO-06): oidc starts, the shared bearer opens no
		// human route, and workers keep pulling /policy with it.
		{Name: "console_oidc_bearer_rejected", Opts: consoleOpts(), Run: consoleOIDCBearerRejected},
		// Consent portal sign-in (W-P3-CSIG-02): a portal login through the issuer
		// fake creates a portal_sessions row behind __Host-warden_portal (no
		// console session), and one without a refresh token creates nothing.
		{Name: "portal_login", Opts: portalOpts(), Run: portalLogin},
		// IdP link (W-P3-CSIG-03): a portal login writes the refresh token to the
		// persistent CP-only consent.store at warden-cp/idp/<userKey> and only a
		// Reference to idp_links; a re-login bumps the generation; a store outage
		// fails the login closed.
		{Name: "portal_idp_link", Opts: portalOpts(), Run: portalIdPLink},
		// Portal session (W-P3-CSIG-04): /portal/api/me and its CSRF token, no
		// console route for a portal cookie and no portal route for a console
		// session, CSRF/Origin-checked logout, admin list and revoke, and a
		// block that ends the portal session at once.
		{Name: "portal_session", Opts: portalOpts(), Run: portalSession},
		// OAuth broker start (W-P3-BRKR-03): POST /connect/start redirects to the
		// provider with PKCE S256, a state, the capped scopes and a bound cookie;
		// the state database holds only hashes and the verifier; a scope outside
		// the cap, a missing CSRF token or session, a blocked user and an eleventh
		// start in a minute write nothing.
		{Name: "connect_start", Opts: connectOpts(), Run: connectStart},
		{Name: "connect_callback", Opts: connectCallbackOpts(), Run: connectCallback},
		// Offboarding refresh job in observe mode (W-P3-OFFB-02): the scheduled
		// run rotates the stored IdP refresh token with a generation bump, and an
		// upstream refusal is recorded without touching the user's session.
		{Name: "portal_offboarding_refresh", Opts: portalOffboardingOpts(), Run: portalOffboardingRefresh},
		// OAuth broker account rules (W-P3-BRKR-08): the connected provider
		// account is recorded on the grant; one outside allowedAccountDomains or
		// not matching the signed-in user's email is refused, revoked at the
		// provider and stored nowhere, without touching a working grant.
		{Name: "connect_account", Opts: connectAccountOpts(), Run: connectAccount},
		// Blocked-user refusals (W-P3-OFFB-06): a blocked sub's portal session,
		// connect callback and fresh portal login are all refused, write
		// nothing, and the login leaves its audit row.
		{Name: "blocked_user_refusals", Opts: blockedUserRefusalsOpts(), Run: blockedUserRefusals},

		// Break-glass login (W-P1-OPS1-08): a real argon2id login opens a Secure
		// admin session with a signed row, an ERROR line and a Finding per
		// attempt; five failures lock an address out; disabled it is a 404.
		// In-process only (fake clock, state db).
		{Name: "breakglass_login", Opts: breakGlassOpts(), Run: breakGlassLogin},
		{Name: "breakglass_rate_limit", Opts: breakGlassOpts(), Run: breakGlassRateLimit},
		{Name: "breakglass_disabled", Opts: adminAuditOIDCOpts(), Run: breakGlassDisabled},
		// Degraded mode (W-P1-OPS1-09): with the issuer down at start the control
		// plane still serves workers, sign-in is 503 idp_unavailable and the
		// break-glass login works, loudly, with no integration configured.
		{Name: "breakglass_idp_down", Opts: append(breakGlassOpts(), harness.WithOIDCIssuerDown()), Run: breakGlassIdPDown},

		// Versioned policy store (W-P1-PVER-01): the first start imports the YAML
		// as version 1; a head written out of process reaches workers. In-process
		// only (it writes the control plane's state database).
		// Scheduled backups (W-P1-OPS1-06): a startup set, the next one past the
		// interval on the fake clock, pruning, no key files. In-process only.
		{Name: "backup_scheduled", Opts: backupOpts(), Run: backupScheduled},
		// Backup health (W-P1-OPS1-07): a failing runner raises backup_failed and
		// backup_stale Findings in the alert store while /policy keeps serving, and
		// /dashboard/api/setup shows the status to admins only.
		{Name: "backup_failure_findings", Opts: []harness.Option{harness.WithBackupUnwritable()}, Run: backupFailureFindings},
		{Name: "backup_status_admin_only", Opts: []harness.Option{harness.WithConsoleOIDC(), harness.WithBackup()}, Run: backupStatusAdminOnly},
		{Name: "backup_status_disabled", Opts: consoleOpts(), Run: backupStatusDisabled},
		// On-demand backup (W-P1-OPS1-11): POST /dashboard/api/backup is an
		// audited admin action; 404 without --backup-dir. In-process only.
		{Name: "backup_trigger_admin", Opts: backupTriggerOpts(), Run: backupTriggerAdmin},
		{Name: "backup_trigger_disabled", Opts: backupTriggerDisabledOpts(), Run: backupTriggerDisabled},
		// Verified restore (W-P1-OPS1-04): the control plane's own backup set
		// restores into an empty state dir; a running control plane's state dir
		// and a tampered set are refused. In-process only.
		{Name: "restore_verified", Opts: restoreOpts(), Run: restoreVerified},

		{Name: "policy_store_versioned", Opts: policyStoreOpts(), Run: policyStoreVersioned},
		// Initial import (W-P1-PVER-07): version 1 by system:import plus one
		// audit row, enforcement unchanged, nothing more after a restart.
		// In-process only (it reads the CP state dir).
		{Name: "policy_store_initial_import", Opts: policyImportOpts(), Run: policyStoreInitialImport},
		// Block-list store (W-P1-BLOCK-03): a block written through BlockStore by
		// another process reaches the served policy (sub/email only) and leaves on
		// removal. In-process only (it writes the CP state dir).
		{Name: "block_list_served", Opts: blockListOpts(), Run: blockListServed},
		// Block-list worker path (W-P1-BLOCK-09): a block made over the CP API
		// denies new CONNECTs on both workers, cuts open sessions and raises one
		// Finding per user. In-process only (issuer fake, fake clock).
		{Name: "block_list_connect", Opts: blockListFleetOpts(), Run: blockListConnect},
		{Name: "block_list_sessions", Opts: blockListSessionsOpts(), Run: blockListSessions},
		{Name: "block_list_finding", Opts: blockListFindingOpts(), Run: blockListFinding},
		// Block survival (W-P1-BLOCK-12): a block outlives a policy rollback, a
		// worker restart and a control-plane outage; an offline block lands once
		// the control plane returns; unblocking restores the pre-block ETag.
		// In-process only (state dir, issuer fake, fake clock, worker restart).
		{Name: "block_list_survives_rollback", Opts: blockSurvivalOpts(), Run: blockListSurvivesRollback},
		{Name: "block_list_survives_restart", Opts: blockSurvivalOpts(), Run: blockListSurvivesRestart},
		{Name: "block_list_survives_cp_outage", Opts: blockSurvivalOpts(), Run: blockListSurvivesCPOutage},
		{Name: "block_list_unblock_restores", Opts: blockSurvivalOpts(), Run: blockListUnblockRestores},
		// Block-list admin API (W-P1-BLOCK-11).
		{Name: "block_api_bearer", Opts: blockAPIBearerOpts(), Run: blockAPIBearer},
		{Name: "block_api_roles", Opts: blockAPIOIDCOpts(), Run: blockAPIRoles},
		// Console denial for blocked principals (W-P1-BLOCK-07): a block ends the
		// admin's session and refuses their next login (403, one audit row);
		// break-glass still opens the console. In-process only (it writes the CP
		// state dir and reads the session table).
		{Name: "blocked_principal_denied", Opts: breakGlassOpts(), Run: blockedPrincipalDenied},
		// Versioned publish (W-P1-PVER-02): dashboard policy and llmProviders
		// saves create versions authored anonymous that workers enforce.
		// In-process only (it reads the CP state dir).
		{Name: "policy_store_dashboard_publish", Opts: policyStorePublishOpts(), Run: policyStoreDashboardPublish},
		// Approvals default off (W-P2-APPR-01): no change_* table and no approvals
		// migration without console.approvals.enabled. In-process only (it reads
		// the CP state dir).
		{Name: "approvals_off_by_default", Opts: approvalsOffOpts(), Run: approvalsOffByDefault},
		// The two-person rule (W-P2-APPR-04): a widening draft is submitted by
		// one editor, replayed against fleet traffic, refused for its author and
		// applied by a second editor's approval; workers enforce the new
		// version. In-process only (console, admin audit and state dir).
		{Name: "approvals_two_person_rule", Opts: approvalsTwoPersonOpts(), Run: approvalsTwoPerson},
		{Name: "approvals_held_save", Opts: approvalsTwoPersonOpts(), Run: approvalsHeldSave},
		// The break-glass emergency apply (W-P2-APPR-07): a break-glass session
		// publishes a pending widening draft past the two-person rule, audited
		// before and after, with a critical approval_bypassed Finding; an OIDC
		// admin then reviews it. In-process only (console, break-glass, state dir).
		{Name: "approvals_emergency_apply", Opts: approvalsEmergencyOpts(), Run: approvalsEmergencyApply},
		// Block-list removals and widening agent edits are held for a second
		// admin (W-P2-APPR-08); adds, disables and narrowing edits stay direct.
		// In-process only (console, admin audit, state dir).
		{Name: "approvals_hold_removals", Opts: approvalsTargetsOpts(), Run: approvalsHoldRemovals},
		{Name: "approvals_block_enforcement", Opts: approvalsBlockEnforcementOpts(), Run: approvalsBlockEnforcement},
		// Scoped policy (W-P1-GPOL-10): with identity off a scoped entry loads
		// but allows nobody (identity_required); an unscoped entry still applies.
		{Name: "scoped_policy_fail_closed", Run: scopedPolicyFailClosed},
		// Per-request scoped decisions (W-P1-GPOL-10): each request, on h1 and
		// every h2 stream, is decided with its own verified subject; members are
		// forwarded, non-members and anonymous callers are denied.
		{Name: "scoped_policy_deferred_identity", Opts: identityOpts(), Run: scopedPolicyDeferredIdentity},
		// Replay of recorded identities (W-P1-GPOL-05): a candidate narrowing a
		// scoped rule names the affected user and counts anonymous apart.
		// Fleet flag (W-P1-GPOL-07): workers of this build advertise
		// grouppolicy/v1; only a legacy worker is flagged noGroupPolicy while
		// scoped rules are served.
		// An old worker (no grouppolicy/v1) with the judge on: the control plane
		// denies scoped-only hosts explicitly so the judge never decides them (#618).
		{Name: "scoped_policy_legacy_worker_denied", Opts: []harness.Option{harness.WithLegacyWireWorkers(), harness.WithAllowingFakeJudge()}, Run: scopedPolicyLegacyWorkerDenied},
		{Name: "scoped_policy_fleet_flag", Opts: []harness.Option{harness.Fleet(1)}, Run: scopedPolicyFleetFlag},
		{Name: "scoped_policy_replay_affected_users", Opts: identityOpts(), Run: scopedPolicyReplayAffectedUsers},
		// Per-entry rate buckets (#648): two rate-limited allow entries for one
		// host spend separate budgets, each with its own limit.
		{Name: "rate_entries_independent", Opts: rateEntriesOpts(), Run: rateEntriesIndependent},
		// Rate windows survive a policy publish (#820): a narrowing edit
		// mid-window does not refill an unchanged rated entry's budget.
		{Name: "rate_counters_survive_publish", Opts: rateCountersSurvivePublishOpts(), Run: rateCountersSurvivePublish},
		// Per-user rate limits (W-P3-PUL-09): every request is charged with its
		// own verified subject, so two users on one client have two budgets, a
		// token-less request uses the anonymous rule, and only the user over the
		// limit gets 429 user_rate_limited; events carry agent_id and limit_rule.
		{Name: "user_rate_limit", Opts: userRateLimitOpts(), Run: userRateLimit},
		// The control plane's own OTel metrics (#830): a clamped central ingest is
		// counted on the control plane meter, with no identity in any key.
		{Name: "cp_metrics_ingest_clamped", Opts: cpMetricsOpts(), Run: cpMetricsIngestClamped},
		// Per-user daily cost caps (W-P3-PUL-04): a streamed LLM answer is
		// priced from the relayed bytes; over the cap the user gets 403
		// user_cost_limited, another user keeps his budget, and a worker
		// restart reseeds the ledger from local events.
		{Name: "user_cost_cap", Opts: userCostCapOpts(), Run: userCostCap},
		// Per-user limits end to end (W-P3-PUL-10): two workers and one CP with
		// the fleet store; rate and cost denies, the anonymous bucket, the
		// CP-published costBlockedUsers on the second worker, the usage totals
		// and no judge calls for limit denials.
		{Name: "user_limits_e2e", Opts: userLimitsOpts(), Run: userLimitsE2E},
		// The same two scenarios with the fake clock starting at 23:45 UTC, so
		// the midnight guard's jump and the one-clock UTC day run every CI pass.
		{Name: "user_cost_cap_near_midnight", Opts: append(userCostCapOpts(), nearMidnightStart()), Run: userCostCap},
		{Name: "user_limits_e2e_near_midnight", Opts: append(userLimitsOpts(), nearMidnightStart()), Run: userLimitsE2E},
		// MCP subject seam (W-P1-GPOL-04): the verified subject reaches the MCP
		// gateway through RequestMeta without changing any verdict.
		{Name: "mcp_subject_seam_unchanged", Opts: mcpSubjectOpts(), Run: mcpSubjectSeamUnchanged},
		// Group-gated MCP tools (W-P1-GPOL-11): allowWhen.groups is decided with
		// the request's verified subject; non-members are denied mcp_tool_condition.
		{Name: "mcp_group_condition", Opts: mcpGroupOpts(), Run: mcpGroupCondition},
		// Configured chain-pattern subset (#814): mcp.chain.patterns selects which
		// built-in detectors run; an excluded pattern never fires.
		{Name: "mcp_chain_patterns_subset", Opts: mcpChainPatternsOpts(), Run: mcpChainPatternsSubset},
		// Dashboard editor round trip (W-P1-GPOL-08): groups/users saved through
		// /dashboard/api/policy come back normalized and scoped, an empty chip is a
		// 400, the worker enforces the rule and the GET lints a shadowing entry.
		{Name: "scoped_policy_dashboard_editor", Opts: identityOpts(), Run: scopedPolicyDashboardEditor},
		// Group-aware policy on the L1 harness (W-P1-GPOL-09): a {domain, groups}
		// entry and a group-gated MCP tool, served by the control plane and
		// decided per request. Every deny leaves the judge fake and the upstream
		// untouched; no allow lets an identity header reach the upstream.
		{Name: "groups_member_allowed", Opts: groupsOpts(), Run: groupsMemberAllowed},
		{Name: "groups_nonmember_denied", Opts: groupsOpts(), Run: groupsNonMemberDenied},
		{Name: "groups_anonymous_denied", Opts: groupsOpts(), Run: groupsAnonymousDenied},
		{Name: "groups_expired_denied", Opts: groupsOpts(), Run: groupsExpiredDenied},
		{Name: "groups_keepalive_mixed_users", Opts: groupsOpts(), Run: groupsKeepaliveMixedUsers},
		{Name: "groups_h2_per_stream", Opts: groupsOpts(), Run: groupsH2PerStream},
		{Name: "groups_no_ca_conditional", Opts: append(groupsOpts(), harness.WithoutProxyCA()), Run: groupsNoCAConditional},
		{Name: "groups_raw_bytes_conditional", Opts: groupsOpts(), Run: groupsRawBytesConditional},
		{Name: "groups_truncated", Opts: groupsOpts(), Run: groupsTruncated},
		{Name: "groups_mcp_tool_gated", Opts: groupsMCPOpts(), Run: groupsMCPToolGated},
		{Name: "groups_old_worker_denies", Opts: groupsMCPOpts(), Run: groupsOldWorkerDenies},
		{Name: "groups_policy_eval_affected_users", Opts: groupsOpts(), Run: groupsPolicyEvalAffectedUsers},
		// Version contract (W-P1-PVER-08): GET reports the head, If-Match names
		// it, a stale save is a 409 naming the author and is audited rejected.
		// In-process only (it reads the CP state dir).
		{Name: "policy_if_match_conflict", Opts: policyContractOpts(), Run: policyIfMatchConflict},
		// Policy history (W-P1-PVER-03): list, diff and a rollback that creates
		// a new version workers enforce, audited as policy.rollback. In-process
		// only (it reads the CP state dir).
		{Name: "policy_history_rollback", Opts: policyHistoryOpts(), Run: policyHistoryRollback},
		// Mirror and drift (W-P1-PVER-05): a save is mirrored into the served
		// YAML; a hand edit is never served, shows as drift and is audited once.
		// In-process only (it edits the CP's file and reads its state dir).
		{Name: "policy_store_mirror_drift", Opts: policyMirrorOpts(), Run: policyStoreMirrorDrift},
		// Import/export CLI (W-P1-PVER-06): an exported version, edited and
		// imported while the control plane runs, reaches workers and is audited
		// as cli. In-process only (it writes the CP state dir).
		{Name: "policy_import_export", Opts: policyImportOpts(), Run: policyImportExport},
		// Fleet policy version (W-P1-PVER-10): a served-ETag change without a
		// Create is logged, and workers on head show its version.
		{Name: "policy_store_fleet_version", Opts: policyStoreOpts(), Run: policyStoreFleetVersion},
		// History panel (W-P1-PVER-04): a versioned save without If-Match is a
		// 428; one naming the head carries its message into the history.
		// In-process only (versioned store).
		{Name: "policy_save_if_match_required", Opts: policySaveIfMatchOpts(), Run: policySaveIfMatchRequired},
		// File mode saves without If-Match as before.
		{Name: "policy_file_mode_save_without_if_match", Run: policyFileModeSaveWithoutIfMatch},

		// Per-worker tokens (W-P1-WTOK-02): a bound token authenticates /policy,
		// heartbeat and ingest, its bound id is what the CP records, an
		// out-of-process revoke takes effect, and it opens no human route.
		// In-process only (it writes the CP state dir, fake clock).
		{Name: "worker_token_auth", Opts: workerTokenOpts(), Run: workerTokenAuth},
		// Worker token admin API (W-P1-WTOK-03): an admin mints (shown once),
		// lists and revokes tokens from the console; the fleet view shows how each
		// worker authenticates; create and revoke are audited. In-process only.
		{Name: "worker_token_admin_api", Opts: workerTokenAdminOpts(), Run: workerTokenAdminAPI},
		// Without console sign-in the API is read-only: writes answer use_cli.
		{Name: "worker_token_admin_use_cli", Opts: workerTokenOpts(), Run: workerTokenAdminUseCLI},
		// Agent registry admin API (W-P2-AREG-02): an admin registers, edits,
		// disables and enables agents from the console (If-Match revisions, 428
		// and 409), viewers read and cannot write, every write is one audit row
		// without key coordinates, a CSRF-less write is a denied row, and an
		// offline writer's agent shows up through the API. In-process only.
		{Name: "agent_registry_api", Opts: agentRegistryAPIOpts(), Run: agentRegistryAPI},
		// The Agents tab (W-P2-AREG-03): setup says agentRegistry, the console serves
		// the tab, a registered agent lists with its display name as plain text and
		// the worker whose heartbeat names it; a malformed agentID or mode is dropped.
		{Name: "agent_registry_console", Opts: agentRegistryConsoleOpts(), Run: agentRegistryConsole},
		// Without console sign-in the registry API is read-only (use_cli).
		{Name: "agent_registry_use_cli", Opts: agentRegistryUseCLIOpts(), Run: agentRegistryUseCLI},
		// No state dir: 503 state_dir_required; a worker dashboard answers 404.
		{Name: "agent_registry_no_state", Run: agentRegistryNoState},
		// Strict worker auth (W-P1-WTOK-04): --require-worker-tokens refuses the
		// shared token on the worker routes while the admin token keeps dashboard
		// and secret writes working; with no admin token both fail closed. Mixed
		// mode marks shared-token workers legacy and warns once per proxy id.
		// In-process only (state dir, fake clock).
		{Name: "strict_worker_auth", Opts: strictAuthOpts(), Run: strictWorkerAuth},
		{Name: "strict_worker_auth_no_admin_token", Opts: strictNoAdminOpts(), Run: strictNoAdminTokenFailsClosed},
		{Name: "legacy_worker_token_warning", Run: legacyWorkerWarning},
		// cp/ secret namespace reserved (W-P2-WCA-07): hidden from the list,
		// POST and DELETE refused with 403 reserved_key.
		{Name: "reserved_secret_namespace", Opts: strictAuthOpts(), Run: reservedSecretNamespace},
		// Per-user credential namespaces reserved (W-P3-CSIG-06): idp/, users/,
		// revoking/ and oauth-clients/ are hidden from the list and refused on
		// POST and DELETE with 403 reserved_key.
		{Name: "reserved_user_secret_namespaces", Opts: strictAuthOpts(), Run: reservedUserSecretNamespaces},
		{Name: "consent_store_vault", Opts: consentStoreVaultOpts(), Run: consentStoreVault},
		// Per-user bundle sections (W-P3-PUS-08): perUserSecrets and
		// userGrantEpochs are signed-bundle sections, value-free, absent from the
		// legacy wire and from a control plane with the feature off; a revoke
		// bump wakes a held long poll with a larger epoch. In-process only.
		{Name: "peruser_bundle_sections", Opts: consentStoreVaultOpts(), Run: perUserBundleSections},
		{Name: "peruser_bundle_sections_off", Opts: bundlesOfferOpts(), Run: perUserBundleSectionsOff},
		// Epoch bump on revoke and the usersecrets/v1 report (W-P3-PORT-05): the
		// adapter bump wakes a held long poll with the user key's epoch, lists the
		// connected workers lacking usersecrets/v1 and the fleet view flags them.
		{Name: "grant_epoch_revoke_report", Opts: consentStoreVaultOpts(), Run: grantEpochRevokeReport},
		// Held long-poll (W-P1-WTOK-09): a revoke out of process returns that
		// token's held /policy with 401 while another token's stays parked.
		{Name: "worker_token_longpoll_revoke", Opts: workerTokenOpts(), Run: workerTokenLongPollRevoke},
		// Scoped API keys (W-P2-APIK-02): a key revoked out of process (the
		// offline CLI path) is refused by the running control plane within one
		// 2s poll of its Index, with no audit row; a key reaches only the routes
		// whose scope it holds and never a worker route. In-process only.
		{Name: "apikey_offline_revoke", Opts: apiKeyOpts(), Run: apiKeyOfflineRevoke},
		{Name: "apikey_cli_revoke", Opts: apiKeyOpts(), Run: apiKeyCLIRevoke},
		{Name: "apikey_expiry_warning", Opts: apiKeyOpts(), Run: apiKeyExpiryWarning},
		{Name: "apikey_expiry_off", Opts: []harness.Option{harness.WithConsoleOIDC(), harness.WithAdminAudit()}, Run: apiKeyExpiryOff},
		{Name: "apikey_scopes", Opts: apiKeyOpts(), Run: apiKeyScopes},
		// Scoped API keys (W-P2-APIK-03): a console admin creates a key (the
		// plaintext once), the key reads, introspects and is refused a write,
		// then the admin revokes it and its next request is a 401.
		{Name: "apikey_management", Opts: apiKeyOpts(), Run: apiKeyManagement},
		// API Keys console tab (W-P2-APIK-04): the setup bootstrap carries the
		// scope -> minimum role list only with keys on; off, no apiKeys and a 404.
		{Name: "apikey_console_bootstrap", Opts: apiKeyOpts(), Run: apiKeyConsoleBootstrap},
		{Name: "apikey_console_off", Opts: []harness.Option{harness.WithConsoleOIDC()}, Run: apiKeyConsoleOff},

		// Admin audit gate (W-P1-AAUD-05): enabled, the control plane writes the
		// genesis entry and logs its key_id before serving. In-process only (it
		// reads the CP state dir).
		{Name: "admin_audit_enabled_genesis", Opts: adminAuditOpts(), Run: adminAuditEnabledGenesis},
		{Name: "admin_audit_offline_verify", Opts: adminAuditOpts(), Run: adminAuditOfflineVerify},
		// Admin audit middleware (W-P1-AAUD-02): an admin-bearer write in
		// console.auth none is one row for cp-admin-token; wrong bearers and worker
		// traffic write none. In-process only (it reads the CP state dir).
		{Name: "admin_audit_records_bearer_write", Opts: adminAuditBearerOpts(), Run: adminAuditRecordsBearerWrite},
		// In oidc mode a viewer's refused write is one denied row; no session, no row.
		// JSON admin stream (W-P1-JAUD-03): the checkpoint and an admin write are
		// warden.admin.v1 lines equal to the stored row. In-process only.
		{Name: "admin_audit_json_log_writes_lines", Opts: adminAuditJSONLogOpts(), Run: adminAuditJSONLogWritesLines},
		{Name: "admin_audit_records_viewer_denied", Opts: adminAuditOIDCOpts(), Run: adminAuditRecordsViewerDenied},
		// Login and logout events (W-P1-AAUD-07): a sign-in, a no-role sign-in and a
		// logout are one row each, for the verified user. In-process only (issuer
		// fake, CP state dir).
		{Name: "admin_audit_records_login_logout", Opts: adminAuditOIDCOpts(), Run: adminAuditRecordsLoginLogout},
		// Admin audit dashboard API (W-P1-AAUD-03): list, verify and pubkey over the
		// real chain, read-only (no row added); verify needs the admin bearer in none
		// mode and admin in oidc, where a viewer may read only the keys; with admin
		// audit off all three are 404. In-process only (they read the CP state dir).
		{Name: "admin_audit_dashboard_bearer", Opts: adminAuditBearerOpts(), Run: adminAuditDashboardBearer},
		{Name: "admin_audit_dashboard_roles", Opts: adminAuditOIDCOpts(), Run: adminAuditDashboardRoles},
		{Name: "admin_audit_dashboard_disabled", Opts: []harness.Option{harness.WithControlPlaneAdminToken()}, Run: adminAuditDashboardDisabled},
		// CP admin bearer (W-P1-WTOK-07): --admin-token-env opens dashboard writes,
		// the shared worker token does not, and the admin token opens no worker
		// route. In-process only (the compose stack sets no admin token yet).
		{Name: "cp_admin_token_separates_writes", Opts: cpAdminOpts(), Run: cpAdminTokenSeparatesWrites},
		// File-mode external edits (W-P1-AAUD-08): a hand edit of the served YAML
		// is served and recorded once as config.external_change; a dashboard save
		// is not. In-process only (it edits the CP's file and reads its state dir).
		{Name: "admin_audit_external_edit", Opts: adminAuditOpts(), Run: adminAuditExternalEdit},
		// Admin audit anchor (W-P1-AAUD-06): the chain head is logged as a
		// warden.admin.v1 checkpoint at startup and every 5 minutes of the CP's
		// clock. In-process only (fake clock, CP state dir).
		{Name: "admin_audit_checkpoint", Opts: adminAuditOpts(), Run: adminAuditCheckpoint},
		// Signing keys (W-P2-KEYS-02, W-P2-KEYS-07): keys.enabled creates an
		// active and a next key per purpose in the file store or the AWS
		// Secrets Manager backend and keeps them across a restart; a key store
		// that is down at startup never stops the control plane and signing
		// recovers with the store; the worker namespace cannot resolve a key
		// secret; a control plane without keys keeps no key table. Rotation
		// (W-P2-KEYS-03): a token key past its interval is retired and replaced
		// without a verify gap, and a restart after a downtime catches up on the
		// missed rotation. In-process only (they stop and start the CP and read
		// its state dir).
		{Name: "keys_file_store_restart", Opts: keysOpts(), Run: keysFileStoreRestart},
		{Name: "keys_backend_down_recovers", Opts: keysFlakyOpts(), Run: keysBackendDownRecovers},
		{Name: "keys_aws_store_restart", Opts: keysAWSOpts(), Run: keysAWSStoreRestart},
		{Name: "keys_rotate_on_schedule", Opts: keysRotationOpts(), Run: keysRotateOnSchedule},
		{Name: "keys_rotate_after_downtime", Opts: keysRotationOpts(), Run: keysRotateAfterDowntime},
		{Name: "keys_jwks_served_and_rotates", Opts: keysRotationOpts(), Run: keysJWKSServedAndRotates},
		{Name: "keys_jwks_unavailable_until_loaded", Opts: keysFlakyOpts(), Run: keysJWKSUnavailableUntilLoaded},
		// Token endpoint (W-P2-TOKX-03): with tokenService.enabled an agent's
		// private_key_jwt assertion plus a user's ID token exchange for a
		// short-lived Warden token that verifies against the served JWKS; every
		// refusal is an RFC 6749 error with a closed reason and no token; the
		// endpoint is 404 unless the block enables it; a missing signing key or
		// an unreachable IdP is a 503 with Retry-After. In-process only (fake
		// clock, CP state dir, issuer fake).
		{Name: "token_exchange_issues_token", Opts: tokenServiceOpts(), Run: tokenExchangeIssuesToken},
		{Name: "token_exchange_refusals", Opts: tokenServiceOpts(), Run: tokenExchangeRefusals},
		{Name: "token_headless_issuance", Opts: tokenServiceOpts(), Run: tokenHeadlessIssuance},
		{Name: "token_headless_worker", Opts: tokenHeadlessWorkerOpts(), Run: tokenHeadlessWorker},
		// Headless follow-ups (#818): owner budget, serviceGroups, presenting key thumbprint.
		{Name: "token_headless_owner_budget", Opts: tokenLimitsOpts(harness.WithTokenServiceOwnerRateLimit("5/minute")), Run: tokenHeadlessOwnerBudget},
		{Name: "token_headless_service_groups", Opts: tokenServiceOpts(), Run: tokenHeadlessServiceGroups},
		{Name: "token_headless_key_thumbprint", Opts: tokenServiceOpts(), Run: tokenHeadlessKeyThumbprint},
		// tls_client_auth for headless issuance (#818): the machine certificate of
		// #378 authenticates a client_credentials request; off by default.
		{Name: "token_headless_mtls", Opts: tokenHeadlessMTLSOpts(), Run: tokenHeadlessMTLSIssues},
		{Name: "token_headless_mtls_off", Opts: tokenHeadlessMTLSOffOpts(), Run: tokenHeadlessMTLSOff},
		// Token endpoint limits, records and retention (W-P2-TOKX-04).
		{Name: "token_exchange_rate_limited_per_agent", Opts: tokenLimitsOpts(harness.WithTokenRateLimit("", "5/minute", "")), Run: tokenExchangeRateLimitedPerAgent},
		{Name: "token_exchange_forged_agent_no_dos", Opts: tokenLimitsOpts(harness.WithTokenRateLimit("20/minute", "5/minute", ""), harness.WithTokenTrustedLoopbackProxy()), Run: tokenExchangeForgedAgentNoDoS},
		{Name: "token_exchange_events_recorded", Opts: tokenLimitsOpts(harness.WithAdminAudit()), Run: tokenExchangeEventsRecorded},
		{Name: "token_retention_purges", Opts: tokenLimitsOpts(harness.WithTokenEventRetention("24h")), Run: tokenRetentionPurges},
		{Name: "token_exchange_dashboard_disable", Opts: tokenServiceDashboardOpts(), Run: tokenExchangeDashboardDisable},
		// The identity client's agent mode (W-P2-RCP-01) against that endpoint.
		{Name: "identity_agent_exchange", Opts: tokenServiceOpts(), Run: identityAgentExchange},
		// The token-injecting forwarder (W-P2-RCP-02) in front of the real worker in require mode
		// against that endpoint: token injected, 407 -> refresh -> retry, rotation
		// drain, signer window and a disabled agent on /healthz.
		{Name: "identity_forwarder", Opts: identityForwarderOpts(), Run: identityForwarder},
		// The unattended client of headless issuance (#377): client_credentials, renewal at
		// 50% of the lifetime, backoff while the CP is not ready, fail closed once the agent is disabled.
		{Name: "identity_headless_client", Opts: identityForwarderOpts(), Run: identityHeadlessClient},
		{Name: "token_service_disabled_by_default", Opts: tokenServiceDisabledOpts(), Run: tokenServiceDisabledByDefault},
		// Admin revocation of token sessions (W-P2-TOKX-07).
		{Name: "token_session_revoke_one", Opts: tokenLimitsOpts(harness.WithAdminAudit()), Run: tokenSessionRevokeOne},
		{Name: "token_session_revoke_all", Opts: tokenLimitsOpts(harness.WithAdminAudit()), Run: tokenSessionRevokeAll},
		{Name: "token_session_revoke_retained", Opts: tokenServiceOpts(), Run: tokenSessionRevokeRetained},
		{Name: "token_session_routes_disabled", Opts: append(tokenServiceDisabledOpts(), harness.WithControlPlaneAdminToken()), Run: tokenSessionRoutesDisabled},
		{Name: "token_exchange_signer_unavailable", Opts: tokenServiceOpts(harness.WithFlakyKeyStore()), Run: tokenExchangeSignerUnavailable},
		{Name: "token_exchange_idp_unavailable", Opts: tokenServiceOpts(harness.WithOIDCIssuerDown()), Run: tokenExchangeIdPUnavailable},
		{Name: "token_exchange_idp_outage_during_rotation", Opts: tokenServiceOpts(), Run: tokenExchangeIdPOutageDuringRotation},
		{Name: "keys_cli_rotates_and_resets", Opts: keysRotationOpts(), Run: keysCLIRotatesAndResets},
		{Name: "workerca_degraded_then_ready", Opts: workerCAOpts(), Run: workerCADegradedThenReady},
		{Name: "workerca_enroll", Opts: workerCAEnrollOpts(), Run: workerCAEnroll},
		{Name: "workerca_enroll_off", Run: workerCAEnrollOff},
		// Worker certificate authentication and /control/renew (W-P2-WCA-04):
		// per-request verification on the three worker routes, SAN-bound ids,
		// hostile certificates refused with a 401, no cert on human routes, the
		// renewal lineage rule, and --require-worker-certs. In-process only.
		{Name: "workerca_cert_auth", Opts: workerCACertAuthOpts(), Run: workerCACertAuth},
		{Name: "workerca_renew", Opts: workerCACertAuthOpts(), Run: workerCARenew},
		{Name: "workerca_client", Opts: workerCACertAuthOpts(), Run: workerCAClient},
		{Name: "workerca_strict_certs", Opts: workerCAStrictCertsOpts(), Run: workerCAStrictCerts},
		// Worker certificate revocation (W-P2-WCA-05): the console route and the
		// offline CLI cut a worker off (401 on every worker route and renew, held
		// long-poll ended), and the pruner keeps rows still needed. In-process only.
		{Name: "workerca_revoke_api", Opts: workerCARevokeOpts(), Run: workerCARevokeAPI},
		{Name: "workerca_revoke_cli", Opts: workerCARevokeOpts(), Run: workerCARevokeCLI},
		{Name: "workerca_prune", Opts: workerCARevokeOpts(), Run: workerCAPrune},
		// Enrollment token admin API (W-P2-WCA-08): an admin mints a wet_ token
		// from the console, a worker enrolls once, and the token is never listed,
		// audited or logged in plaintext. In-process only (CP state dir).
		{Name: "workerca_enroll_admin", Opts: workerCAEnrollAdminOpts(), Run: workerCAEnrollAdmin},
		{Name: "keys_disabled_creates_nothing", Opts: []harness.Option{harness.WithBackup()}, Run: keysDisabledCreatesNothing},
		// Key rotation (W-P2-KEYS-06): rotate-key is refused while the control
		// plane runs, rotates offline once it is stopped (signed handover, new
		// key in place, old retired), and the control plane starts on the new
		// key and signs with it. In-process only (CP state dir, dir lock).
		{Name: "admin_audit_key_rotation", Opts: adminAuditOpts(), Run: adminAuditKeyRotation},
		// Offline agent registry CLI (W-P2-AREG-06): register and disable made
		// with the control plane running reach a second store handle within the
		// reload interval, each appends one cli audit row without key material,
		// a stale revision changes nothing. In-process only (CP state dir).
		{Name: "agent_registry_cli", Opts: agentRegistryCLIOpts(), Run: agentRegistryCLI},
		// Registered agents in the policy wire (W-P2-AREG-04): an out-of-process
		// register, disable and enable reach GET /policy within one reload tick
		// with a new ETag each time, and the wire carries only id, status and
		// thumbprints. In-process only (CP state dir).
		{Name: "agent_registry_policy_wire", Opts: agentRegistryPolicyWireOpts(), Run: agentRegistryPolicyWire},
		{Name: "agent_binding_kill_switch", Opts: agentBindingOpts(), Run: agentBindingKillSwitch},
		// Signed bundles (W-P2-SBND-02): --bundles=off answers the envelope
		// Accept header with the unchanged legacy policy; --bundles=offer signs
		// the served policy with the bundle key, moves the seq forward on a save,
		// a rollback and a token key rotation (which wakes a held long poll),
		// keeps the id and seq across a restart, and leaves the workers on the
		// legacy wire. In-process only (versioned store, keys, CP restart).
		{Name: "bundles_off_legacy_wire", Opts: bundlesOffOpts(), Run: bundlesOffLegacyWire},
		{Name: "bundles_offer_serves", Opts: bundlesOfferOpts(), Run: bundlesOfferServes},
		{Name: "bundles_default_requires", Opts: bundlesDefaultOpts(), Run: bundlesDefaultRequires},
		// An unsigned control plane asked for a signed bundle (#789): one
		// bundle_unsigned_requested Finding per worker, a fleet flag that clears
		// when the worker drops its pins. In-process only.
		{Name: "bundle_unsigned_ask", Opts: bundlesUnsignedAskOpts(), Run: bundleUnsignedAsk},
		// Agent binding, CP half (W-P2-WBND-06): the signed bundle names the token
		// issuer (never cpID), the served jkt equals the minted token's cnf.jkt,
		// and a registry change moves the bundle. In-process only.
		{Name: "bundle_token_binding", Opts: bundleTokenBindingOpts(), Run: bundleTokenBinding},
		{Name: "bundle_no_token_issuer_without_service", Opts: bundlesOfferOpts(), Run: bundleNoTokenIssuerWithoutService},
		// Signed bundles on the worker (W-P2-SBND-04): a pinned worker applies
		// only verified bundles and keeps the last one when the control plane
		// goes away; a pin that does not match the signer leaves it fail-closed
		// (never the unsigned wire); bundleExpiry=deny stops traffic once the
		// held bundle expires and a fresh bundle restores it. In-process only.
		{Name: "bundles_pinned_worker_enforces", Opts: pinnedWorkerEnforcesOpts(), Run: pinnedWorkerEnforces},
		{Name: "bundles_pinned_worker_unrelated_key_fails_closed", Opts: unrelatedPinsOpts(), Run: pinnedWorkerUnrelatedKeyFailsClosed},
		{Name: "bundles_pinned_worker_expiry_deny", Opts: pinnedWorkerDenyOpts(), Run: pinnedWorkerExpiryDeny},
		{Name: "bundles_pinned_worker_tampered_bundle", Opts: tamperedOpts(), Run: pinnedWorkerTamperedBundleKeepsLastKnownGood},
		// Warden token verification on the worker (W-P2-WBND-01): a pinned worker
		// takes token keys and issuer only from the verified bundle, so a minted
		// token verifies while a foreign key, a forged signature and a wrong
		// issuer are refused; a legacy-wire worker has no keys. In-process only.
		{Name: "warden_token_verify", Opts: wardenTokenVerifyOpts(), Run: wardenTokenVerify},
		{Name: "warden_token_legacy_wire", Opts: wardenTokenLegacyOpts(), Run: wardenTokenLegacyWire},
		// Agent binding of Warden tokens (W-P2-WBND-02): a token for the worker's
		// own agent is accepted, another agent's token and a rotated-away key are
		// refused (also on a tunnel already open), and a disabled agent is refused
		// on the next request of an open tunnel. In-process only.
		{Name: "warden_agent_binding", Opts: wardenAgentBindingOpts(), Run: wardenAgentBinding},
		{Name: "warden_agent_binding_challenge", Opts: wardenAgentBindingChallengeOpts(), Run: wardenAgentBindingChallenge},
		{Name: "warden_agent_binding_disabled", Opts: wardenAgentBindingOpts(), Run: wardenAgentBindingDisabled},
		// The boot pull's identity settings are in force from the first request
		// after a restart (identity block and this agent's agents entry), with
		// the boot bundle's token keys. In-process only (worker restart).
		{Name: "identity_boot_distributed_mode", Opts: identityBootOpts(), Run: identityBootDistributedMode},
		{Name: "identity_boot_distributed_agent", Opts: identityBootOpts(), Run: identityBootDistributedAgent},
		{Name: "identity_boot_from_cache", Opts: identityBootCacheOpts(), Run: identityBootFromCache},
		{Name: "identity_local_kept", Opts: identityLocalKeptOpts(), Run: identityLocalKept},
		{Name: "identity_cp_require_only", Opts: identityCPRequireOnlyOpts(), Run: identityCPRequireOnly},
		{Name: "identity_cp_other_agent", Opts: identityCPOtherAgentOpts(), Run: identityCPOtherAgent},
		// Identity require mode (W-P2-WBND-03): only the agent's Warden token is
		// admitted; no token and an IdP token get the 407, a header naming another
		// subject or agent is a 403 identity_conflict, and a restarted worker
		// enforces it from its first request.
		{Name: "identity_require_connect", Opts: identityBootOpts(), Run: identityRequireConnect},
		{Name: "identity_require_header_conflict", Opts: identityBootOpts(), Run: identityRequireHeaderConflict},
		{Name: "identity_require_boot", Opts: identityBootOpts(), Run: identityRequireBoot},
		{Name: "identity_require_session_expiry", Opts: identityBootOpts(), Run: identityRequireSessionExpiry},
		// Rollout guard (W-P2-WBND-07): a connected worker bound to the agent that
		// lacks identity/require-v1 makes the require save a 409 naming it; an
		// admin force goes through and the capable worker enforces.
		{Name: "identity_require_rollout_guard", Opts: append(identityBootOpts(), harness.WithAdminAudit()), Run: identityRequireRolloutGuard},
		// Bundle state in the fleet view and the worker's metrics (W-P2-SBND-05):
		// a pinned worker shows its bundle seq and pins and is not behind; a
		// tampered bundle shows as a rejection reason with the seq unchanged.
		{Name: "bundles_pinned_worker_fleet_state", Opts: tamperedOpts(), Run: pinnedWorkerFleetState},
		// Staged bundle key rotation (W-P2-SBND-07): stage, pin, activate and
		// retire against two workers with no rejected bundle, a mid-rotation
		// restart from the cache, and an activate gate that holds.
		{Name: "bundles_key_rotation_staged", Opts: bundleKeyRotationOpts(), Run: bundleKeyRotationStaged},
		// Last-known-good bundle cache (W-P2-SBND-06): a pinned worker restarted
		// with the control plane down enforces its cached bundle; a tampered
		// cache file leaves it fail-closed. In-process only.
		{Name: "bundles_cache_boots_from_cache", Opts: bundleCacheOpts(), Run: bundleCacheBootsFromCache},
		{Name: "bundles_cache_tampered_fails_closed", Opts: bundleCacheOpts(), Run: bundleCacheTamperedFailsClosed},
		// Warden credentials in agent egress (W-P2-APIK-06): a wak_ key or wwt_
		// token in a request body is flagged as credentials only with
		// dlp.wardenTokens on, and blocked only in enforce mode with a rule.
		// In-process only (DLP is wired through the harness's local policy).
		{Name: "warden_token_egress_off", Opts: wardenTokenOpts(config.DLPConfig{Mode: config.DLPModeMonitor}), Run: wardenTokenOff},
		{Name: "warden_token_egress_monitor", Opts: wardenTokenOpts(config.DLPConfig{Mode: config.DLPModeMonitor, WardenTokens: true}), Run: wardenTokenMonitor},
		{Name: "warden_token_egress_enforce", Opts: wardenTokenOpts(config.DLPConfig{
			Mode:         config.DLPModeEnforce,
			WardenTokens: true,
			Classes:      map[string]config.DLPClassDefault{"credentials": {Action: config.DLPActionBlock}},
		}), Run: wardenTokenEnforce},
	},
	// Canary across protocols x allow/deny; see canary.go.
	canaryScenarios(),
)
