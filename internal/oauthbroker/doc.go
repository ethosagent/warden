// Package oauthbroker is the control plane's OAuth broker domain (feature
// "OAuth broker", P3): the provider registry built from consent.providers,
// the shared scope helpers, the stored token record and the metadata the CP
// keeps while a signed-in employee connects a third-party provider (Google,
// GitHub, ...) through an authorization code + PKCE flow. It runs only in the
// control plane. Workers never import it, never hold a provider client secret
// or a refresh token, and nothing here reaches /policy or the signed bundle.
//
// The CP database keeps only metadata. Tokens live in the CP-only consent
// store (secrets.UserGrantKey(userKey, provider)); no GrantStore type, field
// or column can hold an access token, a refresh token or a client secret
// (TestGrantStoreConformance pins it); TokenRecord is the one token-bearing
// type and is only ever written to the consent store. The one sensitive value
// stored is the PKCE code verifier of an in-flight browser attempt: it lives
// only in connect_attempts in the 0600 cpstate file for at most AttemptTTL,
// is deleted when the attempt is consumed, and never appears in a log line
// (Attempt's String, GoString and LogValue omit it).
//
// Three records, one GrantStore port:
//   - Pending: the long-lived intent "user U should connect provider P with
//     scopes S", shared with JIT (W-P3-JIT-01), which fills the request
//     columns the portal landing page shows. It ends granted, denied or
//     expired; Subscribe lets a waiter learn when.
//   - Attempt: one browser round trip to the provider, keyed by the SHA-256 of
//     the OAuth state and consumed once, like the SSO oidc_pending row, so a
//     retry or a second tab never overwrites another attempt.
//   - Grant: the per-(userKey, provider) row that says a token exists in the
//     consent store, in state connecting, active, reconsent_required or
//     revoked.
//
// Layout:
//   - provider.go, scopes.go, secret.go, token.go: the provider registry,
//     scope helpers, SecretResolver port and TokenRecord.
//   - store.go: the types, the GrantStore port, limits and errors.
//   - notify.go: Notifier, the in-memory Subscribe map stores embed.
//   - epoch.go: EpochBumper and WorkerCapsReader, the ports the control plane
//     implements so a revoke bumps a user's epoch (W-P3-PORT-05).
//   - sweeper.go: RunSweeper, the 1-minute loop over GrantStore.Sweep.
//   - broker.go, start.go: Broker and Start, the POST /connect/start logic
//     (checks, scope cap, PKCE attempt, authorization URL); the HTTP mapping is
//     the transport package oauthbroker/http.
//   - callback.go, exchange.go, locks.go, reconcile.go: Callback (GET
//     /connect/callback: single-use attempt, session user and browser binding,
//     block list, code exchange through the TokenExchanger port, scope cap, then
//     the write under GrantLocks: grant connecting, TokenRecord in the TokenVault
//     (consent.store), grant active, block re-check, pending completed), the
//     reconciler for grants stuck connecting and the hourly orphan count.
//   - adapters/exchange: the SSRF-safe TokenExchanger (SafeDialer, no proxy, no
//     redirects, 64 KiB cap, 10s).
//   - adapters/sqlite: the cpstate migrations oauthbroker/0001..0003 and the
//     SQLite GrantStore.
//   - oauthbrokertest: the conformance suite every GrantStore must pass (a
//     Postgres store for p5-postgres-ha runs the same suite).
//
// This package is the domain: it does no I/O and reads no clock. Time, entropy,
// the user key, the block list and the database are injected.
package oauthbroker
