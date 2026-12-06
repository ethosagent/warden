# Agent identity contract

**Contract v1.** This page is for people who build agent harnesses and
platforms. It says exactly which token to send to a Warden worker, how to send
it, what the worker does with it, and what a harness must never do.

**Versioning rule.** Later phases may add to Contract v1 (new optional headers,
claims, statuses or reasons), but they never change the meaning or spelling of a
v1 header or claim. A harness that follows this page keeps working when the
worker is upgraded.

Phase 1 is **attribution only**. A missing, expired or bad token never blocks a
request, and default-deny egress policy is unchanged: identity records *who*
made a request, it does not decide *whether* the request goes out.

Two tests keep this page honest: `go test ./internal/proxy -run
TestContractDocMatchesConstants` fails when a header, mode, status, reason,
event field or limit here drifts from the code, and `go test ./cmd/proxy -run
TestContractDocCommands` fails when a `warden identity` command shown here does
not parse against the real CLI.

Related: the reference identity provider is Dex
([`deploy/compose/dex/README.md`](../deploy/compose/dex/README.md), and the
operator guide [`docs/identity-dex.md`](identity-dex.md)), and the recipes index
[`docs/recipes/README.md`](recipes/README.md#per-user-identity).

A connection can also be attributed by the network it comes from, with no token: see
[source-IP zones](source-ip-zones.md). That is network trust, not authentication, and it
never satisfies `require` mode. A machine can also be identified by a TLS client certificate
at the proxy listener: see [client-certificate identity](client-cert-identity.md). That
authenticates the machine, not a user, and does not satisfy identity `require` mode either.

## Token

The token is an **OIDC ID token** for the end user, issued by the issuer the
worker trusts. It is a JWT; examples on this page show it only as
`eyJ...redacted`.

| Rule | Who enforces it |
|---|---|
| `iss` is byte-identical to the worker's `identity.issuer` (no trailing-slash or case folding) | Worker (reason `wrong_iss`) |
| `aud` contains the worker's `identity.audience` (a string or a list) | Worker (reason `wrong_aud`) |
| Signed with RS256 or ES256; every other `alg`, including `none` and HMAC, is refused | Worker (reason `alg_not_allowed`) |
| The key id (`kid`) is in the issuer's JWKS; the signature verifies | Worker (reasons `unknown_kid`, `bad_signature`) |
| `exp` and `iat` present; `exp` not passed, `nbf` (when present) reached, both with 60 s clock skew (`identity.clockSkewSeconds`, at most 300) | Worker (status `expired`; a future `nbf` is `invalid`/`malformed`) |
| `exp - iat` at most 1 h (`identity.maxTokenTTLSeconds` overrides) | Worker (reason `ttl_too_long`) |
| `azp`, when `identity.allowedAZP` is set, is one of the listed clients (a token without `azp` must then have exactly one `aud`) | Worker (reason `wrong_azp`) |
| `sub` is a non-empty string | Worker (reason `malformed`) |
| The raw token is at most 16 KiB | Worker (reason `too_large`) |
| ID-token lifetime of 1 h | Issuer configuration (Dex `expiry.idTokens: 1h`) |
| `email` present; it is kept lower-cased, and dropped when `email_verified` is false | Issuer configuration (scope `email`) |
| `groups` claim present (claim name from `identity.groupsClaim`, default `groups`) | Issuer configuration (scope `groups`); the worker keeps at most 64 groups of at most 256 bytes each and marks the list truncated otherwise |
| `sid` (session id) present | Issuer configuration |

**Identity is keyed on (iss, sub).** `sub` is the stable user id; `email` is a
display attribute only and must never be used as the key. With Dex, `sub`
encodes the connector id, so renaming a connector makes every user a new person.

**Audiences and clients.** The worker audience (`warden` in the reference
config) is a **data-plane-only** client: it never logs anyone in, has no
redirect URI, and only appears in `aud`. It is a different client from the
console client `warden-console`, which the control plane uses for admin SSO. A
console login token never carries `aud` `warden` (`warden-console` is not a
trusted peer of `warden`), and the console login accepts only `aud`
`warden-console`, so a harness token is never a console token and the reverse.
Workers should set `identity.allowedAZP: [agent-harness, warden-cli]` so only
the harness client and the CLI client can mint tokens the worker accepts.

### Getting a token (Dex)

Dex issues the token through cross-client trust: the `warden` client lists
`agent-harness` and `warden-cli` as `trustedPeers`, so those clients may ask for
`warden` in `aud`. Request these scopes:

```text
openid email profile groups offline_access audience:server:client_id:warden
```

`groups` and `offline_access` are required: without `groups` the token has no
groups claim, and without `offline_access` there is no refresh token and the
login ends when the 1 h ID token expires.

- **Harness platforms** use the confidential `agent-harness` client and their
  normal OIDC login (authorization code), then refresh server-side.
- **User machines** use the public device-code client `warden-cli` through the
  `warden identity` CLI:

```sh
warden identity login --issuer https://dex.example.com/dex --scopes audience:server:client_id:warden
warden identity status
warden identity token
warden identity logout
warden identity enroll --agent-id agent-1
```

`login` runs the RFC 8628 device-code grant and prints the verification URL and
code on stderr. `status` prints iss, sub, email, groups and exp, never the token.
`token` prints a valid ID token on stdout, refreshing it once it is past two
thirds of its lifetime; it never prompts. Settings come from flags, the
`WARDEN_IDENTITY_*` variables, or `identity.yaml` in the user config directory.
The default client id is `warden-cli` and the default audience `warden`.

**Agent mode.** `warden identity enroll --agent-id ID` writes an Ed25519 key
(PKCS#8 PEM, `0600`, in a `0700` directory; default
`<user config dir>/warden/agents/ID.key`) and prints only its public JWK, which
an operator registers for the agent. With `--agent-id` (or
`WARDEN_IDENTITY_AGENT_ID`), `token` and `status` exchange the user's ID token
at the control plane's `POST /oauth2/token` (`--token-endpoint` or
`WARDEN_IDENTITY_TOKEN_ENDPOINT`, required; `--cp-ca` or `WARDEN_IDENTITY_CP_CA`
for its TLS CA; `--agent-key-file`; `--subject-token-file` for a `0600` file
holding the ID token instead of the login cache) and print the Warden token, or
for `status` its sub, act.sub, cnf.jkt, scope and exp. Without `--agent-id`
nothing changes.

| Exit code | Meaning |
|---|---|
| `0` | Success |
| `1` | Any other error |
| `2` | Login is required |
| `3` | The issuer (or, in agent mode, the control plane) is unreachable and no valid token remains |
| `4` | The control plane refused the agent's token exchange (`invalid_client`, `unauthorized_client`, `invalid_grant`, ...) |

### Warden tokens (Phase 2)

A worker that pins the control plane's bundle keys (`controlPlane.bundleKeys`)
also verifies the **Warden tokens** the control plane's token service mints
(`typ` `wt+jwt`, signed with EdDSA or ES256). It takes everything it checks
them against from the last signed bundle it verified, and from nothing else: the
key set (bundle section `tokenJWKS`), the issuer (the signed `tokenIssuer`) and
the registered agents. It never fetches keys, and it never uses the control
plane id as the issuer.

| Rule | Reason when it fails |
|---|---|
| `typ` is `wt+jwt`; the header and payload parse | `malformed` |
| `alg` is EdDSA or ES256 and fits the key type | `alg_not_allowed` |
| `kid` is in the bundle key set | `unknown_kid` |
| The signature verifies | `bad_signature` |
| `iss` equals the bundle `tokenIssuer` byte for byte | `wrong_iss` |
| `aud` contains `warden-worker` (not the IdP audience) | `wrong_aud` |
| `sub`, `act.sub`, `sid`, `jti` and `cnf.jkt` are present | `missing_claim` |
| `exp - iat` at most 15 minutes | `ttl_too_long` |
| `exp` and `nbf` hold within `identity.clockSkewSeconds` | `expired`, or `malformed` for a future `nbf` |

Until the worker has applied a verified bundle, with no pinned keys (the legacy
wire), with a bundle that carries no `tokenIssuer` (the control plane mints no
Warden tokens) or no keys, a Warden token is `unverified` with reason
`jwks_unavailable`. A `tokenIssuer` that equals `identity.issuer` is refused: the
worker logs one error and verifies no Warden token until they differ. A token key
removed from the bundle stops verifying for every new request and CONNECT. A CONNECT
tunnel already established keeps the identity it verified until the token's `exp`
plus skew (at most about 15 minutes) for a raw tunnel; terminated traffic is re-checked on
every request (see [agent binding](#agent-binding-of-warden-tokens)).

A valid Warden token attributes the user (`sub`, `email`, `groups`) and, after the
[agent binding](#agent-binding-of-warden-tokens) checks, the agent. The
`token_type` label of the verify metric is `warden` for these tokens. How a
harness gets one is in the [token service guide](token-service.md).

**IdP tokens next to Warden tokens.** The worker routes by the token's `iss`:
the bundle's `tokenIssuer` goes to the Warden verifier, `identity.issuer` to the
IdP verifier, anything else is `invalid` with reason `wrong_iss`.
`identity.acceptDexTokens` decides whether IdP tokens are accepted at all: unset
means true when `identity.issuer` is set and false otherwise; `false` turns each
IdP token away as `invalid` with reason `unbound_token` (and then `identity.issuer`
and `identity.audience` are not needed for `attribute`). An accepted IdP token
is recorded with `token_type` `idp` and logs at most one deprecation warning an
hour.

## Transport

The worker reads the token from one of two headers. Both are proxy-only: the
worker strips `Proxy-Authorization` and `X-Warden-Identity` before forwarding, in
every mode including `off`, so the destination never sees the token.

**Primary: CONNECT `Proxy-Authorization`.** Send

```text
Proxy-Authorization: Basic base64("session:"+token)
```

on the CONNECT request. The user name is `session` (case-sensitive) and the
password is the token. `Proxy-Authorization: Bearer <token>` is accepted too.
Every common client sends the Basic form by itself from a proxy URL that carries
credentials:

```text
HTTPS_PROXY=http://session:<token>@<worker>:8080
```

In `attribute` mode, more than one `Proxy-Authorization` line, a different user
name, or any other scheme gives status `invalid` with reason `malformed`.

**Fallback: `X-Warden-Identity`.** Send

```text
X-Warden-Identity: Bearer <token>
```

on an HTTP request. The worker can read it **only where it terminates TLS** (a
worker with a CA, or a transparent listener that terminates). Inside a raw
tunnel the header is encrypted end to end and invisible, so harnesses must
prefer `Proxy-Authorization`. The header is used only when CONNECT carried no
token; more than one value, or a value that is not exactly one Bearer token, is
`invalid`/`malformed`.

**Attribution is bound per tunnel at CONNECT time.** The CONNECT token is
verified once, and every request inside that tunnel carries its result. Its
`exp` (plus skew) is re-checked on every request, so a long-lived tunnel turns
`expired` once the token lapses. A tunnel opened before a refresh keeps its
original token, so long-lived clients must recycle connections after a refresh.

**Conflict.** If a tunnel has a valid CONNECT identity and a request inside it
also carries a valid `X-Warden-Identity` for a different `sub`, the request gets
identity_status `conflict` and no user. In `attribute` mode the request still
proceeds; in `challenge` mode it is refused with `403` `identity_conflict` and
`Connection: close`.

**Only https through CONNECT.** The explicit-proxy listener speaks CONNECT
only. A plain `HTTP_PROXY` request (`GET http://...`) is not CONNECT and is
denied with reason `unsupported_protocol`, which is why `warden identity env`
leaves `HTTP_PROXY` unset unless you pass `--include-http`.

**Transparent mode.** A worker with `proxy.mode: transparent` has no CONNECT
listener, so there is no `Proxy-Authorization` to read: only `X-Warden-Identity`
on traffic the worker terminates carries identity, and a raw transparent tunnel
stays anonymous (status `none`). `warden identity env` and `warden identity exec`
set proxy variables, so they do not apply to a transparently intercepted agent.
With `proxy.mode: both`, CONNECT traffic is attributed as above and transparent
traffic as described here.

### Lifetimes and limits

All limits are constants in the worker, not config keys.

| Limit | Value | What happens past it |
|---|---|---|
| Raw token size | 16 KiB | Status `invalid`, reason `too_large`; the token is never parsed |
| CONNECT request line | 8 KiB | `414 URI Too Long`, deny reason `malformed_connect` (detail `request_line_too_long`) |
| Whole CONNECT preamble (request line, headers, blank line) | 64 KiB | `431 Request Header Fields Too Large`, deny reason `malformed_connect` (detail `headers_too_large`) |
| Time to deliver the CONNECT preamble | 10 s | Connection dropped |
| One token verification | 2 s | Status `unverified`; the request is never held longer |
| Clock skew on `exp`/`nbf` | 60 s (default) | Status `expired` |
| Token lifetime `exp - iat` | 1 h (default) | Status `invalid`, reason `ttl_too_long` |

A 16 KiB token base64-encoded in Basic credentials is about 22 KiB, so it fits
in the 64 KiB preamble.

## Modes and statuses

### Modes

The mode is set per worker in `identity.defaultMode` and per agent in
`agents[].identity` (the agent's value wins). An empty value means `off`.

| Mode | Behaviour |
|---|---|
| `off` | Default. No token is read or verified. Events, logs and metrics are byte-identical to a worker without identity. |
| `attribute` | A presented token is verified and the result recorded on every event. Nothing is ever blocked. Needs `identity.issuer` and `identity.audience`. |
| `challenge` | Like `attribute`, but a CONNECT without a valid token is refused with a `407` that carries a sign-in URL (see [Challenge mode](#challenge-mode-407-with-a-sign-in-url)). Needs `identity.issuer` and `identity.audience`; `identity.signIn.clientID` must be in `identity.allowedAZP` when that list is set. |
| `require` | Phase 2. A CONNECT needs a valid Warden token bound to the worker's agent, or it is refused with a `407` that has no sign-in (see [Require mode](#require-mode)). An IdP token never satisfies it. |

`require` is served by a control plane (`agents[].identity` or
`identity.defaultMode` in the settings it distributes) and enforced by a
control-plane-managed worker. A standalone worker (no `controlPlane.endpoint`, or
`--local-only`) has no signed bundle to verify Warden tokens with, so it refuses
to start with `require` in its local YAML. A worker that does not advertise the
`identity/require-v1` heartbeat capability ignores the mode and keeps its
previous identity config.

### Statuses

In `attribute` mode every event carries one of these `identity_status` values.
`off` is the status of a request in mode `off`; it is never stored.

| Status | Meaning | Dashboard |
|---|---|---|
| `off` | Mode `off`; a token was presented but not read. Events are written without identity fields, so the stored identity_status is empty. | User column shows `—` |
| `none` | No token on the CONNECT or in the header. | `—` |
| `valid` | The token passed every worker check. The event carries the user fields. | User column shows the email (sub on hover); the request counts in Top users |
| `invalid` | The token failed a check; `identity_reason` says which. | `—` |
| `expired` | The token (or the tunnel's CONNECT token) is past `exp` plus skew. | `—` |
| `unverified` | The worker could not check the token in time (key set unavailable or the 2 s bound hit). In `attribute` mode it fails open to this status, never to a hang or a block; in `challenge` mode it fails closed (`407`, reason `unverified`). | `—` |
| `conflict` | Two valid identities with different `sub` on one request. | `—` |

### Reasons

`identity_reason` is one of a fixed set; raw token text and library error
strings never become a reason.

| Reason | Cause |
|---|---|
| `bad_signature` | The signature does not verify, or the key type does not fit `alg` |
| `wrong_iss` | `iss` differs from `identity.issuer` |
| `wrong_aud` | `aud` does not contain `identity.audience` |
| `wrong_azp` | `azp` is not in `identity.allowedAZP` |
| `unknown_kid` | The key id is not in the issuer's key set, as of a JWKS fetch that succeeded |
| `alg_not_allowed` | `alg` is not RS256 or ES256 |
| `malformed` | Not a parseable JWT, a missing `sub`/`exp`/`iat`, a future `nbf`, or a header in the wrong form |
| `too_large` | The token is over 16 KiB |
| `ttl_too_long` | `exp - iat` is over the maximum token lifetime |
| `jwks_unavailable` | The issuer's key set could not be fetched (status `unverified`): a cold cache, or a key id missing from the cached set while the latest refetch failed (it may be a rotated key). Cached key ids keep verifying |
| `wrong_nonce` | Console login only: the nonce does not match. Never seen on proxied traffic |
| `missing_claim` | A Warden token without `sub`, `act.sub`, `sid`, `jti` or `cnf.jkt` |
| `unbound_token` | An IdP token on a worker that does not accept them (`identity.acceptDexTokens` false), and in `require` mode every IdP token |
| `reserved_subject` | An IdP token (accepted by a worker outside `require` mode) whose `sub` starts with `svc:`. That namespace is the service principals the token service issues for headless agents; the token service refuses it at exchange and a worker refuses it on a raw IdP token, so no user can present as one |
| `agent_unregistered` | Warden token, but the worker's bound agent is not in the bundle's registered agents (a derived id such as `agent:8080` matches only an identical registry id) |
| `agent_disabled` | Warden token, but the bound agent is disabled in the current bundle |
| `agent_mismatch` | Warden token whose `act.sub` is not the worker's bound agent |
| `cnf_mismatch` | Warden token whose `cnf.jkt` is not one of the bound agent's registered key thumbprints |
| `cert_binding_mismatch` | Warden token bound to a machine certificate (`cnf` `x5t#S256`) over a connection that did not present that certificate: another thumbprint, or no verified client certificate (a worker without `proxy.clientCerts` has none). Refused with `403 cert_binding_mismatch` in every identity mode. See [client-certificate identity](client-cert-identity.md#binding-a-token-to-a-machine-certificate) |

### Challenge mode: 407 with a sign-in URL

In `challenge` mode the worker does not just record who is asking, it asks. A
CONNECT whose identity is not `valid` (no token, `expired`, `invalid`, or
`unverified`) is answered with `407` **before** the block list, the policy check
and any dial, so nothing is reached and one deny event with reason
`identity_required` is recorded:

```http
HTTP/1.1 407 Proxy Authentication Required
Proxy-Authenticate: Basic realm="warden"
Content-Type: application/json
Cache-Control: no-store
Connection: close

{
  "error": "identity_required",
  "reason": "none",
  "sign_in": {
    "issuer": "http://localhost:5556/dex",
    "verification_uri": "http://localhost:5556/dex/device",
    "verification_uri_complete": "http://localhost:5556/dex/device?user_code=ABCD-EFGH",
    "user_code": "ABCD-EFGH",
    "device_code": "<opaque>",
    "token_endpoint": "http://localhost:5556/dex/token",
    "client_id": "warden-cli",
    "interval": 5,
    "expires_in": 300
  }
}
```

- `reason` is the status that was refused: `none`, `expired`, `invalid` or
  `unverified`. It is never token text or a library error.
- The `sign_in` object is an RFC 8628 device authorization the worker started at
  the issuer. The worker never polls for it and never holds a user token or
  refresh token. Concurrent CONNECTs from one agent share one authorization
  until 30 s before it expires, and starts are bounded by `identity.signIn.maxPending`
  and `identity.signIn.startsPerMinute`, so a retry loop cannot flood the issuer.
  Every URL in it is on the issuer's origin; anything else is dropped.
- When the worker cannot start one it still answers `407`, with no `sign_in`
  and `"sign_in_error": "issuer_unreachable"` or `"rate_limited"`. (A forwarder
  that drops an offer it does not trust relays `"sign_in_error":
  "untrusted_offer"`; see the client duties below. The worker never writes it.)
- A `401` and `WWW-Authenticate` are never written.
- Terminated tunnels: past the CONNECT token's `exp` plus skew, the next request
  gets `403` `{"error":"identity_expired"}` with `Connection: close` (an h2
  stream gets the `403` on the stream), and a second subject in
  `X-Warden-Identity` gets `403` `{"error":"identity_conflict"}`. The client
  reconnects and is challenged again. Without a CA (a raw tunnel) only the
  CONNECT check applies: the tunnel is not cut at `exp`.
- A transparent-only worker has no CONNECT to answer on, so it refuses to apply
  `challenge` and keeps its previous identity config (one warning). A `both`
  worker does not challenge its transparent leg.

Deny reasons: `identity_required` (the `407`), `identity_expired` and
`identity_conflict` (the `403`s above); they count in
`warden.blocked.total{reason}`. The counter
`warden.identity.signin.started.total{outcome}` (`started`, `reused`,
`rate_limited`, `issuer_unreachable`) counts sign-in requests.

#### In-tunnel challenge

Most agent runtimes never read the body of a `407` to a CONNECT (Node `fetch`
says `fetch failed`; Python `httpx` and `requests` raise a `ProxyError`), so the
user would not see the link in the agent's chat. A client that can hide the
offer from the agent asks the worker to send the challenge **inside the
tunnel** instead:

- **Request.** The CONNECT carries `X-Warden-Challenge: in-tunnel`. The worker
  reads it in the CONNECT header loop under the same bounds as
  `Proxy-Authorization` (the first line wins; the preamble limits apply). Any
  other value, or no header, means the `407` above, byte for byte.
- **When.** Challenge mode, a CONNECT whose identity is not `valid`, the header
  present, and a worker that terminates TLS (a CA is configured). A worker with
  no CA cannot answer inside a raw tunnel and sends the `407`.
- **Response head.** The worker starts or reuses the device authorization as
  for the `407` (same limits, same `warden.identity.signin.started.total`
  counter, one `identity_required` deny event), then answers
  `HTTP/1.1 200 Connection Established` with one extra header,
  `X-Warden-Sign-In: <base64url JSON of the sign_in object>` (RFC 4648 section 5,
  unpadded; the object is the one shown above, `device_code` included). When no
  authorization could be started (`issuer_unreachable`, `rate_limited`) the
  header is absent.
- **The tunnel.** The worker does the TLS handshake with the minted leaf for the
  CONNECT host (ALPN `h2` and `http/1.1`) and serves a challenge-only handler.
  It never dials upstream, never evaluates the policy and never swaps a secret.
  Every request gets the same answer, then the connection closes:

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json
Cache-Control: no-store
Connection: close

{
  "type": "error",
  "error": {
    "type": "identity_required",
    "code": "identity_required",
    "message": "Sign in to continue: http://localhost:5556/dex/device?user_code=ABCD-EFGH (code ABCD-EFGH). Then send your message again."
  },
  "sign_in": {
    "verification_uri": "http://localhost:5556/dex/device",
    "verification_uri_complete": "http://localhost:5556/dex/device?user_code=ABCD-EFGH",
    "user_code": "ABCD-EFGH",
    "expires_in": 300
  }
}
```

- `error.type` and `error.message` follow the OpenAI and Anthropic error shape,
  so an SDK or agent puts the message in front of the user. The status is `403`,
  never `401` (a `401` makes some SDKs refresh their own provider key).
- The body never holds `device_code`, `token_endpoint`, `client_id` or a token.
  The user code is shown on purpose: it is not a credential. Without an offer the
  message reads `Sign-in is not available right now (<outcome>). Try again in a
  moment.`, the `sign_in` object is absent and `sign_in_error` carries the
  outcome.
- HTTP/1.1: `Connection: close`. HTTP/2: the same `403` on each stream, then
  `GOAWAY` and close.
- Logs, events and metric labels never hold the offer, either code or a token;
  the deny event is the same `identity_required` as for the `407`.
- After the sign-in the next CONNECT carries the token and is admitted as usual.
  Retries before then reuse the pending authorization (30 s before it
  expires), so they start no new one.

**Client duties.** A client that follows the contract, on a `407` with a
`sign_in` object:

1. checks that `sign_in.issuer` and `sign_in.client_id` equal its own issuer and
   client, and ignores the challenge otherwise (a compromised worker must not
   make it poll a foreign issuer; the `warden` forwarder then relays the `407`
   without `sign_in` and with `sign_in_error` `untrusted_offer`);
2. shows `verification_uri_complete` (or `verification_uri` and `user_code`) to
   the user;
3. polls the token endpoint **of its own configured issuer** with the
   `device_code` (the worker's address for it may be an internal one), honouring
   `interval`, `slow_down` and `expires_in`;
4. stores the tokens and sends the ID token on every later CONNECT;
5. when a refresh fails with `invalid_grant`, deletes the cached login so the
   next CONNECT is challenged again.

`warden identity exec --challenge` does all of this. It dials the worker without
credentials when there is no login, prints `warden: sign in at <url> (code
<code>)` on stderr, runs the `--signin-notify` command (through `sh -c`, with the
URL in `WARDEN_SIGNIN_URL` and the code in `WARDEN_SIGNIN_CODE`, never a token),
polls once at a time, and relays the `407` to the agent **without the
`device_code`**.

A client that sends `X-Warden-Challenge: in-tunnel` also reads `X-Warden-Sign-In`
from the `200` head, **removes it before the agent sees the head**, runs the same
checks 1 to 5 on the decoded offer (bounded size; an offer it does not trust is
dropped, with no poll), and then splices the tunnel, where the agent reads the
`403` above. `warden identity exec --challenge-in-tunnel` (which implies
`--challenge`) asks for the in-tunnel challenge on every anonymous CONNECT; plain
`--challenge` keeps the `407` flow. A direct client without that header keeps the
`407`.

**Phase 1 trade-off.** An agent that talks to the worker directly, with no
forwarder, receives the whole body including `device_code`, and may implement
the same poll; any process that can read that `407` can also claim the login.
The ID token is a bearer token, not bound to the agent: whoever holds it can use
it until `exp` (at most 1 h). Phase 2's `require` mode closes this: it admits
only a Warden token minted for the agent.

### Require mode

In `require` mode the worker admits only a Warden token that verified against the
current signed bundle **and** bound to the worker's agent (see
[Agent binding](#agent-binding-of-warden-tokens)). The order on a CONNECT is: the
`agent_disabled` check (`403`), then identity, then the block list and the policy.
A CONNECT without such a token is answered with the challenge `407`, **before**
the block list, the policy and any dial, with no sign-in offer:

```http
HTTP/1.1 407 Proxy Authentication Required
Proxy-Authenticate: Basic realm="warden"
Content-Type: application/json
Cache-Control: no-store
Connection: close

{"error": "identity_required", "reason": "unbound_token"}
```

- `reason` is the verifier's reason (`unbound_token`, `agent_unregistered`,
  `agent_disabled`, `agent_mismatch`, `cnf_mismatch`, `cert_binding_mismatch`, `bad_signature`,
  `jwks_unavailable`, ...) or, with none, the status: `none`, `expired`,
  `invalid` or `unverified`. It is never token text or a library error.
- An IdP (Dex) token is `invalid` with reason `unbound_token` whatever
  `identity.acceptDexTokens` says: a require-mode worker builds no IdP verifier,
  so the token is refused by its issuer without being verified or any key being
  fetched. (A tunnel opened under another mode with an IdP token is refused the
  same way on its next request once the agent moves to `require`.)
- It fails closed. Before the first verified bundle, with an empty key set, or
  with an unregistered agent, no token verifies, so every CONNECT gets the `407`
  with reason `jwks_unavailable` or `agent_unregistered`. A bundle loaded from the
  opt-in bundle cache lifts this at restart without the control plane.
- One deny event with reason `identity_required` is stored per refusal, and
  `warden.blocked.total{reason}` and `warden.requests.total{decision="deny"}` count it.
- Terminated traffic (an h1 request, an h2 stream, a WebSocket upgrade, MCP over
  HTTP) is checked on every request against the current bundle. A request whose
  identity is not valid gets a JSON `403`: `{"error":"identity_expired"}` past the
  CONNECT token's `exp` plus skew; `{"error":"identity_conflict"}` when
  `X-Warden-Identity` names a different `sub` or `act` than the CONNECT identity;
  `{"error":"identity_required"}` for anything else (a key removed from the
  bundle, the agent disabled, a request with no CONNECT identity). `Connection:
  close` is set on h1, and an h2 stream gets the `403` on the stream. A `401` and
  `WWW-Authenticate` are never written, because after TLS termination a `401`
  looks like an upstream challenge and starts credential or OAuth discovery in
  MCP clients; MCP refusals are this plain JSON, with no JSON-RPC body.
- The block list and the default-deny policy, including identity-scoped entries
  evaluated with the Warden subject, still run after identity passes.
- Binding is **agent match plus key liveness**: the token's `act.sub` is the
  worker's agent, the agent is active and `cnf.jkt` is a registered key. It is
  **not** proof of possession; a token is a bearer credential.
- Dex (IdP) tokens are accepted only in `attribute` and `challenge` mode, never
  in `require`.

#### Closing sessions at token expiry (W-P2-WBND-09)

A Warden token lasts at most 15 minutes, but a raw tunnel (no CA), an upgraded
WebSocket, an h2 connection or an idle keep-alive is admitted once and no
per-request check sees it again. In `require` mode the worker therefore
registers every such session that carries a verified Warden token in the block
list's session registry with the token's `exp` and `kid`, and closes it:

| Session | Closed |
|---|---|
| Idle HTTP/1 keep-alive | at `exp` (one that is mid-request finishes that request first) |
| h2 connection | `GOAWAY` at `exp`: in-flight streams finish, new ones are refused; the connection is closed at `exp` plus skew at the latest |
| Raw tunnel, WebSocket | at `exp` plus `identity.clockSkewSeconds` |

Each closure writes one deny event with reason `identity_expired` and counts
`warden.blocked.total{reason="identity_expired"}` (the stored event carries
`identity_status=expired`) and one `warden_identity_verify_total{result="expired"}`. A connection is cut at its own CONNECT token's `exp`;
the client's reconnect then uses the newest token. A session that carries its
Warden token only in `X-Warden-Identity` (a transparent leg) is armed from the
first request that resolves to one. An HTTP/1 request still streaming at `exp`
finishes within the skew and is then force-closed.

After each applied bundle the worker also re-checks every armed
session against the bundle now in force and closes those whose binding no longer
holds: the signing key left the token JWKS (`unknown_kid`), the agent was
disabled (`agent_disabled`) or its key removed (`cnf_mismatch`). That closure is
one `identity_required` deny event whose stored `identity_status` is `invalid`
and `identity_reason` the check's reason, counted in
`warden_identity_verify_total`. Sessions opened before the agent moved to
`require` are swept at the next apply: one holding a Warden token that still
binds is armed, any other open tunnel, WebSocket or h2 connection is closed.
While an agent is in attribute mode nothing is armed, so those sessions see no
change. No v1 header, claim or status changes; this section only adds to
Contract v1.

## Agent binding of Warden tokens

A worker serves one agent (the id from `--agent-id`, then `central.agentID`, then
`worker.defaultAgentID`). After a Warden token's signature verifies, the worker
checks it against the registered agents of the **current** signed bundle, in this
order, and the first failure is the reason:

1. the worker's agent is not registered: `agent_unregistered`. A derived id is
   used as it is and matches only a registry entry with the identical id, so name
   the worker with `--agent-id` or `central.agentID`;
2. the agent is disabled: `agent_disabled`;
3. `act.sub` is another agent: `agent_mismatch`;
4. `cnf.jkt` is not one of the agent's registered key thumbprints: `cnf_mismatch`.

A token that also carries `cnf` `x5t#S256` (bound to a machine certificate) is checked
against the connection's client certificate first (`cert_binding_mismatch`), and is then
bound to the agent that certificate maps to instead of the worker's own agent in steps 1
to 4; see [client-certificate identity](client-cert-identity.md#binding-a-token-to-a-machine-certificate).

A failure gives status `invalid` and no subject. In `attribute` mode the request
continues as anonymous under policy, so identity-scoped allow entries deny with
`identity_required`; the block list still matches the parsed `sub` and `email`,
because a match can only deny. The check runs on every request, not once per
connection, against the snapshot applied by the latest long-poll, so removing a
key or disabling the agent ends the identity of an open CONNECT tunnel on its
next request, within one long-poll cycle.

The per-request re-check applies to terminated tunnels, on each HTTP/1 or h2
request. It also requires the signing key to still be in the bundle's token key
set (`unknown_kid`, for an emergency key removal) and the issuer to still match
(`wrong_iss`). In `challenge` mode a request that fails the re-check is answered
`403` `identity_required` with `Connection: close`, not served anonymously.

**Limit.** A raw tunnel (a worker without a CA) and an upgraded WebSocket are
bound at CONNECT or upgrade only and run until the token's `exp`. Closing those
sessions when binding stops holding belongs to `require` mode session closing
(W-P2-WBND-03 and W-P2-WBND-09).

**What this proves.** The token was minted for this worker's agent, and the key
it was minted for is still registered. The Warden token is a **bearer token bound
to the agent by `act.sub` and `cnf.jkt`**, not proof of possession: the worker
cannot tell who presents it, so anyone holding an unexpired token can use it from
that agent's listener until it expires. Replay of a stolen token is a documented
Phase 2 non-goal; proof of possession (agent mTLS, `cnf` `x5t#S256`) is a later
step. Real upstream credentials still never reach the agent. Binding is one agent
per worker; a second agent needs its own worker. Limit the exposure with the short
lifetime and by keeping the token out of the agent (the sidecar holds it), and cut
a leaked token by blocking the user, disabling the agent or an **emergency** token-key
rotation (`warden control-plane keys rotate --purpose token --emergency`; a normal rotation keeps the old key
valid for the overlap) (see [revoking access](token-service.md#revoking-access)).

## Observability

Event fields (on `/dashboard/api/traffic` and in the fleet view):

| Field | Set when |
|---|---|
| `identity_status` | Every event, in `attribute` and `challenge` mode |
| `identity_reason` | With a non-valid status that has a reason |
| `user_sub` | Status `valid` |
| `user_email` | Status `valid` and a verified email |
| `user_groups` | Status `valid` |
| `user_groups_truncated` | Status `valid` and groups were dropped for count or size |
| `user_sid` | Status `valid` and the token has `sid` |
| `user_act` | Status `valid` and the token is a Warden token: the agent it was minted for (`act.sub`) |
| `identity_token_type` | Status `valid` and the verifier says which kind: `warden` or `idp` |
| `identity_source` | Only while source-IP zones or client certificates are configured: where `agent_id` came from, `token`, `cert`, `zone` or `anonymous` (see [source-IP zones](source-ip-zones.md) and [client-certificate identity](client-cert-identity.md)) |
| `agent_id` | Every event when the worker has a resolved agent id: the agent that made the request (the token's `act.sub` for a valid Warden token, else the worker's agent) |
| `limit_rule` | The per-user limit rule that applied; empty until per-user limits are enabled |
| `user_token_provider` | The per-user OAuth provider involved in the request (swapped, or required by a JIT deny): the registered provider id, never a token or scope (not the LLM cost `provider`) |
| `user_token_retried` | The request was replayed once after an upstream 401 with a refreshed per-user token |

The unverified `sub` or `email` of an expired or invalid token is never stored.

Filter by user with `/dashboard/api/traffic?user=<sub or email>` (an exact
`sub` match or a case-insensitive email match). Filter by agent with
`/dashboard/api/traffic?act=<agent id>` (an exact `user_act` match; events
without a Warden token never match). `/dashboard/api/analytics`,
`/dashboard/api/endpoints` and `/dashboard/api/mcp` accept the same `?user=`
(at most 320 characters, no NUL). On the MCP view it narrows only the
event-derived data (calls, allowed/denied, first and last seen, findings,
servers): first and last seen come only from that user's events, never from the
gateway inventory (whose timestamps are fleet-wide). The inventory and observed
schema are per tool, not per user, so they only enrich the tools that user
called (presence, description, schema hash), and tools the user never called are
omitted. On a shown tool the schema `seenCount`, sensitivity and detector
evidence remain fleet-wide aggregates, not that user's.
The control plane's fleet store keeps
`user_act` and `identity_token_type` in the same-named columns; an older fleet
database gains them, empty, the first time it is opened, and events from older
workers store empty values. It also keeps `agent_id` and `limit_rule`: the fleet
traffic API returns them under the same `agent_id` and `limit_rule` keys as the
worker, and an older fleet database gains `limit_rule`, empty, on first open.

The control plane also keeps a per-user daily usage rollup in the fleet
database (table `user_usage_daily`, sqlite provider). Each row is keyed by
UTC day, `user_sub`, `agent_id` and `limit_rule`, and holds the email, request
count, deny count per reason and summed estimated cost. Only events with a
`user_sub`, or under the `anonymous` limit rule, are counted. The day is the
worker's event time in UTC; a future-dated event counts toward the control
plane's current UTC day. Rows are added in the same transaction as the event,
and only when the event was newly stored, so a worker retrying a batch never
counts twice. Duplicates are recognised by the event's sync id, which each
worker derives from a random id kept in its local database. The control plane
scopes it to the proxy id the worker authenticated as. A recreated local
database, or two replicas sharing a proxy id, therefore never has its events
dropped as duplicates. With per-worker credentials (an mTLS worker
certificate or worker tokens), one worker also cannot suppress another's
events. With the shared ingest bearer token, the proxy id is self-reported, so
this holds only as far as workers are trusted not to claim another's id. A
batch whose acknowledgement was lost while the control plane or a worker was
upgraded to this version can be counted twice, once (an over-count, never an
under-count).
Identifier values are bounded: `sub` is cut to 255 bytes, email to 320 and
`agent_id` to 128. Rule names use the agent-id charset: 1 to 64 bytes, a
letter or digit first, then letters, digits, `.`, `_`, `:` or `-`. A
`limit_rule` outside it is stored as `!invalid`, which never matches a
configured rule. The rollup keeps 35 UTC days,
whatever the events retention or `maxEvents`, so pruning events never changes
usage totals. It holds no URL, header, body or secret reference. It starts
empty when an older fleet database is upgraded: events stored before the
upgrade are not counted.

The worker counts every verification in the metric
`warden.identity.verify.total{result,reason,token_type}`, exported to Prometheus
as `warden_identity_verify_total`. `result` is the status and `reason` the reason
(`none` when there is none); `token_type` is `idp`, `warden` or `none` (see
[Identity metrics](control-plane.md#identity-metrics)). Alert on the share of non-valid results per worker
(one worker serves one agent), for example:

```text
sum by (instance) (rate(warden_identity_verify_total{result!="valid"}[15m]))
  / sum by (instance) (rate(warden_identity_verify_total[15m])) > 0.2
```

A rising share of `none` means a harness stopped sending tokens; `expired` means
it stopped refreshing; `unverified` means the worker cannot reach the issuer.

## Harness duties

A harness that sends identity must:

1. Keep the IdP login and the refresh token **out of the agent's reach**: in
   another uid, a sidecar, or the platform's backend, never in the agent's
   container, files or environment.
2. Give each user's agent processes **only that user's token**. One token per
   user; never share a token across users.
3. **Refresh before expiry** (the CLI refreshes at two thirds of the lifetime)
   and recycle proxy connections after a refresh.
4. Prefer `Proxy-Authorization` on CONNECT; use `X-Warden-Identity` only where
   the worker terminates TLS.

A harness must never put the token:

- in prompts or model context;
- in logs, traces or error reports;
- in argv (it shows in `ps`), including as a `--token` style flag value;
- in tool output returned to the model;
- in `curl -v` or other verbose output that echoes proxy credentials.

### Phase 1 limitation: a token in HTTPS_PROXY

`warden identity env` prints proxy variables that contain the token:

```sh
eval "$(warden identity env --worker 127.0.0.1:8080 --ca certs/proxy-ca.crt)"
```

That is convenient but limited, and tolerated only because Phase 1 is
attribute-only:

- any tool the agent runs can read `HTTPS_PROXY`, and so the token;
- the value is a snapshot that goes stale after about 1 h;
- the agent-to-worker hop carries it in plaintext inside the CONNECT, so that
  hop must stay on a private network.

A harness that already holds a token (for example from its own backend) can
render the same variables without the login cache, reading the token from stdin
(never from argv):

```sh
warden identity env --worker 127.0.0.1:8080 --token-stdin --format dotenv
```

`warden identity exec` removes the first two limits.

### warden identity exec

```sh
warden identity exec --worker 127.0.0.1:8080 --ca certs/proxy-ca.crt -- curl -sS https://api.example.com/
warden identity exec --worker 127.0.0.1:8080 --env OPENAI_API_KEY -- my-agent
warden identity exec --worker 127.0.0.1:8080 --ca certs/proxy-ca.crt --challenge -- my-agent
warden identity exec --worker 127.0.0.1:8080 --ca certs/proxy-ca.crt --signin-notify ./notify-signin.sh -- my-agent
```

`exec` starts a forwarder on loopback and runs the command with `HTTPS_PROXY`
pointing at it. The forwarder holds the user's ID token in memory, takes a fresh
token from the refreshing client for **every new CONNECT**, and sends it to the
worker as `Proxy-Authorization: Basic base64("session:"+token)`. The token is
never in the command's environment or argv; the command sees only a random
per-run credential (user `wx`) that is valid for the forwarder alone. A tunnel
opened before a refresh keeps its original token, so long-lived clients still
recycle connections.

**The child gets a least-privilege environment, not a copy of yours.** Warden's
architecture rule X3 forbids enumerating the process environment, and `exec`
turns that into a deliberate design: it looks up a fixed allowlist by name and
passes only those that are set:

`PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM`, `TMPDIR`, `TZ`, `LANG`,
`LC_ALL`, `LC_CTYPE`, `LC_NUMERIC`, `LC_TIME`, `LC_COLLATE`, `LC_MONETARY`,
`LC_MESSAGES`, `LC_PAPER`, `LC_NAME`, `LC_ADDRESS`, `LC_TELEPHONE`,
`LC_MEASUREMENT`, `LC_IDENTIFICATION`.

Then `exec` adds what it sets itself:

- `HTTPS_PROXY` and `https_proxy`: the loopback forwarder URL with the per-run
  credential;
- `NO_PROXY` and `no_proxy`: `localhost,127.0.0.1,::1`;
- `HTTP_PROXY` and `http_proxy`: only with `--include-http`;
- `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` and
  `NODE_EXTRA_CA_CERTS`: only with `--ca`.

Anything else, such as an API key the agent needs, reaches the child only when
named with the repeatable `--env NAME`. It takes a name only: `--env NAME=VALUE`
is refused so a value never sits in argv, and the proxy variables and
`WARDEN_IDENTITY_*` are refused because `exec` owns them. An inherited
`HTTPS_PROXY` is replaced, with a warning.

Without a login, `exec` runs the device-code login when stdin is a terminal;
otherwise it exits 2 without starting the command. With `--challenge` (implied by
`--signin-notify`) it starts without a login instead and lets a worker in
`challenge` mode ask for one, as described under
[Challenge mode](#challenge-mode-407-with-a-sign-in-url); against a worker that
does not enforce identity, such a request goes through unattributed. Its exit code is the
command's, or 128+N when signal N killed it.

**Same-uid limit.** A command that runs as the same user can still read the
identity cache file and, with `--agent-id`, the agent key (both are 0600 to
that user). Without `--run-as`, `exec` protects against leaks through the
environment, argv and logs and against stale tokens, but not against a hostile
command running as the same uid. Use `--run-as` (below) or run the command as
another user.

#### Phase 2 addendum: `--agent-id` and `--run-as`

```sh
warden identity exec --agent-id claude-code --worker 127.0.0.1:8080 --ca certs/proxy-ca.crt -- my-agent
sudo warden identity exec --agent-id claude-code --run-as 61001:61001 --worker 127.0.0.1:8080 -- my-agent
```

For an agent behind a worker in `require` mode, `exec --agent-id ID` sends the
agent's Warden token (see [Warden tokens](#warden-tokens-phase-2)) instead of
the user's ID token. It takes `--token-endpoint`, `--agent-key-file`,
`--cp-ca` and `--subject-token-file` (or their `WARDEN_IDENTITY_*` variables)
exactly as `token` does, and uses the same forwarder as `forward`: a token
renewal or a worker 407 drains tunnels opened with the old token, and a
CONNECT with no usable token gets a 503 with its reason in
`X-Warden-Forwarder-Reason`. Nothing else changes: the per-run loopback
credential, the child environment rules, signal forwarding and the exit codes
are the same, and no header or claim of Contract v1 changes. The Warden token,
the user's token and the key path never enter the command's environment, argv
or files.

- The first exchange happens before the command starts. If the control plane
  refuses it (`invalid_client` and the other denials), `exec` exits 4 and the
  command never runs. Without a login, `exec` runs the device-code login on a
  terminal and otherwise exits 2, as in Phase 1. A control plane that is
  unreachable or unavailable at start exits 3; once running, `exec` keeps
  retrying like `forward`.
- `--agent-id` cannot be combined with `--challenge`, `--challenge-in-tunnel`
  or `--signin-notify`: those ask the user to sign in for their own token.
- `--run-as UID:GID` (Linux only, `exec` must run as root) starts the command
  with exactly that numeric uid and gid and no supplementary groups, so a
  hostile command cannot read the agent key or the login cache. Use a
  dedicated uid and gid that nothing else runs as, not 65534 (`nobody`): other
  processes under the same uid could read the command's `/proc/<pid>/environ`
  and take the forwarder credential. The key, the subject token file and the
  cache directory must be owned by a different uid than the one in `--run-as`
  (for example root under `sudo`) and unreadable by that gid and by others;
  `exec` checks this before it starts anything and refuses otherwise. It also
  refuses `--run-as` when it is not root, on other platforms, and for a uid
  or gid of 0; a failed credential change stops the command from starting, and
  the command is killed if `exec` dies. Because HOME, USER, LOGNAME and SHELL
  describe the parent, a `--run-as` command does not inherit them; pass one with
  `--env NAME` if the command needs it.
- **Shared terminal.** A command that shares your terminal can inject keystrokes
  into it with the `TIOCSTI` ioctl, whatever its uid. Use Linux 6.2 or later
  with `sysctl dev.tty.legacy_tiocsti=0`, or run `sudo` with `use_pty`, or run
  `exec` without a terminal.

#### Headless addendum: `--headless`

```sh
warden identity exec --headless --agent-id batch-1 --token-endpoint https://cp.example.com/oauth2/token --worker 127.0.0.1:8080 -- my-agent
```

For an unattended machine (CI runner, batch worker, fleet sidecar) with no user to log in,
`--headless` (or `WARDEN_IDENTITY_HEADLESS=1`) on `exec`, `forward`, `token` or `status` gets the
agent's Warden token with the `client_credentials` grant: the agent key alone, no login, no
`--subject-token-file` (refused together with `--headless`). It needs `--agent-id` and
`--token-endpoint`, and an admin must have turned headless issuance on for that agent. The token
has the service owner as `sub`; see [Headless issuance](token-service.md#headless-issuance-unattended-machines).
The client renews at about 50% of the token's lifetime with a jittered backoff, serves the held token
until `exp` and then fails closed (a `503` with the reason, never a request without a token).
`forward --headless` refuses to start without `--client-credential-env`, on any `--listen` address: it holds a
service principal's token and no user stands behind it. Everything else (the forwarder, tunnels, child environment, `--run-as`, exit codes 3 and 4) is as
above.

### warden identity forward

`exec` serves one child. For a sidecar container that serves an agent in another
container, `warden identity forward` runs the same loopback forwarder as a
long-lived command. The agent sets `HTTPS_PROXY=http://sidecar:3128` once; the
token is added to each CONNECT in the sidecar and never enters the agent's
container.

```sh
warden identity forward --listen 0.0.0.0:3128 --worker warden:8080 --health-listen 127.0.0.1:3129 --client-credential-env FORWARD_CREDENTIAL
warden identity forward --agent-id claude-code --listen 0.0.0.0:3128 --worker warden:8080 --client-credential-env FORWARD_CREDENTIAL
```

Both examples listen on a non-loopback address, so both set `--client-credential-env`: without it any peer that can reach the port can use the token, and with it the agent must present that secret as the proxy password (`HTTPS_PROXY=http://wx:$FORWARD_CREDENTIAL@sidecar:3128`).

- It accepts CONNECT only (any other method gets 405) and dials only `--worker`,
  never the CONNECT target. A non-loopback `--listen` logs one startup warning.
- Without `--agent-id` it sends the user's ID token from the login cache. With
  `--agent-id` (and `--token-endpoint`, `--agent-key-file`, `--subject-token-file`
  as for `token`) it sends the agent's Warden token and renews it before it
  expires. A worker 407 forces one renewal and one retry before the 407 is passed on.
- With no usable token a CONNECT gets `503` and the reason in
  `X-Warden-Forwarder-Reason`: `login_required`, `cp_unreachable` or
  `exchange_denied` (`tunnel_limit` above `--max-tunnels`, default 512). The
  forwarder keeps retrying and never exits for these reasons, including during
  the minutes after a control plane creates its first token key.
- After a rotation, a tunnel opened with the old token is closed once it has
  carried no bytes for 2 s, and every tunnel is closed at its token's `exp`.
- `--client-credential-env NAME` requires clients to send that variable's value as
  the proxy password (user `wx`); it is never forwarded.
- `--health-listen` serves `GET /healthz`: `{"state": "valid|expiring|login_required|cp_unreachable|exchange_denied", "exp": "..."}`,
  status 200 while a token is held and 503 otherwise. It never shows a token.
- Logs are structured events on stderr (`tunnel_open`, `tunnel_close`,
  `token_rotated`, and each change of token state once); they hold a token
  fingerprint, never a token.

## Client compatibility

The worker never sends a `407` challenge, so a client must send
`Proxy-Authorization` **preemptively** on the CONNECT.

| Client | Preemptive Basic from proxy-URL credentials | Identity |
|---|---|---|
| curl | Yes | Works |
| Go `net/http` | Yes | Works |
| Python `requests` | Yes | Works |
| Node with `NODE_USE_ENV_PROXY=1` | Yes | Works |
| Node without `NODE_USE_ENV_PROXY=1` | Ignores `HTTPS_PROXY` | No traffic reaches the worker at all |
| Clients that send credentials only after a `407` | No | No identity in Phase 1 (status `none`); the request still proceeds |

Under `warden identity exec` the loopback forwarder does answer a missing
credential with `407`, so challenge-only clients work there.

Examples, after `eval "$(warden identity env ...)"` or under `warden identity
exec` (both set the CA variables when given `--ca`):

```sh
curl -sS https://api.example.com/v1/models
```

```python
import requests

# requests reads HTTPS_PROXY and REQUESTS_CA_BUNDLE from the environment.
print(requests.get("https://api.example.com/v1/models").status_code)
```

```sh
NODE_USE_ENV_PROXY=1 node -e 'fetch("https://api.example.com/v1/models").then(r => console.log(r.status))'
```

A token never appears in these commands; if you must show one in a ticket or a
log, write it as `eyJ...redacted`.

## Upgrading to Phase 2

Phase 2 adds agent-bound tokens, mTLS workers and the `require` mode. It adds to
Contract v1 and changes none of it: the `Proxy-Authorization` and
`X-Warden-Identity` headers, the `session` user name, the claims above and the
status and reason values keep their v1 meaning. `require` reuses the `407` body
(without `sign_in`) and the three `identity_*` deny reasons of `challenge` mode.
v1 Dex tokens must stay accepted for workers that already set `identity.issuer`,
so a harness that follows this page keeps attributing after the upgrade. `require`
turns `conflict` and the non-valid statuses into a 403 on terminated traffic, and
only for agents an operator moves to that mode.
