# Per-machine client-certificate identity

Many machines can egress through one Warden worker and still be told apart. Each
machine (or its local sidecar) connects to the worker's CONNECT listener over
TLS and presents a **client certificate**. The worker verifies it against your CA
bundle, maps it to an agent id and attributes every request on that connection to
that agent: in decisions, analytics events, signed receipts and the kill switch.

This is the middle rung of the identity ladder: a verified agent-bound token
first, then a verified client certificate, then a [source-IP zone](source-ip-zones.md),
then the worker's own agent. It identifies the **machine**, by key material the
workload never has to hold. It is not a user login.

```yaml
agents:
  - id: build-7
  - id: ci-runner

proxy:
  mode: forward                   # or both (the transparent listeners are then held to the block too)
  clientCerts:
    mode: require                 # off (default) | attribute | require
    serverCert: /etc/warden/listener.crt
    serverKey: /etc/warden/listener.key
    caBundle: /etc/warden/machine-ca.pem
    mappings:
      - fingerprint: "9f2c...64 hex..."          # SHA-256 of the DER certificate
        agent: build-7
      - uriSan: spiffe://corp.example/ns/ci/sa/runner   # SPIFFE-style, exact match
        agent: ci-runner
    agents: []                    # other agents this worker serves for registry certificates (below)
    revoked: []                   # fingerprints refused although they chain to the bundle
```

The block is **local to the worker** (it names key files), like `proxy.mode`. It
is never served by the control plane. The certificates themselves can also be
registered centrally, per agent, in the control plane's registry
([below](#registry-held-certificates)): the worker then maps and revokes them live,
with no edit to this file. With no block the listener stays plain TCP and nothing
changes: no new event field, log line or metric.

## Modes

| mode | A valid, mapped certificate | No certificate, untrusted, unmapped |
| --- | --- | --- |
| `off` | not requested (plain TCP) | not requested |
| `attribute` | attributes the connection | the connection continues, unattributed (`identity_source: anonymous`) |
| `require` | attributes the connection | the connection is **closed before any policy decision or dial**, with a deny event |

In both modes a certificate mapped to an agent that the registry has **disabled**
is refused (`agent_disabled`): the kill switch never depends on the mode.

Deny reasons in `require` mode:

| reason | When |
| --- | --- |
| `cert_required` | no client certificate was presented |
| `cert_untrusted` | the chain does not verify against `caBundle` (unknown CA, expired, not valid for client auth), or the fingerprint is in `revoked` (the log line's detail says which) |
| `agent_unregistered` | it verified but matches no mapping (or two of its SANs map to different agents) |
| `agent_disabled` | it maps to an agent disabled in the registry |

Enabling the block makes the CONNECT listener TLS-first. The worker peeks the
first byte: a TLS handshake goes to the certificate check; anything else is a
plaintext client. In `attribute` mode a plaintext CONNECT is served as an anonymous
connection (`identity_source: anonymous`); in `require` mode it is an audited
`cert_required` deny (detail `plaintext`) and the connection is closed unread.

A refused connection is closed after the TLS handshake with no HTTP response, so
a refused client sees a closed connection. A client that starts TLS but cannot complete it
(a bad signature, a stall) is dropped silently, like a client that vanishes
before sending its request line.

## Mapping a certificate to an agent

A mapping has exactly one selector, checked on the **verified** leaf only:

1. `fingerprint`: SHA-256 of the DER certificate, 64 hex characters. Strongest:
   pins one certificate.
2. `uriSan`: an exact URI SAN, for example a SPIFFE ID. Survives renewal.
3. `dnsSan`: an exact DNS SAN, case-insensitive, **no wildcards**.

A fingerprint match wins (the registry's thumbprints, then the local ones, see
[below](#registry-held-certificates)). Otherwise every URI and DNS SAN that matches must name
the same agent; two different agents is refused as `agent_unregistered`. Nothing
in a request (a header, a PROXY protocol line) can influence the mapping. The
chain is verified against `caBundle` with the client-auth key usage and the
worker's clock; TLS session resumption is off, so every connection proves its key.

External PKI works unchanged: point `caBundle` at your corporate CA, Vault PKI or
SPIRE trust bundle; no Warden-issued credential is needed. Every certificate the
bundle's CAs issue with client-auth usage chains, and corporate CAs often issue
serverAuth and clientAuth broadly. When the CA is shared, use a **dedicated issuing
CA** or the SPIRE trust bundle for `caBundle`, or map by `fingerprint` so only the
certificates you list are accepted.

## Does a certificate satisfy `identity` require mode?

**No.** `identity.defaultMode: require` demands a user's Warden token. A machine
certificate authenticates a machine, not a person, so it never satisfies that
mode, and identity-scoped allow entries (groups, users) still need a user token.
The certificate-based equivalent of require mode is `proxy.clientCerts.mode:
require`. The two compose: a user's token over an identified machine's connection
gives both the user and the machine.

## Tokens and certificates together

- An **IdP (user) token** carries no agent, so it never conflicts: the user is
  recorded, the agent comes from the certificate.
- A verified **Warden token** is bound to the worker's agent. If its agent differs
  from the certificate's, the CONNECT is refused with `identity_conflict`
  (403) before challenge, the block list, policy and any dial; the event is
  attributed to the certificate's agent. If they agree, the token is the source.
- **A Warden token is bound to the worker's own agent**, so over a certificate mapped
  to any other agent it is `identity_conflict` in every identity mode, on the CONNECT
  and on a terminated request alike. To serve a token and a certificate of another
  agent together, bind the token to the certificate with `cnf` `x5t#S256`
  ([below](#binding-a-token-to-a-machine-certificate)): such a token is bound to the
  agent its certificate maps to, and the two agree. Without that, per-machine
  certificates pair with user (IdP) tokens or no token.
- The block list, the agent kill switch, the denylist and default-deny all still
  run after identification. A certificate never allows a destination.

## Registry-held certificates

An admin registers a machine's certificate on its agent in the control plane's registry,
next to the agent's keys: `certThumbprints` is the SHA-256 of the certificate's DER
(64 hex characters, the same value as a `fingerprint` mapping; `openssl x509 -in
machine.crt -outform DER | sha256sum`), at most 16 per agent. It is an admin API
and console field of the agent ([control plane](control-plane.md#agent-registry-api)), audited
(the row names thumbprint prefixes, never the whole value), and **widening**: with
approvals on, trusting a certificate is held as a draft (`agent.cert_added`) until a
second admin approves. A certificate belongs to one agent, registry-wide.

The control plane serves each agent's thumbprints (`certs`) and its revoked ones
(`revokedCerts`) in `registeredAgents`, part of the signed policy of a bundle, so a
worker that pins bundle keys verifies them like the agent keys and applies them on
every poll, **with no restart**. A worker maps a verified certificate to the agent
that lists it, and a registry mapping needs no `proxy.clientCerts.mappings` entry (the
block then only needs the CA bundle and the listener certificate).

**Which agents a worker honours.** The registry lists every agent's certificates, but a
worker maps one only to an agent it is set up to serve: its own agent, the agents of its
local `mappings`, and the agents named in `proxy.clientCerts.agents`. A registry thumbprint
of any other agent does not map on that worker (`agent_unregistered` in `require` mode,
anonymous in `attribute` mode), and a token bound to it is refused (`agent_mismatch`). The
worker applies **its own** policy, identity mode and per-user limits to whatever it
attributes, so list an agent here only when this worker's configuration is right for it.
Registry-only deployments therefore name their machines' agents under `agents:`.

**Precedence with the local block.** The two sources merge:

1. **Revocation from either source wins.** A thumbprint in the local `revoked` list or in
   any agent's `revokedCerts` is refused at the handshake of new connections and on the
   next request of connections already open. Lifting a revocation in the registry does not
   lift a local one, and a local list never un-revokes a registry entry.
2. A fingerprint the registry maps beats the same fingerprint in a local mapping (the
   registry is the central, live source); then local `fingerprint` mappings; then the
   SAN mappings (local only).
3. The chain must verify against `caBundle` in every case: a registered thumbprint is a
   mapping, never trust.

**Revoke and remove are different.** *Revoking* a thumbprint (`revokedCertThumbprints`)
cuts new connections and open terminated ones on their next request. It is sticky: an
edit that omits it keeps it revoked, and only an explicit re-trust (listing it as
trusted again, which is held for approval) clears it. *Removing* a thumbprint from the
trusted list stops it mapping for new connections; a connection already open keeps its
identity until it closes. To cut an open connection, revoke.

An agent keeps at most 256 revoked thumbprints. At the ceiling a further revocation is
refused until some are dropped: `forgetRevokedCertThumbprints` in the agent PUT removes
them from the revoked list at once. That **un-revokes** them (a forgotten certificate that
still chains to the CA and maps by a SAN works again), so forget only certificates that
have expired or been retired. It is audited (`certsForgotten`, thumbprint prefixes) and,
with approvals on, held as a draft (`agent.cert_unrevoked`). A dashboard or a client that
predates these fields cannot drop them: an edit that does not send a list leaves it as
stored.

The agent's own kill switch is separate and always wins: disabling the agent in the
registry refuses its machine's new connections (`agent_disabled`) and its open ones on
the next request.

## Revocation and the kill switch

- A fingerprint in `revoked` (local), or a thumbprint in a registry `revokedCerts`, is
  refused at the handshake of every new connection (`cert_untrusted`, detail `revoked`) and
  on the next request of a terminated connection already open. The set is swapped on every
  applied policy, so a registry revocation lands within one poll cycle.
- Disabling the mapped agent in the registry cuts only that machine: new
  connections get `agent_disabled`, and an open connection gets it on its next
  request. Other machines sharing the worker are unaffected.
- Limits: a raw tunnel (no TLS termination) opened before a revocation or disable runs
  until it closes; there is no CRL/OCSP; editing the local `mappings` or `revoked` in the
  file needs a worker restart (the registry does not).

## Binding a token to a machine certificate

A Warden token can carry `cnf` `x5t#S256` (RFC 8705): the base64url SHA-256 of one
registered machine certificate. It closes the bearer gap: a stolen token is useless
without the machine's key.

- **Issuing.** The agent adds `x5t_s256=<thumbprint>` to its
  [token exchange](token-service.md). The control plane authenticates the agent by its
  key as usual, then checks the thumbprint is one the agent has registered and not
  revoked (otherwise `400 invalid_request`, `cert_not_registered`). The token service does
  not see the TLS connection the token will be used on; the worker enforces the binding
  where it is used. (A headless client_credentials grant, #377, would use the same
  parameter; it is not part of this release.)
- **Using it.** A worker with `proxy.clientCerts` on accepts the token only over a
  connection whose verified client certificate has exactly that thumbprint. Another
  thumbprint, or no verified certificate (including a plaintext CONNECT in `attribute`
  mode and a worker with client certificates off), is refused with `403`
  `cert_binding_mismatch`, in **every** identity mode and before the block list, the
  policy and any dial; it is also checked on terminated requests that present the token
  in `X-Warden-Identity`. The match is by thumbprint of a certificate that chained to
  `caBundle`, mapped to an agent or not.
- **Which agent.** A bound token is bound to the agent its certificate maps to, not to the
  worker's own, when the worker serves that agent (see
  [above](#registry-held-certificates)); otherwise it is refused as `agent_mismatch`. The
  worker's own policy and identity mode still apply to it. The worker checks `act.sub` and `cnf.jkt` against that agent's registry
  entry (`agent_mismatch`, `cnf_mismatch`, `agent_disabled` apply as usual). The event is
  attributed to that agent (`identity_source: token`), and the user the token names is
  recorded next to the machine. This is what lets one shared worker serve many machines,
  each with a token for its own agent.
- **Mixed fleets.** A worker that predates this feature (no
  `identity/client-cert-registry-v1`) ignores `x5t#S256` and treats a bound token as an
  ordinary bearer token, so the binding protects nothing there. The control plane flags
  every online worker without the capability while the registry holds any certificate;
  upgrade it, or keep bound tokens away from it.
- A token without `x5t#S256` is unchanged: bound to the worker's agent, and a conflict
  over another agent's certificate.

## Transparent listeners

With `proxy.mode: both` the same `proxy.clientCerts` block applies to the transparent
listeners ([transparent interception](transparent-interception.md)), where it can: the workload's own
TLS handshake is intercepted (the worker presents a certificate for the destination
name), and the :443 listener **asks for a client certificate in that handshake**.
Unlike the CONNECT listener, where a missing or untrusted certificate is refused before any
policy decision, here the SNI policy admit has already run when the certificate is checked:
a refusal is an audited close after the handshake. A
workload that is already configured with one by its platform (a service mesh, projected
pod certificates) presents it; the worker verifies it against `caBundle`, maps it and
attributes the connection exactly like a CONNECT client's, with the same modes, deny
reasons, registry thumbprints and revocation (an open intercepted connection is cut on
its next request). Session resumption is off on those handshakes.

What this cannot do, by design:

- **Plain HTTP on :80 carries no TLS, so it cannot present a certificate.** In `require`
  mode it is refused (`cert_required`, detail `plaintext`); in `attribute` mode it is served
  anonymous on the certificate rung. Route port-80 traffic through the per-machine sidecar,
  or use `attribute` mode.
- **In `attribute` mode every intercepted handshake carries a CertificateRequest.** A client
  that holds an identity in an OS certificate store may offer one, or prompt its user.
- **`require` mode applies to every transparent :443 connection**: a workload that has no
  certificate is closed after its handshake with an audited `cert_required`. The block's
  mode is one setting for both listeners.
- An interception is the worker acting as the destination, so a client certificate the
  workload holds for the real origin is presented to the worker, not the origin. Keep
  workloads that use origin client certificates out of transparent `require` mode.
- A transparent-only worker (`proxy.mode: transparent`) has no CONNECT listener and so still
  cannot take this block; use `both`, or the sidecar recipe below, which needs no
  transparent listener at all.

## Recipes

**Per-machine sidecar.** Each machine runs a local forwarder that holds the
client certificate and key and dials the shared worker with mTLS, tunnelling the
workload's traffic. The workload sees no credential and needs no token. Configure
the forwarder to trust the listener certificate's CA and point it at the worker's
proxy address.

**HTTPS proxy from the platform.** Where the platform already hands workloads a
client certificate (a service mesh, projected pod certificates), configure the
workload's proxy setting as `https://<worker>:<port>` and let its TLS stack present
the certificate. For transparent deployments see [Transparent listeners](#transparent-listeners).

## What is recorded

`identity_source: cert` on events, decision logs and signed receipts says the
event's `agent_id` came from a verified certificate (`token`, `zone` and
`anonymous` otherwise; present while client certificates or zones are configured).
A refused token binding is the deny reason `cert_binding_mismatch` (audit `schema_rev` 10).
`warden.identity.source.total{result}` gains `cert_mapped`, `cert_anonymous` and
`cert_denied`; deny reasons also count in `warden.blocked.total{reason}`. No
certificate body, key or fingerprint reaches a log, an event or a metric label.

## Mixed-version fleets

A worker that can serve this advertises `identity/client-certs-v1`; one that also
applies the registry's thumbprints and revocations advertises
`identity/client-cert-registry-v1`. The block is local, so an older worker rejects the
unknown `proxy.clientCerts` key at boot rather than silently running without the fence.
An older worker ignores `registeredAgents[].certs` and `.revokedCerts`; the control plane
flags a worker that advertises the first capability but not the second while the registry
holds any certificate (the fleet view's "client-cert registry: revocation not applied"),
because a registry revocation would not reach it. Upgrade it before relying on registry
revocation. A token bound to a certificate carries a claim an older worker's verifier does
not know: it treats the token as unbound, so serve bound tokens only from workers that
advertise `identity/client-cert-registry-v1`.

## Not yet covered

- CRL/OCSP.
- A headless token grant that issues `x5t#S256` without a user (#377); today the binding is
  requested in the user token exchange.
- Maximum connection age for tunnels, cutting raw tunnels opened before a revocation, and
  hot reload of the listener certificate.
