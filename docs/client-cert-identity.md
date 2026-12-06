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
  mode: forward                   # or both; transparent-only has no CONNECT listener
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
    revoked: []                   # fingerprints refused although they chain to the bundle
```

The block is **local to the worker** (it names key files), like `proxy.mode`. It
is never served by the control plane. With no block the listener stays plain TCP
and nothing changes: no new event field, log line or metric.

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

A fingerprint match wins. Otherwise every URI and DNS SAN that matches must name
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
- **On a shared worker this means a Warden token is always a conflict over a
  certificate of another agent.** Warden tokens (including headless tokens) bind
  to the worker's own agent, so a token presented over a certificate mapped to any
  agent other than the worker's is `identity_conflict` in every identity mode, on
  the CONNECT and on a terminated request alike. Per-machine certificates therefore
  pair with user (IdP) tokens or no token. Binding a token to the machine's key
  with `cnf x5t#S256` is the planned follow-up.
- The block list, the agent kill switch, the denylist and default-deny all still
  run after identification. A certificate never allows a destination.

## Revocation and the kill switch

- A fingerprint in `revoked` is refused at the handshake of every new connection.
  Internally the revoked set is swappable at runtime and applies to connections
  already open on their next request; no production caller uses that yet (it is
  the seam for registry-fed revocation, see "Not yet covered").
- Disabling the mapped agent in the registry cuts only that machine: new
  connections get `agent_disabled`, and an open connection gets it on its next
  request. Other machines sharing the worker are unaffected.
- Limits of this release: a raw tunnel (no TLS termination) opened before a
  revocation or disable runs until it closes; there is no CRL/OCSP; editing
  `mappings` or `revoked` in the file needs a worker restart.

## Recipes

**Per-machine sidecar.** Each machine runs a local forwarder that holds the
client certificate and key and dials the shared worker with mTLS, tunnelling the
workload's traffic. The workload sees no credential and needs no token. Configure
the forwarder to trust the listener certificate's CA and point it at the worker's
proxy address.

**HTTPS proxy from the platform.** Where the platform already hands workloads a
client certificate (a service mesh, projected pod certificates), configure the
workload's proxy setting as `https://<worker>:<port>` and let its TLS stack present
the certificate. Transparent listeners are not covered in this release.

## What is recorded

`identity_source: cert` on events, decision logs and signed receipts says the
event's `agent_id` came from a verified certificate (`token`, `zone` and
`anonymous` otherwise; present while client certificates or zones are configured).
`warden.identity.source.total{result}` gains `cert_mapped`, `cert_anonymous` and
`cert_denied`; deny reasons also count in `warden.blocked.total{reason}`. No
certificate body, key or fingerprint reaches a log, an event or a metric label.

## Mixed-version fleets

A worker that can serve this advertises `identity/client-certs-v1`. The block is
local, so an older worker rejects the unknown `proxy.clientCerts` key at boot
rather than silently running without the fence; the capability shows which
workers can take the config.

## Not yet covered

- Registry-held thumbprints and live (poll-cycle) revocation, and CRL/OCSP.
- `cnf x5t#S256` binding of tokens to the connection's certificate.
- Client certificates on the transparent listeners.
- Maximum connection age for tunnels, and hot reload of the listener certificate.
