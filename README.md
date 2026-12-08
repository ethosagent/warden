<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/warden-logo-dark.svg">
    <img src="assets/logo/warden-logo.svg" alt="Warden — egress guardrail for AI agents" width="440">
  </picture>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
  <a href="https://github.com/ethosagent/warden/releases"><img src="https://img.shields.io/github/v/release/ethosagent/warden" alt="Release"></a>
  <img src="https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white" alt="Go 1.26+">
</p>

# Warden

**A default-deny egress proxy for AI agents. The agent can't bypass it, because it is the only route out of the network.**

## What Warden does

An AI agent that can reach the internet can leak data, follow a prompt injection to a hostile server, or spend your API budget. Warden removes that risk by sitting between the agent and the internet.

Every outbound connection goes through a Warden **worker** (the proxy process in front of an agent). The agent runs on a network with no other route out, so there is no way around the worker. For each request the worker:

- allows it only if your policy says so, and denies everything else;
- swaps the agent's **placeholder** tokens (meaningless strings such as `openai_secret_001`) for the real secrets, so the agent never holds a real credential;
- scans responses for prompt injection and leaked secrets;
- records who asked, which agent, and what happened.

A **control plane** (the central service that serves policy to many workers and shows a fleet dashboard) lets a team run many workers with SSO, roles, approvals and an audit trail.

Warden is for teams that run LLM agents (coding assistants, support bots, autonomous workflows) and need a security boundary that does not depend on the agent behaving well.

## Why Warden

- **It works below the agent.** The controls sit in the network path, so they hold even when the agent is prompt-injected, buggy or compromised. An SDK guardrail can be ignored. A network proxy can't.
- **Credentials never reach the agent.** Warden injects real tokens at the edge, per request. The agent holds only placeholders.
- **Default-deny.** Nothing leaves unless your policy allows it. There is no implicit allow and no fail-open.
- **It knows who did what.** Console sign-in uses SSO (Dex or any OIDC provider) with three roles. A worker can record the user and the agent behind each request, allow or deny by IdP group, and block a user across the whole fleet.
- **Identity is proven, not claimed.** Agents get 15-minute, agent-bound tokens from a token service. Workers and the control plane can talk over mTLS, and workers can be set to apply only signed policy bundles.
- **Changes are governed.** With admin audit on, every admin change goes in a signed audit log. Policy has history and rollback, and widening changes can require a second person to approve.
- **Agent-neutral.** Any harness that can use an HTTP proxy works: Claude Code, Codex, Cursor, OpenHands or your own. No SDK integration is needed.
- **Self-hosted and open.** One binary, your infrastructure, Apache-2.0.

<p align="center">
  <img src="assets/architecture.svg" alt="Warden architecture: an agent on an internal network reaches the internet only through a worker. The worker denies by default, verifies identity, terminates TLS, swaps secrets, scans and audits. A control plane serves signed policy over mTLS and runs SSO, approvals, the agent registry, the token service and the key manager." width="800"/>
</p>

## Setup

Get a request through Warden in about five minutes. You need **Go 1.26 or newer**, **OpenSSL** and **curl**. Docker is needed only for step 6 and for the recipes.

**1. Build the binary.**

```sh
git clone https://github.com/ethosagent/warden.git
cd warden
go build -o warden ./cmd/proxy
```

**2. Generate the proxy CA.** Warden presents certificates signed by this CA when it terminates TLS. The agent must trust the CA certificate. The key stays on the proxy.

```sh
scripts/gen-certs.sh
```

**3. Set a key.** The agent never sees this value. The quickstart policy swaps it in for the placeholder `openrouter_secret_001`. Warden refuses to start if the variable is unset. Any non-empty value works for this demo, because the model list is public.

```sh
export OPENROUTER_API_KEY="sk-or-v1-..."
```

**4. Start Warden.** It accepts agent traffic on `127.0.0.1:8080` and serves the dashboard on `127.0.0.1:9090`.

```sh
./warden run --config configs/config.openrouter.yaml
```

**5. In another terminal, send one allowed and one denied request.**

```sh
# Allowed: the agent sends the placeholder, Warden swaps in the real key.
curl -x http://127.0.0.1:8080 --cacert certs/proxy-ca.crt \
  https://openrouter.ai/api/v1/models \
  -H "Authorization: Bearer openrouter_secret_001"

# Denied: this destination is not on the allowlist. The answer is 403 Forbidden.
curl -x http://127.0.0.1:8080 --cacert certs/proxy-ca.crt \
  https://evil.example.com/
```

Open the dashboard at **http://127.0.0.1:9090/dashboard/** to see both decisions.

**What just happened.** `-x` makes `curl` use Warden as its proxy, and `--cacert` makes it trust the CA from step 2. `configs/config.openrouter.yaml` allows only `openrouter.ai`. A destination that is not listed goes to an optional LLM judge, which fails closed. The dashboard shows the decision, the placeholder reference and the status, never a real secret or a request body.

`listen`, `adminListen` and `tls.caCert`/`tls.caKey` can live in the config file (see `configs/config.example.yaml`). The flags `--listen`, `--admin-listen`, `--ca-cert` and `--ca-key` override them. The order is flag, then config key, then built-in default. For the full local walkthrough, see the [setup guide](docs/setup-guide.md).

### 6. Prove the isolation with Docker Compose

This stack runs a worker, a control plane and a demo agent that has **no route to the internet**.

```sh
# 1. Generate the CA into the directory the compose files mount.
#    The key stays 0600 and owner-only (never chmod 644): a one-shot ca-key-init
#    service copies it into a container-only volume owned by the warden user.
OUT_DIR=deploy/compose/certs ./scripts/gen-certs.sh

# 2. Start the proxy, the control plane and the isolated demo agent.
export OPENROUTER_API_KEY="sk-or-v1-..."   # lives with the proxy, never the agent
docker compose -f deploy/compose/docker-compose.yml -f deploy/compose/docker-compose.openrouter.yml up -d

# 3. Open a shell in the agent. If `curl` is not found yet, wait until
#    `docker compose logs agent` shows "Agent ready" (the agent installs curl first).
docker compose -f deploy/compose/docker-compose.yml -f deploy/compose/docker-compose.openrouter.yml exec agent sh

# Inside the agent. Works: the request goes through Warden, which swaps in the real key.
curl --cacert /etc/warden/certs/proxy-ca.crt https://openrouter.ai/api/v1/models \
  -H "Authorization: Bearer openrouter_secret_001"

# Inside the agent. Fails: there is no other route out.
curl --noproxy '*' --connect-timeout 5 https://openrouter.ai/api/v1/models

# Back on the host, when you are done: stop the stack and delete its volumes.
docker compose -f deploy/compose/docker-compose.yml -f deploy/compose/docker-compose.openrouter.yml down -v
```

The first `up` builds Warden from this checkout, which takes a minute or two. After a `git pull`, add `--build`.

Dashboards: worker **http://localhost:9090/dashboard/**, control plane (fleet) **https://localhost:7070/dashboard/**. The control plane uses the proxy CA, so your browser warns until you trust it.

This stack boots **allow-all** so you can watch every call first. The proof here is the second `curl`: the agent cannot reach the internet except through Warden. It is also **signed by default**: the control plane signs the policy it serves, and the worker applies only bundles that verify against the control plane's public key. To put your own service behind Warden, see [docs/docker-end-to-end.md](docs/docker-end-to-end.md).

## Recipes: run Warden behind a real agent

A recipe is a ready-made Docker Compose stack that puts a popular agent behind Warden. Pick one, generate the CA once (step 1 of the Compose demo), and bring it up.

| Agent | Stack | Bring it up | Agent UI | Warden dashboard |
|---|---|---|---|---|
| **[Ethos](docs/recipes/ethos.md)** | Node.js web UI and API | `docker compose -f deploy/compose/docker-compose.ethos.yml up` | http://localhost:3000 | http://localhost:9091/dashboard/ |
| **[Hermes](docs/recipes/hermes.md)** | Node.js, OpenAI-compatible | `docker compose -f deploy/compose/docker-compose.hermes.yml up` | http://localhost:9119 (login `admin` / `warden`) | http://localhost:9090/dashboard/ |
| **[OpenClaw](docs/recipes/openclaw.md)** | Node.js self-hosted assistant | `docker compose -f deploy/compose/docker-compose.openclaw.yml up` | http://localhost:18789/ | http://localhost:9090/dashboard/ |
| **[ZeroClaw](docs/recipes/zeroclaw.md)** | Rust, single binary | `docker compose -f deploy/compose/docker-compose.zeroclaw.yml up` | http://localhost:42617 | http://localhost:9090/dashboard/ |
| **[Claude Code](docs/recipes/claude-code.md)** | Native CLI, proven user identity | the three-file command below | none: run `claude` with `exec` | http://localhost:9094/dashboard/ |
| **[Codex CLI](docs/recipes/codex.md)** | Native CLI, proven user identity | the three-file command below | none: run `codex` with `exec` | http://localhost:9095/dashboard/ |

Claude Code and Codex need three compose files and a Dex login (see their recipe pages for sign-in). From the repo root, with the Dex placeholders loaded (`set -a; . deploy/compose/dex/.env.example; set +a`):

```sh
docker compose -f deploy/compose/docker-compose.control-plane.yml -f deploy/compose/docker-compose.identity.yml -f deploy/compose/docker-compose.claude-code.yml up -d --build claude-code
docker compose -f deploy/compose/docker-compose.control-plane.yml -f deploy/compose/docker-compose.identity.yml -f deploy/compose/docker-compose.codex.yml up -d --build codex
```

Every recipe also starts a control plane. Its fleet dashboard is at **https://localhost:7070/dashboard/**.

Notes:

- The first `up` builds Warden from this checkout (a minute or two). The latest published release, 0.3.0, cannot start the recipes. To use a published image newer than 0.3.0 instead, run `WARDEN_IMAGE=ethosagent/warden:<version> docker compose -f deploy/compose/docker-compose.ethos.yml up --no-build`.
- The Ethos, Hermes, OpenClaw and ZeroClaw recipes boot **allow-all**, so you see every call on the dashboard first and tighten the policy after. The Claude Code and Codex recipes run the worker in **require** mode: a request without a valid user and agent token gets `407`. They need a user login, so follow their pages for the sign-in step.
- Hermes: the API on port 8642 does not answer yet ([#844](https://github.com/ethosagent/warden/issues/844)). Use the dashboard on port 9119.
- The agent UI ports are published on every host interface ([#844](https://github.com/ethosagent/warden/issues/844)). Run these recipes on a trusted network.
- The recipes share host ports (7070 for the control plane, 9090 for most workers) and the Claude Code and Codex recipes share service names, so run one at a time.

**How a recipe works.** The agent sits on a Docker network marked `internal: true`, so it has no route to the internet. Its only way out is the Warden worker. The recipe sets `HTTP(S)_PROXY`, makes the agent trust the proxy CA, and adds a small `socat` sidecar that forwards the agent's UI to your host without giving the agent a route out. Node agents also need `NODE_USE_ENV_PROXY=1`, which the recipes set. Details, the isolation check and how to tighten the policy are in **[docs/recipes/](docs/recipes/README.md)**.

## How it works

1. **The agent sends a request.** It connects to Warden through `HTTPS_PROXY` and sends a `CONNECT`. It holds only placeholder tokens, never real keys.
2. **Default-deny.** Warden checks the destination against the policy. If the domain and port are not allowed, it drops the connection. A denylist entry always wins.
3. **Identity.** In `attribute` mode the worker verifies the user's ID token or Warden token and records the user. In `require` mode it accepts only an agent-bound Warden token and refuses anything else with `407`. Client certificates and source-IP zones are other, separate ways to attribute traffic.
4. **TLS termination.** Warden presents a certificate signed by the proxy CA, reads the request, and checks the method and path rules on every request of a keep-alive connection.
5. **Secret swap.** Warden replaces placeholders with real secrets in headers, query parameters and body, then forwards the request over a fresh TLS connection. The real secret never returns to the agent.
6. **Scan and log.** Warden scans the response for prompt injection and credential leakage, logs the decision (method, URL, status, secret by reference, never a body or raw secret), and returns the response.

The full pipeline and package map are in [docs/architecture.md](docs/architecture.md).

## Features

**Security**

- Default-deny egress, including unknown protocols, with a denylist that wins over the allowlist.
- Secret isolation: the agent holds placeholders, the worker injects real values, and `matchHosts` limits where each placeholder is swapped.
- TLS termination with per-domain certificates from your CA.
- Response scanning for prompt injection and credential leakage, and DLP data classes by destination.
- Path-confusion deny: with `paths` constraints on, requests with dot segments, matrix parameters or encoded separators are denied.
- Signed decision receipts (Ed25519) and OWASP LLM and MITRE ATT&CK compliance tags, both opt-in under `audit:`.
- Protocols: HTTP/1.1, HTTP/2, gRPC (credentials in metadata only) and WebSocket upgrades, all under the same policy.
- MCP awareness: JSON-RPC detection, tool-call parsing and a default-deny tool policy.

**Policy**

- Domain matching by exact name, `*.wildcard` or `~regex`.
- Method and path constraints, rate limits and time windows per rule.
- Group- and user-scoped rules ([docs/group-policy.md](docs/group-policy.md)).
- Per-user limits on request rate and daily estimated cost. This is **Phase 3 work in progress**: the policy side is documented in [docs/policy.md](docs/policy.md), and the rest of Phase 3 is not done (see [Roadmap](#roadmap)).

**Observability**

- A dashboard on every worker and a fleet dashboard on the control plane, with JSON APIs and Prometheus metrics.
- SQLite analytics of every decision (no bodies), with cost estimates per LLM provider.
- A JSON audit stream for your SIEM ([docs/siem.md](docs/siem.md)).
- `GET /healthz` for liveness and `POST /admin/refresh-secrets` to drop the secret cache and refetch (needs the worker admin token).

**Secret backends**

- Environment variables (default) and AWS Secrets Manager (`secretStore.backend: aws`). A Vault KV reader and a GCP Secret Manager interface exist in `internal/secrets` but cannot be selected from config yet.

**Deployment**

- Docker Compose, a Kubernetes sidecar with a default-deny `NetworkPolicy`, and a VM or systemd setup. One static binary (`CGO_ENABLED=0`, pure-Go SQLite) and a non-root container image.

## Identity and governance

Phase 1 ("Who did it") and Phase 2 ("Proven identity") are complete. They turn Warden from a gate into an audit trail you can trust.

| Capability | What it does | Docs |
|---|---|---|
| **Per-user identity** | A harness sends the user's OIDC ID token. The worker verifies it and records the user, or in `require` mode refuses the request. | [Identity contract](docs/identity-contract.md), `warden identity` CLI |
| **SSO and roles** | Console sign-in through Dex (or any OIDC issuer) with admin, editor and viewer roles. A break-glass login covers the case where Dex is down. | [Dex operator guide](docs/identity-dex.md), [break-glass runbook](docs/runbooks/break-glass.md) |
| **Group-aware policy** | Limit an allow entry or an MCP tool to IdP groups or named users. A request with no verified identity is denied. | [docs/group-policy.md](docs/group-policy.md) |
| **User block list** | Block a user across the whole fleet. | [Control plane](docs/control-plane.md) |
| **Admin audit and SIEM** | A signed, hash-chained log of every admin change, plus a JSON stream for Vector, Fluent Bit or Splunk. | [docs/siem.md](docs/siem.md), [audit key runbook](docs/runbooks/admin-audit-key.md) |
| **Policy history and rollback** | Every save is a version with an author and a diff. Roll back in one step. | [Control plane](docs/control-plane.md) |
| **Approvals** | Changes that widen access wait for a second person, with a replay of recent traffic under the old and new policy. | [docs/approvals.md](docs/approvals.md) |
| **Agent registry and token service** | Register an agent and its key. A harness exchanges a user's ID token for a 15-minute agent-bound token (RFC 8693, `POST /oauth2/token`). | [docs/token-service.md](docs/token-service.md) |
| **Worker CA and mTLS** | Workers enroll once and use short-lived client certificates toward the control plane. | [Worker certificates runbook](docs/runbooks/worker-certs.md) |
| **Signed policy bundles** | The control plane signs the policy it serves. A worker applies only a bundle that verifies against the key it pins. | [Control plane](docs/control-plane.md), [key rotation](docs/runbooks/key-rotation.md) |
| **Worker tokens and API keys** | Revocable tokens per worker, and scoped API keys for CI. | [Control plane](docs/control-plane.md) |
| **Other ways to attribute traffic** | Client certificates per machine, and source-IP zones with no token at all. | [Client certs](docs/client-cert-identity.md), [source-IP zones](docs/source-ip-zones.md) |

## Going to production

The **[production readiness checklist](docs/production-readiness.md)** lists every flag and config key to set (TLS, per-worker tokens, console SSO and roles, signed admin audit, backups, break-glass) and how to check each one. The runbooks cover operations and emergencies:

- [Break-glass console login](docs/runbooks/break-glass.md) for when Dex is down
- [Backup and restore](docs/runbooks/backup-restore.md)
- [Signing key rotation](docs/runbooks/key-rotation.md)
- [Worker certificates](docs/runbooks/worker-certs.md)
- [Admin audit key](docs/runbooks/admin-audit-key.md)

Deployment files are in [`deploy/`](deploy/compose/) (Compose, Kubernetes, VM).

## What Warden does NOT do

- **It is not a content moderation layer.** Warden sits at the network boundary, outside the agent. Use in-process guardrails to filter prompts and responses.
- **It has no bare local-process mode.** Agents can spawn containers and redirect traffic, so host-process isolation is unwinnable. A container runtime is required.
- **It does not log full bodies.** Analytics store metadata only.
- **It never weakens policy on its own.** The enforcing proxy is deterministic. LLM-assisted features are advisory and cannot change live policy.
- **It does not yet act as the user.** Consent, per-user OAuth and per-user secrets are Phase 3 and are not available.

## Configuration

```yaml
policy:
  allowlist:
    - domain: api.openai.com             # port omitted: inferred 443
    - domain: "*.internal.company.com"
      port: 8443
      rateLimit: "100/hour"
      timeWindow: "9-17"
  denylist:
    - domain: evil.example.com
    - domain: "*.malware.net"

secrets:
  - placeholder: openai_secret_001
    envVar: OPENAI_API_KEY
    matchHosts: ["api.openai.com"]       # swap only for this destination

cache:
  ttl: 3600

logging:
  level: info
  format: json
```

See [`configs/config.example.yaml`](configs/config.example.yaml) for the full documented config. Details that matter in practice:

- **Scope secrets to hosts.** A placeholder sent to a non-matching host is forwarded untouched and a `secret_out_of_scope` event is recorded. See [protocol details](docs/protocol-details.md#scoping-secrets-to-destination-hosts).
- **gRPC credentials go in metadata.** Warden swaps placeholders in gRPC metadata, never in protobuf bodies, and refuses a call that carries one in the body. See [protocol details](docs/protocol-details.md#grpc-credential-scanning-in-message-bodies).
- **Upstream DNS.** `dns.upstreamResolver` points Warden's own lookups at a specific resolver for VPN or split-horizon networks. See [protocol details](docs/protocol-details.md#upstream-dns-resolver).

## Project structure

```
cmd/proxy/              Entry point: wires dependencies and starts (no business logic)
internal/               Go packages, one concern each. Main groups:
  proxy/ policy/ protocol/ mcp/ scan/ dlp/ secrets/     data plane: listener, policy, protocols, scanning, secrets
  identity/ identityclient/ agentreg/ tokensvc/         identity: verify, client, agent registry, token service
  controlplane/ worker/ workerca/ keys/ bundle/         control plane, worker side, worker CA, signing keys, bundles
  approvals/ adminaudit/ auditlog/ apikeys/ webauth/    governance: approvals, audit, API keys, console sign-in
  analytics/ dashboard/ cost/ observability/            dashboards, analytics, cost, metrics
  config/ policyeval/ policybuilder/                    config loading and policy replay
deploy/
  compose/              Docker Compose stacks, recipes and Dex
  k8s/                  Kubernetes sidecar and NetworkPolicy
  vm/                   VM and systemd notes
configs/                Example and recipe YAML configs
docs/                   Guides, runbooks, recipes and the roadmap
scripts/                check.sh (the CI gate), gen-certs.sh, install-hooks.sh
test/                   Integration, scenario and end-to-end tests, and test fakes
```

## Development

```sh
make build              # go build ./...
make test               # go test -race ./...
make check              # scripts/check.sh: the full CI gate
make integration        # scripts/check.sh --integration
make hooks              # install pre-commit and pre-push hooks
make fmt                # gofmt -w .
make lint               # golangci-lint run
```

See [docs/testing-guide.md](docs/testing-guide.md) for the test levels.

## Roadmap

Warden controls **where** an agent's traffic goes and, since Phases 1 and 2, **who** it acts for. The goal is that every action an agent takes is tied to a real person, allowed by policy, done with that person's consent, and recorded. The agent still never holds a credential.

```mermaid
flowchart LR
  T["<b>Core</b><br/>Default-deny egress<br/>Secrets swapped at the edge"]
  P1["<b>Phase 1: Who did it</b><br/>Every request tied to a user<br/>Console SSO, roles, signed audit"]
  P2["<b>Phase 2: Proven identity</b><br/>Short-lived agent-bound tokens<br/>mTLS workers, signed policy"]
  P3["<b>Phase 3: Act as the user</b><br/>One-time consent, per-user OAuth<br/>Just-in-time approval, offboarding"]
  P4["<b>Phase 4: Agents everywhere</b><br/>Central MCP gateway, delegation grants<br/>Policy as code with canary"]
  T --> P1 --> P2 --> P3 --> P4
```

| Phase | Status |
|---|---|
| Core, Phase 1, Phase 2 | **Shipped.** All their epics are closed. |
| Phase 3: act as the user | **In progress, not done.** Per-user limits are documented ([docs/policy.md](docs/policy.md)). The consent portal, OAuth broker, just-in-time 403 approval, per-user secrets and offboarding epics are open. Some of their pieces are merged but are not ready to rely on. |
| Phase 4: agents everywhere | Planned. |
| Phase 5: enterprise scale | Planned (Postgres and HA, Helm, OpenTelemetry, KMS). |

Phase 1 and Phase 2 are in the current checkout, not in the 0.3.0 release. The full plan, with the final design, every feature and every ticket, is in [`docs/roadmap/`](docs/roadmap/README.md). Follow the work on the [Roadmap issue](https://github.com/ethosagent/warden/issues/15).

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Run `scripts/check.sh` before pushing. It is the same gate CI runs.

## License

[Apache-2.0](LICENSE)
