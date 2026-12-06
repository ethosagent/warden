# OpenClaw behind Warden

[OpenClaw](https://docs.openclaw.ai/install/docker) is a Node-based self-hosted AI
assistant. Because it is Node-based, it **requires `NODE_USE_ENV_PROXY=1`** — the
compose sets it so Node's built-in `fetch` actually uses the proxy.

## 1. Generate the CA (once)

From the repo root:

```sh
OUT_DIR=deploy/compose/certs ./scripts/gen-certs.sh
```

The key stays mode 0600 and owned by you; no other uid is granted access to it (the image's `warden` user is uid 100, a real account such as `syslog` on many hosts, so there is no ACL or chown for it). Each stack's one-shot `ca-key-init` service mounts `deploy/compose/certs` read-only, reads the key as root and copies it into a named volume owned by `100:101` with mode 0400; the proxy and workers mount that volume, never the host file. Do not `chmod 644` it. Container root reads your 0600 file on rootful Docker and, as your own user, under rootless Docker or Podman; under userns-remap it maps to a subuid and cannot, so either disable remap for the dev stack or mount the key as a compose secret. The copy stays in the `<project>_ca-key` volume after `down`; remove it with `down -v` or `docker volume rm`. After regenerating the key, run `up` again (a plain `restart` keeps the old copy). macOS needs nothing extra.

## 2. Bring it up

```sh
docker compose -f deploy/compose/docker-compose.openclaw.yml up
```

> Warden is built from this checkout (the published 0.3.0 image cannot start the
> stack), so the first `up` takes a minute or two. To run a published image newer
> than 0.3.0 instead, name it and skip the build:
> `WARDEN_IMAGE=ethosagent/warden:<version> docker compose -f deploy/compose/docker-compose.openclaw.yml up --no-build`
>
> The stack runs **signed policy bundles**, like the quickstart: the control plane
> runs `--policy-store=versioned` with `keys.enabled`
> (`configs/config.cp-served.quickstart.yaml`), the one-shot `cp-pins` service exports
> the public bundle keys, and the worker pins them (`controlPlane.bundleKeysFile` in
> `configs/config.recipe-worker.yaml`). The worker keeps its per-worker `wwt_` token,
> as in the quickstart. Rotation: `docs/runbooks/key-rotation.md`.

- **OpenClaw Control UI:** http://localhost:18789/#token=warden-dev-token (the `#token=` fragment auto-authenticates — see [First run & gateway auth](#first-run--gateway-auth))
- **Warden dashboard:** http://localhost:9090/dashboard/ (+ `/metrics`)

OpenClaw is on an `internal: true` network; its only route out is Warden. The UI
is reachable via a `socat` forwarder, not a direct port on OpenClaw.

## First run & gateway auth

OpenClaw won't start unconfigured, and it refuses to expose its gateway on a
non-loopback bind without auth — two gates the compose clears for you:

- **`command: [... "gateway", "--allow-unconfigured"]`** lets the gateway boot
  before you've run `openclaw setup`. Without it the container exits with code 78
  (`Missing config`). Configure providers and channels later from the Control UI.
- **`OPENCLAW_GATEWAY_TOKEN`** supplies the gateway auth token. In a container
  OpenClaw auto-binds `0.0.0.0` (so the `socat` forwarder can reach it), but
  refuses a non-loopback bind without a token or password.

Open the Control UI with the token as a URL **fragment** (note the `#`, not `?` —
the UI reads it client-side and uses it for the gateway WebSocket handshake):

```
http://localhost:18789/#token=warden-dev-token
```

Change the token by editing `OPENCLAW_GATEWAY_TOKEN` in
`deploy/compose/docker-compose.openclaw.yml` (use `OPENCLAW_GATEWAY_PASSWORD` for
password auth instead). For anything beyond a local demo, use a strong random
token.

## 3. Prove the isolation

```sh
# Through Warden — succeeds, and shows in the dashboard:
docker compose -f deploy/compose/docker-compose.openclaw.yml \
  exec openclaw sh -c 'curl -sS --max-time 10 https://example.com -o /dev/null -w "via proxy: %{http_code}\n"'

# Bypassing the proxy — FAILS (no direct route out):
docker compose -f deploy/compose/docker-compose.openclaw.yml \
  exec openclaw sh -c 'curl -sS --noproxy "*" --max-time 5 https://example.com' ; echo "exit: $?"
```

## Secrets: placeholders only

Hand OpenClaw **placeholder** tokens (e.g. `openai_secret_001`), never real keys.
Warden swaps them at the edge; real keys live in **Warden's** environment only.

## Tighten the policy

`configs/config.recipe.yaml` ships allow-all for first-run visibility. Once you
see OpenClaw's real traffic in the dashboard, replace the `~.*` catch-all with the
hosts it actually needs and add `secrets:` placeholder→envVar mappings. See
`docs/docker-end-to-end.md`.
