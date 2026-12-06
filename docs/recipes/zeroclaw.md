# ZeroClaw behind Warden

[ZeroClaw](https://github.com/zeroclaw-labs/zeroclaw) is a Rust single-binary
agent runtime (OpenAI / Anthropic / OpenRouter / Ollama compatible). Its HTTP
client honors `HTTP(S)_PROXY` and `SSL_CERT_FILE` natively — no Node workaround.

## 1. Generate the CA (once)

From the repo root:

```sh
OUT_DIR=deploy/compose/certs ./scripts/gen-certs.sh
```

On Linux the script also lets the image's `warden` user (uid 100, gid 101) read the key without making it world-readable: it adds a read ACL for uid 100 (`setfacl`), or, if that is unavailable, chowns the key to `100:101` through a throwaway container (needs docker, not sudo). The key stays mode 0600. If it warns that it could not do either, run `sudo chown 100:101 deploy/compose/certs/proxy-ca.key`. Do not `chmod 644` it. Either way, any host account with uid 100 (`getent passwd 100`; `syslog` on Ubuntu) can still read the key, and the script only reports the ACL as done when a container running as uid 100 reads the key (so rootless Docker and userns-remap fall through to the chown). macOS needs none of this and the script skips it.

## 2. Bring it up

```sh
docker compose -f deploy/compose/docker-compose.zeroclaw.yml up
```

> Warden is built from this checkout (the published 0.3.0 image cannot start the
> stack), so the first `up` takes a minute or two. To run a published image newer
> than 0.3.0 instead, name it and skip the build:
> `WARDEN_IMAGE=ethosagent/warden:<version> docker compose -f deploy/compose/docker-compose.zeroclaw.yml up --no-build`
>
> The stack runs **signed policy bundles**, like the quickstart: the control plane
> runs `--policy-store=versioned` with `keys.enabled`
> (`configs/config.cp-served.quickstart.yaml`), the one-shot `cp-pins` service exports
> the public bundle keys, and the worker pins them (`controlPlane.bundleKeysFile` in
> `configs/config.recipe-worker.yaml`). The worker keeps its per-worker `wwt_` token,
> as in the quickstart. Rotation: `docs/runbooks/key-rotation.md`.

- **ZeroClaw gateway:** http://localhost:42617
- **Warden dashboard:** http://localhost:9090/dashboard/ (+ `/metrics`)

ZeroClaw is on an `internal: true` network; its only route out is Warden. The
gateway is reachable via a `socat` forwarder, not a direct port on ZeroClaw.

> ARM64: if the distroless image exits immediately, switch the `zeroclaw` service
> to `image: ghcr.io/zeroclaw-labs/zeroclaw:v0.8.5-debian`.

## 3. Prove the isolation

```sh
# Through Warden — succeeds, and shows in the dashboard:
docker compose -f deploy/compose/docker-compose.zeroclaw.yml \
  exec zeroclaw sh -c 'curl -sS --max-time 10 https://example.com -o /dev/null -w "via proxy: %{http_code}\n"'

# Bypassing the proxy — FAILS (no direct route out):
docker compose -f deploy/compose/docker-compose.zeroclaw.yml \
  exec zeroclaw sh -c 'curl -sS --noproxy "*" --max-time 5 https://example.com' ; echo "exit: $?"
```

(Distroless image has no shell — use the `:debian` variant for the exec test, or
just read the dashboard's Traffic view.)

## Secrets: placeholders only

The compose hands ZeroClaw a **placeholder** API key
(`openrouter_secret_001`), never a real one. Warden swaps it at the edge. Keep
real keys in **Warden's** environment only.

## Tighten the policy

`configs/config.recipe.yaml` ships allow-all for first-run visibility. Once you
see ZeroClaw's real traffic in the dashboard, replace the `~.*` catch-all with the
hosts it actually needs and add `secrets:` placeholder→envVar mappings. See
`docs/docker-end-to-end.md`.
