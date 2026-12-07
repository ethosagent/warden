# ZeroClaw behind Warden

[ZeroClaw](https://github.com/zeroclaw-labs/zeroclaw) is a Rust single-binary
agent runtime (OpenAI / Anthropic / OpenRouter / Ollama compatible). Its HTTP
client honors `HTTP(S)_PROXY` and `SSL_CERT_FILE` natively — no Node workaround.

## 1. Generate the CA (once)

From the repo root:

```sh
OUT_DIR=deploy/compose/certs ./scripts/gen-certs.sh
```

The key stays mode 0600 and owned by you; no other uid is granted access to it (the image's `warden` user is uid 100, a real account such as `syslog` on many hosts, so there is no ACL or chown for it). Each stack's one-shot `ca-key-init` service mounts `deploy/compose/certs` read-only, reads the key as root and copies it into a named volume owned by `100:101` with mode 0400; the proxy and workers mount that volume, never the host file. Do not `chmod 644` it. Container root reads your 0600 file on rootful Docker and, as your own user, under rootless Docker or Podman; under userns-remap it maps to a subuid and cannot, so either disable remap for the dev stack or mount the key as a compose secret. The copy stays in the `<project>_ca-key` volume after `down`; remove it with `down -v` or `docker volume rm`. After regenerating the key, run `up` again (a plain `restart` keeps the old copy). macOS needs nothing extra.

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

> **Upgrading from the v0.8.5 recipe (ZeroClaw v0.9.0, config schema v4).** The
> image seeds `/zeroclaw-data/.zeroclaw/config.toml` (legacy layout, no
> `schema_version`) into an empty volume, and pairing on v0.8.5 stamps
> `schema_version = 3` without converting the layout. On v0.9.0 such a volume
> answers `/webhook` with `503 {"error":"needs_quickstart"}`, and a plain
> `config migrate` does not fix it.
>
> - Simplest: drop the volume and re-pair. It holds nothing worth keeping.
>   `docker compose -f deploy/compose/docker-compose.zeroclaw.yml down -v`, or `down`
>   then `docker volume rm <project>_zeroclaw-data`.
> - To keep it instead: the image is distroless (no shell), so delete the
>   `schema_version` line from a helper container, then migrate:
>   `docker run --rm -v <project>_zeroclaw-data:/v alpine sed -i '/^schema_version/d' /v/.zeroclaw/config.toml`
>   then
>   `docker compose -f deploy/compose/docker-compose.zeroclaw.yml run --rm zeroclaw config migrate`
>   (the entrypoint is `zeroclaw`, so this works on distroless).
> - Delete `config.toml.*.backup` once you will not downgrade (upstream warns
>   they can hold retired keys and secrets).
> - On a fresh volume ZeroClaw logs a "read as schema V1 ... migrated" warning. It
>   is harmless: v0.9.0 rewrites the file to v4 on the first `/pair`.
> - Do not set a `ZEROCLAW_schema_version` env var to silence it: the field is not
>   env-overridable, and the daemon refuses to start.

- **ZeroClaw gateway:** http://localhost:42617
- **Warden dashboard:** http://localhost:9090/dashboard/ (+ `/metrics`)

ZeroClaw is on an `internal: true` network; its only route out is Warden. The
gateway is reachable via a `socat` forwarder, not a direct port on ZeroClaw.

> ARM64: if the distroless image exits immediately, switch the `zeroclaw` service
> to `image: ghcr.io/zeroclaw-labs/zeroclaw:v0.9.0-debian`.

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
run the same `curl`s from a throwaway container on the internal network, for
example `docker run --rm --network <project>_zeroclaw-internal curlimages/curl ...`
(for the allowed case add `-x http://warden:8080 -v "$PWD/deploy/compose/certs/proxy-ca.crt:/ca.crt:ro"`
to `docker run` and `--cacert /ca.crt` to `curl`; for the bypass use `--noproxy '*'`),
or just read the dashboard's Traffic view.)

To see the model call take the same path, pair the gateway and send a prompt. The one-time code is
in `docker compose ... logs zeroclaw` only on a never-paired volume; otherwise run
`docker compose -f deploy/compose/docker-compose.zeroclaw.yml exec zeroclaw zeroclaw gateway get-paircode --new --host localhost --port 42617`.
The code is 32 characters and case-sensitive (since v0.8.6).

```sh
curl -sS -X POST http://localhost:42617/pair -H "X-Pairing-Code: <code from the log>"   # returns a bearer token
curl -sS -X POST http://localhost:42617/webhook -H "Authorization: Bearer <token>" \
  -H 'Content-Type: application/json' -d '{"message":"hi"}'
```

The `/webhook` curl itself returns `500 {"error":"LLM request failed"}`, and the
worker log shows an `egress decision` for `openrouter.ai` with `response_status` 401.
That is the expected outcome with the placeholder key, which is only swapped once you
map it under `secrets:`.

## Secrets: placeholders only

The compose hands ZeroClaw a **placeholder** API key
(`openrouter_secret_001`), never a real one. Warden swaps it at the edge. Keep
real keys in **Warden's** environment only.

## Tighten the policy

`configs/config.recipe.yaml` ships allow-all for first-run visibility. Once you
see ZeroClaw's real traffic in the dashboard, replace the `~.*` catch-all with the
hosts it actually needs and add `secrets:` placeholder→envVar mappings. See
`docs/docker-end-to-end.md`.
