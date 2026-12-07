# Ethos behind Warden

[Ethos](https://hub.docker.com/r/ethosagent/ethos) (`ethosagent/ethos`) is a
Node-based agent runtime with a web UI and a companion JSON API. Because it is
Node-based, it **requires `NODE_USE_ENV_PROXY=1`** — the compose sets it so Node's
built-in `fetch` actually uses the proxy.

## 1. Generate the CA (once)

From the repo root:

```sh
OUT_DIR=deploy/compose/certs ./scripts/gen-certs.sh
```

The key stays mode 0600 and owned by you; no other uid is granted access to it (the image's `warden` user is uid 100, a real account such as `syslog` on many hosts, so there is no ACL or chown for it). Each stack's one-shot `ca-key-init` service mounts `deploy/compose/certs` read-only, reads the key as root and copies it into a named volume owned by `100:101` with mode 0400; the proxy and workers mount that volume, never the host file. Do not `chmod 644` it. Container root reads your 0600 file on rootful Docker and, as your own user, under rootless Docker or Podman; under userns-remap it maps to a subuid and cannot, so either disable remap for the dev stack or mount the key as a compose secret. The copy stays in the `<project>_ca-key` volume after `down`; remove it with `down -v` or `docker volume rm`. After regenerating the key, run `up` again (a plain `restart` keeps the old copy). macOS needs nothing extra.

## 2. Bring it up

Ethos keeps its own state in the named volume `ethos-state` (the container's
`~/.ethos`), not in your host `~/.ethos`: Docker would create a missing host directory
root-owned, which the container's uid-1000 `ethos` user cannot write, and mounting your
real Ethos config would hand its provider keys to the agent container. `down` keeps the
volume and `down -v` wipes it. To look inside:
`docker compose -f deploy/compose/docker-compose.ethos.yml cp ethos:/home/ethos/.ethos ./ethos-state`.

Migrating: the volume starts fresh, so state from an earlier run that bound the host
`~/.ethos` is not picked up. To carry it over, run
`docker compose -f deploy/compose/docker-compose.ethos.yml cp ~/.ethos/. ethos:/home/ethos/.ethos`
(only if it holds no real provider keys: the agent container would then see them). An
empty root-owned `~/.ethos` left behind by an old run can be removed with
`sudo rmdir ~/.ethos`.

```sh
docker compose -f deploy/compose/docker-compose.ethos.yml up
```

> Warden is built from this checkout (the published 0.3.0 image cannot start the
> stack: no `token create --from-env`, and it rejects the signed-bundle config), so
> the first `up` takes a minute or two. To run a published image newer than 0.3.0
> instead, name it and skip the build:
> `WARDEN_IMAGE=ethosagent/warden:<version> docker compose -f deploy/compose/docker-compose.ethos.yml up --no-build`
>
> The stack runs **signed policy bundles**, like the quickstart
> (`deploy/compose/docker-compose.yml`): the control plane runs
> `--policy-store=versioned` with `keys.enabled` (`configs/config.ethos.yaml`) and
> signs what it serves. The one-shot `cp-pins` service exports the public bundle
> keys into the `cp-pins` volume, and the worker starts after it and pins them
> (`controlPlane.bundleKeysFile`), so it applies only bundles that verify. The worker
> enrolls once with its own one-time `wet_` token, gets a short-lived client
> certificate from the worker CA that `cp-bootstrap` creates, and the control plane
> runs strict-certs (`--require-worker-certs`), exactly like
> `deploy/compose/docker-compose.control-plane.yml`. This is a development setup: the
> CA's intermediate key is a plain file in the `cp-ca` volume. To rotate the bundle
> key, follow `docs/runbooks/key-rotation.md`; if the worker cannot enroll any more
> (stack stopped overnight, token older than an hour), `down -v` and start again
> (`docs/runbooks/worker-certs.md`). See `docs/control-plane.md`, "Signed policy
> bundles" and "Worker CA".
>
> The worker now enrolls with `WARDEN_WORKER_1_ENROLL` (a `wet_` token). A
> `WARDEN_WORKER_1_TOKEN` left over in your `.env` is ignored.

- **Ethos web UI:** http://localhost:3000
- **Warden dashboard (worker):** http://localhost:9091/dashboard/ (+ `/metrics`)

Ethos is on an `internal: true` network; its only route out is Warden. The UI is
reachable through a `socat` forwarder (`ui`), not a published port on Ethos. Nothing
else of Ethos is published (its ACP API binds the container's localhost).

**First run:** on a fresh volume Ethos starts in **onboarding mode**, serving the web
UI on `:3000`. Print the one-time login link with
`docker compose -f deploy/compose/docker-compose.ethos.yml logs ethos` and open the
`http://localhost:3000/auth/exchange?t=…` URL it shows, or paste its token into the
lock screen at http://localhost:3000. Then go through Ethos onboarding. `/welcome` can
optionally claim the instance with a username and password; after that the exchange
link no longer logs in. `ETHOS_WEB_TOKEN` can preset the token (the logs then print no link; paste your own token into the lock screen). The image owns
`~/.ethos` as uid 1000, so the fresh named volume is writable on first boot.

> Ethos 1.0.1 prints "web bound to 0.0.0.0:3000 — reachable from the network without TLS" at startup, and its auth cookie is `Secure`; both are expected here:
> Ethos must bind `0.0.0.0` so the `ui` socat forwarder can reach it on the internal-only network, and browsers treat `http://localhost` as a secure origin, so login at http://localhost:3000 works.
> Only if you expose port 3000 beyond localhost do you need a TLS-terminating reverse proxy plus Ethos `webBaseUrl`.
>
> Verified against Ethos 1.0.1. `storage.encryption` was removed in 0.9.0 (the recipe never set it).

## 3. Prove the isolation

```sh
# Through Warden — succeeds, and shows in the dashboard:
docker compose -f deploy/compose/docker-compose.ethos.yml \
  exec ethos sh -c 'curl -sS --max-time 10 https://example.com -o /dev/null -w "via proxy: %{http_code}\n"'

# Bypassing the proxy — FAILS (no direct route out):
docker compose -f deploy/compose/docker-compose.ethos.yml \
  exec ethos sh -c 'curl -sS --noproxy "*" --max-time 5 https://example.com' ; echo "exit: $?"
```

## User sign-in (optional)

Warden can ask each user to sign in before their agent reaches anything: a worker
in identity **challenge** mode refuses a request that has no valid identity with a
`407` and a sign-in URL (the user opens it, signs in with their own provider, and
the client retries with their token). The reference identity provider is in
[`deploy/compose/docker-compose.identity.yml`](../../deploy/compose/docker-compose.identity.yml)
(Dex in front of a seeded LDAP; [identity-dex.md](../identity-dex.md)):

1. Bring the stack up with the identity file merged in
   (`docker compose -f deploy/compose/docker-compose.ethos.yml -f deploy/compose/docker-compose.identity.yml up`,
   after `set -a; . deploy/compose/dex/.env.example; set +a`). Dex is on
   http://localhost:5556 for you and `http://dex:5556` for the containers.
2. Serve an identity block with `defaultMode: challenge` from the control plane,
   as in [control-plane.md](../control-plane.md#challenge-mode) (upgrade the
   control plane and the worker before you set it).
3. Run the sign-in client where it can reach both the worker and Dex, for example
   `warden identity exec --worker <worker>:8080 --challenge -- <command>`. Its first
   request prints `warden: sign in at http://localhost:5556/dex/device?user_code=...`;
   open it, sign in as `alice` (the seeded user), and the next request is attributed
   to her.

**Sign-in link in the chat.** A plain `407` does not reach the chat: Ethos's Node
`fetch` throws `fetch failed` and never reads the body. Run the client with
`--challenge-in-tunnel` and the worker answers inside the tunnel instead: the agent's
request gets a `403` whose error message holds the link, and Ethos shows a provider's
HTTP error body in the chat ("Sign in to continue: http://localhost:5556/dex/device?...").
The overlay [`docker-compose.ethos-sso.yml`](../../deploy/compose/docker-compose.ethos-sso.yml)
wires this up (Ethos under `warden identity exec --challenge-in-tunnel`, a
challenge-mode control plane config, and a relay that gives the client Dex's port
5556 and nothing else); the flow is in
[docker-end-to-end.md](../docker-end-to-end.md#ethos-with-sign-in-in-the-chat).

## Secrets: placeholders only

Hand Ethos **placeholder** tokens (e.g. `openai_secret_001`), never real keys.
Warden swaps them at the edge; real keys live in **Warden's** environment only.

## Tighten the policy

This recipe uses `configs/config.ethos.yaml`, which ships allow-all (`~.*`) for
first-run visibility. Once you see Ethos's real traffic in the dashboard, replace
the catch-all with the hosts it actually needs and add `secrets:` placeholder→envVar
mappings. See `docs/docker-end-to-end.md`.
