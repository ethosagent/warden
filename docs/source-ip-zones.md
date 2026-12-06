# Source-IP zones

Source-IP zones attribute every connection to an agent by **where it comes
from**, with no token and no certificate. They are the first rung of the identity
ladder: source-IP zone (no client requirements), then per-machine client
certificates ([client-certificate identity](client-cert-identity.md)), then agent-bound tokens. All three feed the same `agent_id` on
decisions, analytics events and signed receipts, so tightening later does not
change what an audit record means.

Use them when a small fleet sits on a network you already trust: "everything
that can send from `10.0.4.0/24` is one of my CI runners."

```yaml
agents:
  - id: ci-runners
  - id: data-pipeline

identity:
  sourceMappings:
    - cidr: "10.0.4.0/24"        # IPv4 or IPv6
      agent: ci-runners
    - cidr: "10.0.9.0/24"
      agent: data-pipeline
  unmappedSource: tag-anonymous  # default; or: deny
  logSourceIp: false             # default
```

With no `sourceMappings` the feature is off and nothing changes: no field is
added to an event, a log line or a metric.

## Security considerations

- **This is network trust, not authentication.** Its strength is the strength of
  the L2/L3 isolation around the trusted ranges.
- On a **shared L2 segment** (a plain Docker bridge, for example) a privileged or
  root container can ARP-spoof a trusted source IP. Use a dedicated subnet, VLAN
  or overlay network per machine class, or move to per-machine client
  certificates where the segment is not trusted.
- Orchestrators assign container and VM addresses dynamically. Trust **ranges you
  control the allocation of** (pinned subnet blocks), not individual addresses.
- There is no per-machine precision inside a range, and revoking trust is a
  config edit. Both are accepted trade-offs for the simplicity.
- A zone **only identifies**. It never allows a destination (the allowlist,
  denylist and default-deny policy still decide), and it **never satisfies
  `identity` mode `require`**: a connection from a mapped range with no valid
  Warden token still gets the `407` there.

## What is read

The mapping uses the **actual peer address of the socket** and nothing else. It
is resolved once, when the connection is accepted, on the CONNECT listener and on
both transparent interception listeners (`:443` and `:80`).

`X-Forwarded-For`, `Forwarded`, `X-Real-IP` and a PROXY protocol header are
**never** read. They are chosen by the client, so honouring them would let any
caller pick its own zone. (A separately configured trusted-proxy mode may come
later; it is not part of this feature.) If a load balancer sits in front of the
worker, every connection arrives from the balancer's address, so zones cannot
tell its clients apart: do not use them there.

An IPv4 peer that arrives as an IPv4-mapped IPv6 address (`::ffff:10.0.4.9`) is
looked up as the IPv4 address.

## Mappings

| key | meaning |
| --- | --- |
| `sourceMappings[].cidr` | An IPv4 or IPv6 prefix, written without host bits (`10.0.4.0/24`, not `10.0.4.5/24`). |
| `sourceMappings[].agent` | The agent id to attribute the connection to. It must be listed under `agents:` (an entry with just an `id` is enough), and must not be disabled in the registry. A registry-only agent cannot be checked when the file loads, so list it here too. |
| `unmappedSource` | `tag-anonymous` (default) or `deny`. |
| `logSourceIp` | `true` adds the raw peer address to decision log lines. Default `false`. |

Rules, all checked when the config loads (a bad block fails startup; a bad block
arriving from the control plane is refused and the worker keeps its previous
map):

- **Longest prefix wins.** `10.0.0.0/8` and `10.0.4.0/24` may both be mapped;
  a source in `10.0.4.0/24` takes the narrower one.
- Two mappings with the **same prefix** are an error: the tie is ambiguous.
- Catch-all prefixes are refused: IPv4 prefixes shorter than `/8` and IPv6
  prefixes shorter than `/16` (so `0.0.0.0/0`, `::/0` and halves such as
  `0.0.0.0/1` plus `128.0.0.0/1` all fail). A mapping that matches every source
  is not a zone. List the ranges you trust.
- A mapped agent that is not listed under `agents:`, or is disabled in the registry, is refused at load. An
  agent disabled **later** refuses its own zone: new connections from it are
  closed at accept with the existing `agent_disabled` reason, and a request on an
  already open connection is refused on its next request. (An already open raw
  tunnel runs until it closes.)
- At most 1024 mappings.

The block is distributed to managed workers with the other `identity:` settings.
A change applies to **new connections only**; a connection already accepted keeps
the zone it was accepted with. That includes turning `logSourceIp` off: open
connections keep logging the address until they close.

**Mixed fleets.** A worker without the `identity/source-zones-v1` capability
ignores these keys, so it admits unmapped sources even when `unmappedSource:
deny` is served. The control plane logs `worker_lacks_source_zones` (proxy id
only) once per worker per policy version while a strict fence is served, and the
dashboard's fleet view marks the worker "source zones: fence not supported, still
allowing". Upgrade
every worker before relying on the fence.

## Attribution

Every decision event, signed receipt and decision log line on a zoned connection
carries:

| field | value |
| --- | --- |
| `agent_id` | The mapped agent. For an unmapped source, the worker's own bound agent, as without zones. |
| `identity_source` | Where `agent_id` came from: `zone`, `token` (a verified agent-bound token won) or `anonymous` (the source is in no zone). Present only while zones are configured. |
| `source_zone` | The mapped agent id of the source's zone (the reference, never the address). Empty for an unmapped source. |

Unmapped sources keep the worker's own `agent_id`, exactly as without zones, so
to find them filter on `identity_source: anonymous`, not on `agent_id`.

**Precedence.** A verified agent-bound token wins over the zone: the event's
`agent_id` is the token's agent and `identity_source` is `token`. When the zone
names a different agent, `source_zone` still shows it, the decision log line adds
`zone_mismatch=true`, and nothing is denied. It usually means a machine moved
subnets, which an operator wants to see. A client certificate (a later feature)
will rank between the token and the zone.

**No raw IPs.** The peer address is not stored in events, receipts, analytics
or metrics. With `logSourceIp: true` it is added to decision **log** lines
(`source_ip`) only.

Metrics: `warden.identity.source.total{result}`, one count per accepted
connection, `result` being `mapped`, `anonymous` or `denied`. There is no agent,
zone or address label (Prometheus: `warden_identity_source_total`).

## What a zone does not change

Zone attribution is for records only. It does **not** select policy for the
mapped agent: the judge's natural-language agent policy, per-user limits and the
identity mode (`off`, `attribute`, `challenge`, `require`) all keep keying on the
agent the **worker** is bound to, not on the zone's agent. To enforce a different
policy for a machine class, run a worker for that class.

## Strict mode

`unmappedSource: deny` makes the mapping a coarse network fence. A connection
whose source is in no mapping is **closed at accept**, before a byte is read,
any policy decision or any dial. One deny event is written with
`reason: source_unmapped`, no domain (none is known yet) and
`identity_source: anonymous`. The client sees a closed connection.

`deny` needs at least one mapping. All the usual enforcement still runs for the
sources that are let in: the denylist, default-deny policy and the block list. A
zone tag bypasses nothing.

## Trying it

A request that sends `X-Forwarded-For: 10.0.4.9` from an unmapped host is still
unmapped: only the socket's own address counts. The L1 scenarios
`source_zone_attribution` and `source_zone_strict_deny`
(`test/scenarios/source_zones.go`) run both behaviours against a worker, using two
loopback source addresses:

```sh
go test ./test/scenarios -race -run 'TestScenarios/source_zone'
```
