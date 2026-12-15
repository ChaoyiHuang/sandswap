---
title: Ops API (exec plane)
nav_order: 4
parent: Reference
---

# Ops API (exec plane)

The **exec-plane agent listener** (`:3000`) carries a small ops surface next
to the tenant `/agent/*` API: fleet views (`/stats`, `/metrics`) and the
template-capture quiesce switch (`/ops/sandfs/{id}/freeze`). It is not part of
the human API and is never served on the human listener.

## 1. Authentication

All three routes are gated by a static ops bearer configured by the
`ops_token_file` YAML key or the `-ops-token-file` flag (the flag overrides;
see [Gateway configuration](../operations/configuration/gateway.md)). The
credential has two artifacts:

- the **client artifact** — the plaintext bearer, held by sandctl,
  Prometheus and operator drills (bare metal `/etc/sandswap/ops.token`,
  k8s Secret key `token`);
- the **gateway artifact** named by `ops_token_file` — only the bearer's
  SHA-256 digest as `sha256:<64 hex>` (bare metal
  `/etc/sandswap/ops.token.sha256`, k8s Secret key `token.sha256`). The
  gateway hashes the presented token and compares digests in constant time,
  so a leaked gateway file, backup, support bundle or process image yields no
  usable credential.

Requests carry the plaintext token as:

```
Authorization: Bearer <plaintext token>
X-Sandswap-Ops-Token: <plaintext token>    # redirect-safe spelling
```

Both spellings carry the same value; the `Bearer` scheme is case-insensitive
(RFC 7235). The custom header exists because a freeze request for a sandfs
owned by ANOTHER gateway receives a 307 to the owner (the exec pipeline's
normal ownership routing); standard HTTP clients strip `Authorization` when
a redirect crosses hosts but copy custom headers, so the credential survives
the hop. sandctl, the k8s drill and the e2e harness send both.

- **No flag = no endpoints** (404 on the agent listener) — the fail-closed
  default.
- The agent API key is deliberately NOT accepted: it is a tenant identity, and
  these are fleet-wide / cross-tenant operations.
- The digest file is a regular file the gateway identity can read (≤256
  bytes, non-empty, `sha256:<64 hex>` — validated at startup; a plaintext
  bearer in this file is refused by name). A file that becomes empty,
  unreadable or malformed after startup revokes the credential (401s) until
  a valid file returns. Rotation is a file write (mtime/size re-read). The
  deployers scope the digest file to the gateway identity; the plaintext
  client artifact is `root:root` 0600 by default — grant the scraping/CLI
  identity a copy as your credential policy requires.
- **TLS or network scoping is required in practice.** A bearer observed on a
  plaintext network path can be replayed by anyone who sees it; when ops is
  enabled on a plaintext, non-loopback agent listener the gateway logs a
  startup warning. Configure `agent.tls_cert`/`agent.tls_key` (the k8s and
  full-TLS bare-metal shapes do) or restrict the listener's network.
- **Single-node mode** passes the same flag: the agent listener serves
  `/ops/*` behind it (and only `/ops/*` — `/stats`/`/metrics` remain on the
  human listener under the OIDC scope there). The bare-metal deployers mint
  the plaintext/digest pair and name the plaintext path in the sandctl client
  contract; k8s carries both keys in the `gateway-ops-token` Secret and
  mounts only the digest.
- Human mode ignores the flag and has no ops surface on its listener.

## 2. Fleet views

`GET /stats` (fleet aggregate) and `GET /metrics` (Prometheus projection) are
documented in [Prometheus](../integration/prometheus.md) and the gateway
configuration page; they are the same routes the human listener serves under
its OIDC scope.

## 3. Freeze endpoint (template capture)

Template capture is a **freeze → save → unfreeze workflow**: freeze the flat
SandFS here, `POST /human/sandfs/{id}/save-template` on the human gateway,
then unfreeze here
([Templates §1.3](../how-it-works/templates.md#13-capture-freeze-then-save)).

**Request** (body limit 4 KB):

| Field | Type | Required | Description |
|-------|------|:--------:|-------------|
| `on` | bool | yes | `true` = freeze (gate agent operations + run the in-guest preparation sweep + drain), `false` = unfreeze and resume. |
| `force` | bool | no | With `on`: kill active background execs (crash-consistent capture) instead of refusing with `409 FREEZE_BUSY`. |
| `reason` | string | no | Operator note (≤200 characters, valid UTF-8; whitespace trimmed), stored in the display metadata as `freeze_reason` (not tenant-projected). Ignored by `on:false`. Omitted/empty on `on:true` defaults to `"template capture"`. |

**Response** (`200`, `FreezeResponse`):
`{sandfs_id, frozen, drained, prep: {exit_code, stdout_tail, stderr_tail, duration_ms}, duration_ms}`.
`frozen=true` is only ever reported after a successful drain (or as an
idempotent already-frozen success); a failure leaves the durable state
untouched and exec resumes. `drained` is only meaningful on `on:true` (for
`on:false` it is `false`).

Semantics:

- `on` requires an **active flat** sandfs (`409 SANDFS_FREEZE_FLAT_ONLY`
  otherwise; an `overlay-rw` sandfs answers
  `409 SANDFS_FREEZE_UNSUPPORTED` because its writable upper is per-SandFS
  internal state and is never captured) and no active background exec unless
  `force`
  (`409 FREEZE_BUSY`). Requests already admitted just before the gate closed
  are tracked and waited out, as are in-flight sync execs; the volume is then
  unmounted on every connected node (the warden's unmount kills the agent's
  processes) and only then is `frozen` persisted. Both `on` and `off` are
  routed to the sandfs's owner gateway (a non-owner answers the exec
  pipeline's normal `307`).
- The preparation sweep is a sync exec with a dedicated **120 s** timeout
  (clamped by the gateway's configured max sync timeout), so a large rootfs
  is not killed by the 30 s agent-command default. The HTTP request can
  therefore stay open for that long on a pathological volume.
- While frozen, `/agent/execute`, `/agent/file` and MCP operations are refused
  with a retryable `409 SANDFS_FROZEN`; sandfs `DELETE`, agent `DELETE` (the
  cascade) and the template-lifecycle routes (detach/attach/swap) are refused
  with the same code.
- `off` is idempotent and refuses while a save-template capture holds the save
  lock (`409 SAVE_IN_PROGRESS`). **There is no automatic thaw.**
- `GET /human/sandfs/{id}` exposes `frozen` and `frozen_at` (the tenant
  projection also carries them); `freeze_reason` is admin-only, and the
  save-lock fields are internal coordination never serialized by any API.

**Status codes:** `200` (including an idempotent freeze of an already-frozen
sandfs); `400` invalid JSON or a missing `on`; `401` missing/invalid ops
bearer; `404` unknown sandfs (or the endpoint disabled — no
`-ops-token-file`); `409` `SANDFS_FREEZE_FLAT_ONLY`, `SANDFS_FREEZE_UNSUPPORTED`,
`SANDFS_NOT_ACTIVE` (mid
swap/deletion), `FREEZE_BUSY`, `SAVE_IN_PROGRESS`; `502` the preparation
command failed (the body tail names the failure); `503` `FREEZE_NOT_DRAINED`
— retry, the identity store could not be read (a store failure is never
reported as `404`), or an internal failure whose detail is logged and
answered with a text-stable body — retry.

```bash
TOKEN=$(cat /etc/sandswap/ops.token)
# freeze + prepare + drain
curl -sS -X POST "https://$EXEC_GW/ops/sandfs/$SF/freeze" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"on":true,"reason":"build snapshot"}'
# capture on the human gateway, then resume
curl -sS -X POST "https://$HUMAN_GW/human/sandfs/$SF/save-template" "${AUTH[@]}" \
  -H 'Content-Type: application/json' -d '{"template_ref":"sqlite:v2"}'
curl -sS -X POST "https://$EXEC_GW/ops/sandfs/$SF/freeze" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"on":false}'
```
