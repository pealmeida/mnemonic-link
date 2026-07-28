# Provider API — the MneLINK ↔ Sovereign Vault contract

MneLINK never interprets private data. Providers (Sovereign Vault first,
anything else later) declare *policy*; MneLINK enforces *movement*. The
manifest below is the formal interface between the two — and, for the
thesis: policy is a Vault concern, enforcement of data movement is a
MneLINK concern.

Provider registration is implemented as of M6.

All endpoints bind to `127.0.0.1:9482` only. Nothing here is reachable
from the network.

## 1. Registration

```
POST /v1/providers/register
{
  "provider_id": "sovereign-vault",
  "name": "Sovereign Vault",
  "collections": [
    { "scope": "vault/health/*",   "default_visibility": "private" },
    { "scope": "vault/finance/*",  "default_visibility": "mesh-locked" },
    { "scope": "vault/projects/*", "default_visibility": "safe" }
  ]
}
→ 200 { "provider_token": "<opaque local secret>" }
```

Rules enforced by `link-core`:

- **Scope ownership.** Only the registered provider (authenticated by its
  `provider_token`) may write entries into its declared scopes. A rogue
  local script cannot publish forged `vault/*` entries.
- **Visibility ceiling.** `default_visibility` is both the default for
  entries pushed without an explicit visibility **and** the maximum
  permissiveness for the collection. An entry in a `private` collection
  can never be pushed as `safe`, even by a buggy provider build
  (`CollectionPolicy::clamp` in `link-types`). Loosening a ceiling
  requires re-registering the manifest — a deliberate, auditable act.
- Registration is idempotent per `provider_id`; re-registering replaces
  the manifest and rotates the token.

Authenticate subsequent pushes with the returned token:

```
POST /v1/context/push
X-Provider-Token: <provider_token>
```

A manifest may only declare collections inside its own `vault/<id>/`
namespace; registering cannot be used to reach another provider's scopes.
Re-registering rotates the token, so the previous one stops working.

## 2. Visibility levels

| Level         | Metadata syncs? | Blob fetch by remote peer      |
|---------------|-----------------|--------------------------------|
| `private`     | **No** — never leaves the device | Impossible via mesh |
| `mesh-locked` | Yes             | Consent prompt on origin device |
| `safe`        | Yes             | Freely fetchable by paired devices |

Consent grants for `mesh-locked` fetches are recorded per
(entry-scope, requesting-device): *allow once*, *always for this device*,
or *deny*. Stored beside `trusted_peers.json`.

## 3. Safe context derivation

The **Vault owns sanitization** — its policy engine produces redacted
summaries, schema-only views, embeddings, whatever its per-collection
policy dictates. MneLINK stays a dumb, trustworthy pipe.

Convention: the provider pushes *paired entries*.

```
raw:      scope=vault/health/exams key=hemograma_2026.pdf
          visibility=mesh-locked   content_hash=b3_AAAA...

derived:  scope=vault/health/exams key=hemograma_2026.safe.md
          visibility=safe          content_hash=b3_BBBB...
          derived_from=b3_AAAA...
```

MneLINK preserves the `derived_from` link without understanding the
redaction, so:

- the UI can show "safe version available" next to a locked item;
- an agent whose fetch of a locked hash is denied can discover the safe
  twin and use that instead.

## 4. Entry lifecycle endpoints (shared with plain agents)

```
POST /v1/context/push          # multipart file or raw JSON payload
GET  /v1/context/query?scope=  # trailing-wildcard scope patterns
GET  /v1/blobs/{hash}          # fetch payload (mesh fetch if not local)
WS   /v1/events                # live catalog update stream
```

Provider pushes must carry the `provider_token`; plain agent pushes into
`mace/*` and UI pushes into `user/*` need no token (localhost-only trust
boundary, same as the Vault's own model for local processes).

## 5. Visibility transitions

Visibility is a normal LWW-updated field, with two special movement rules
in the sync layer:

- `anything → private`: propagates as a **retraction** — remote catalogs
  must drop the metadata they hold.
- `private → anything`: the entry was never synced, so the transition is
  a fresh announcement, not an update.

Both paths are on the M2 test list next to the private-entries sync-filter
leak test — a leak here is the worst bug this product can have.
