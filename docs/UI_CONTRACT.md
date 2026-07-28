# UI contract

`link-ui/index.html` talks to `link-core` through exactly one seam: the
`bridge` object near the bottom of the file. In mock mode it returns
seeded data; in Tauri mode every method is one `invoke`. This file is the
list of commands and events the Rust side must provide — implement these
and the UI needs no changes.

Mode is auto-detected: `window.__TAURI__` present → Tauri mode.

## Commands (Tauri `invoke`)

| Command | Args | Returns |
|---|---|---|
| `get_identity` | — | `{ node_id, fingerprint, alias, kind, data_dir, api, version }` |
| `list_peers` | — | `[{ node_id, fingerprint, alias, kind, paired, online, rtt }]` |
| `list_providers` | — | `[{ provider_id, name, online, collections: [{ scope, default_visibility, items }] }]` |
| `query_catalog` | `{ scope }` | `[MdceEntryView]` |
| `list_grants` | — | `[{ device, fingerprint, scope, mode, granted_at }]` |
| `get_settings` | — | `{ sync_catalog, watch_folder, auto_accept_safe }` |
| `set_setting` | `{ key, value }` | the stored value |
| `pair_device` | `{ nodeId, alias }` | the paired peer |
| `unpair_device` | `{ nodeId }` | — |
| `revoke_grant` | `{ fingerprint, scope }` | — |
| `send_payload` | `{ payload, targets: [node_id] }` | transfer id |
| `push_context` | `{ scope, key, text }` | — |
| `respond_consent` | `{ requestId, decision }` | — |

`kind` is one of `laptop` / `desktop` / `phone` — presentation only, not a
protocol concept. `decision` is `once` / `always` / `deny`.

### `MdceEntryView`

A flattened view of `link_types::MdceEntry` plus two display conveniences:

```json
{
  "id": "…", "scope": "vault/finance/q3", "key": "receipts_q3.csv",
  "content_hash": "b3_…", "content_size": 884736,
  "origin": "Workstation GPU",          // resolved alias, not the raw NodeId
  "visibility": "mesh-locked",
  "provider": "sovereign-vault",
  "modified_at": 1753600000,
  "tags": [],
  "safe_twin": { "key": "…", "content_hash": "b3_…", "content_size": 2048 }
}
```

`safe_twin` is resolved daemon-side by looking up entries whose
`derived_from` equals this entry's `content_hash`. The UI only renders the
link; it never derives or redacts anything (see `PROVIDER_API.md`).

## Events (Tauri `emit` → UI `listen`)

| Event | Payload | UI effect |
|---|---|---|
| `link://peers` | — | refetch peers, re-render Share + Mesh |
| `link://catalog` | — | refetch catalog, re-render Agents |
| `link://grants` | — | refetch grants, re-render Settings |
| `link://transfer` | `{ id, node_id, percent, rate_bps }` | live progress bars |
| `link://consent` | `{ id, device, fingerprint, scope, key, hash, size }` | opens the consent sheet |

`link://consent` is the one event that can interrupt the user at any time,
by design: it is the moment a locked item would otherwise move.

## Fingerprints

The UI expects the `xxxx-xxxx-xxxx` form produced by
`link_core::identity::fingerprint_of`. It derives three colour bars from
the digits so people compare shape and colour before characters — the
same fingerprint must therefore be shown identically by the CLI, the UI,
and any pairing QR.

## What the UI must never do

- Decide visibility, redact content, or infer a "safe" version. Providers
  own policy; `link-core` enforces it; the UI displays the result.
- Reach the network for assets. No CDN, no web fonts, no icon packages —
  the app has to render on an air-gapped LAN.
- Persist state in browser storage. The daemon is the source of truth.
