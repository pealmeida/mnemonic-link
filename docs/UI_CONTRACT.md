# UI contract

`link-ui/index.html` talks to `link-core` through exactly one seam: the
`bridge` object near the bottom of the file. In mock mode it returns
seeded data; in Tauri mode every method is one `invoke`; in daemon mode it
uses the loopback HTTP routes below. This file is the list of commands and
events the Rust side must provide — implement these and the UI needs no
changes.

Mode is auto-detected: `window.__TAURI__` present → Tauri mode; otherwise the
UI probes `GET http://127.0.0.1:9482/v1/ui/get_identity` with a one-second
deadline → daemon mode; otherwise mock mode. The daemon serves this same HTML
at `http://127.0.0.1:9482/`.

## Commands

| Command | Args | HTTP route | Returns |
|---|---|---|---|
| `get_identity` | — | `GET /v1/ui/get_identity` | `{ node_id, fingerprint, alias, kind, data_dir, api, version }` |
| `list_peers` | — | `GET /v1/ui/list_peers` | `[{ node_id, fingerprint, alias, kind, paired, online, source, rtt }]` |
| `list_providers` | — | `GET /v1/ui/list_providers` | `[{ provider_id, name, collections }]` |
| `query_catalog` | `{ scope }` | `GET /v1/ui/query_catalog?scope=` | `[MdceEntryView]` (`scope=*` is all entries) |
| `list_grants` | — | `GET /v1/ui/list_grants` | `[]` until M3-full |
| `get_settings` | — | `GET /v1/ui/get_settings` | `{ sync_catalog, watch_folder, auto_accept_safe }` |
| `set_setting` | `{ key, value }` | `POST /v1/ui/set_setting` | the stored value |
| `pair_device` | `{ nodeId, alias }` | `POST /v1/ui/pair_device` | the paired peer |
| `unpair_device` | `{ nodeId }` | `POST /v1/ui/unpair_device` | — |
| `revoke_grant` | `{ fingerprint, scope }` | `POST /v1/ui/revoke_grant` | `501` until M3-full |
| `send_payload` | `{ payload: { name, text }, targets: [node_id] }` | `POST /v1/ui/send_payload` | transfer id; browser-file upload is not in v0.1 |
| `push_context` | `{ scope, key, text }` | `POST /v1/ui/push_context` | — |
| `respond_consent` | `{ requestId, decision }` | `POST /v1/ui/respond_consent` | `501` until M3-full |
| `pending_pairings` | — | `GET /v1/ui/pending_pairings` | pending pairing requests |
| `respond_pairing` | `{ nodeId, accept }` | `POST /v1/ui/respond_pairing` | `200`, or `404` if no request is waiting |

## What the UI consumes

The front end calls `pending_pairings`, `respond_pairing` and
`tailnet_status` as of M8, alongside the original set.

`vault_status` is deliberately **not** consumed: M6 is descoped from v1, and
surfacing it would advertise a feature that is not shipping.

### Showing a pairing request

The **fingerprint** must be the most prominent element, with wording telling
the user to compare it against the other device. The alias is unverified —
on the test tailnet a Windows PC announced itself as `"This Mac"` — so show
it only with that caveat, never as identification.

A request can lapse while the user is deciding: the handshake budget is 120
seconds. `respond_pairing` then returns 404, which the UI reports as expired
rather than failing silently.

`kind` is one of `laptop` / `desktop` / `phone` — presentation only, not a
protocol concept. `decision` is `once` / `always` / `deny`.

### `GET /v1/ui/tailnet_status`

```json
{ "availability": { "state": "available", "peers": 3 }, "enabled": false }
```

`availability.state` is one of `not-installed`, `inactive` (with a `reason`
carrying Tailscale's own backend state, e.g. `NeedsLogin`), or `available`
(with `peers`, the count of online tailnet devices — not the count running
MneLINK, which is only known after a sweep).

### `GET /v1/ui/pending_pairings`

```json
[{ "node_id": "2270ced9…", "fingerprint": "2270-ced9-a83c",
   "alias": "Windows PC", "requested_at": 1785276549 }]
```

Show the **fingerprint** most prominently and tell the user to compare it
against the other device's screen. `alias` is whatever the requesting device
called itself and is not verified.

### `POST /v1/ui/respond_pairing`

`{"nodeId": "...", "accept": true}` → 200. Returns 404 when no request is
waiting for that device, which usually means the handshake timed out.

### `PeerView.source`

`list_peers` entries now carry `source`: `"lan"`, `"tailnet"`, `"manual"`,
or `"unknown"` for a paired device not currently visible on any path.

### `GET /v1/ui/vault_status`

```json
[{ "name": "personal", "indexed": 42, "skipped": 0,
   "unclassified_folders": ["Inbox", "Templates"], "unclassified_notes": 137 }]
```

`unclassified_*` is the important part. Those notes are **not shared** and
never reach the catalog. This daemon endpoint is deliberately not consumed
by the v1 UI: M6 is descoped, so surfacing it would advertise a feature that
is not shipping.

### `tailnet_enabled` setting

`POST /v1/ui/set_setting` with `{"key":"tailnet_enabled","value":true}`
starts the bridge, and `false` stops it. Defaults to `false`: detecting a
tailnet never means using it. Returns 400 with an explanation when Tailscale
is absent or not logged in.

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

Daemon mode exposes `GET /v1/events`, which long-polls for one JSON frame in
the same shapes: `{"event":"link://peers"}` for a payload-less event, or
`{"event":"link://transfer","payload":{...}}` for payload-bearing events.
The locked v0.1 Axum dependency does not enable WebSockets, so the browser
tries the WebSocket form first and visibly falls back to five-second polling.
This keeps the UI current without adding a network dependency.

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
