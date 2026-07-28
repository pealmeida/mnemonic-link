# M3-lite — HTTP Bridge & Real UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Depends on M1 and M2.** Requires `link_core::catalog::Catalog`,
> `link_core::pairing`, `link_core::transfer`, and `link_core::sync`.

**Goal:** `link-ui/index.html` drives a real mesh through the daemon, so v0.1 can
be tested by hand without a Tauri build.

**Architecture:** `link-daemon` serves the commands and events of
`docs/UI_CONTRACT.md` over HTTP and one WebSocket on `127.0.0.1:9482`. The UI
gains a third bridge implementation alongside `tauriBridge` and `mockBridge`,
selected by probing the daemon. Command names, argument names, and event names
are reused **verbatim** from the existing contract, so the Tauri shell remains
valid and both modes can coexist when M4 lands.

**Rationale:** see `docs/superpowers/specs/2026-07-27-v0.1-mvp-definition.md`.
Tauri moves off the v0.1 critical path and joins the mobile work in M4.

**Tech Stack:** axum 0.8 (already wired), tokio, vanilla JS in one HTML file.

## Global Constraints

- **Offline builds only.** No dependency may be added, removed, or changed.
  Use `--offline` on every cargo invocation. In particular: **do not add a
  WebSocket crate** — axum 0.8's `ws` feature is already available through the
  existing dependency, so use `axum::extract::ws`. If it is not enabled, use
  Server-Sent Events via a plain streaming response instead of adding a crate,
  and say so in your report.
- **Loopback only.** Every listener binds `127.0.0.1`. Never `0.0.0.0`. The
  agent API is a local trust boundary (`PROVIDER_API.md` §1).
- **The UI must not reach the network for assets** (`UI_CONTRACT.md`): no CDN,
  no web fonts, no icon packages. Everything stays inline.
- **The UI must not persist state in browser storage.** The daemon is the source
  of truth.
- **The UI never decides visibility or redacts anything.** It renders what the
  daemon reports.
- **No socket binding** in the execution sandbox. That rules out running the
  daemon, serving the UI, and every two-node test. Gate for every task:
  1. `cargo clippy --workspace --all-targets --offline -- -D warnings` — clean.
  2. `cargo test --workspace --offline --lib` — green.
  3. `cargo test --workspace --offline --no-run` — compiles.

  Task 4's browser verification is **reviewer-only** by nature; do not attempt
  it, and do not substitute a weaker check that appears to pass.

---

## File Structure

| File | Responsibility |
|---|---|
| `crates/link-daemon/src/api.rs` | **Modify.** Add the UI-contract routes to the existing M1 router. |
| `crates/link-daemon/src/views.rs` | **Create.** `MdceEntryView` and the other UI-facing shapes, including alias resolution and `safe_twin` lookup. Keeps presentation mapping out of the route handlers. |
| `crates/link-daemon/src/events.rs` | **Create.** The broadcast hub behind `WS /v1/events`. |
| `link-ui/index.html` | **Modify.** Add `httpBridge()` and the mode probe. |
| `link-ui/serve.py` | **Modify.** Note the daemon requirement in its startup banner. |

---

### Task 1: UI-facing view types

**Files:**
- Create: `crates/link-daemon/src/views.rs`

**Interfaces:**
- Produces:
  - `pub struct MdceEntryView` serializing exactly the JSON in `UI_CONTRACT.md`
    — `id, scope, key, content_hash, content_size, origin, visibility, provider,
    modified_at, tags, safe_twin`.
  - `pub struct SafeTwin { pub key: String, pub content_hash: String, pub content_size: u64 }`
  - `pub fn to_view(entry: &MdceEntry, aliases: &HashMap<String, String>, all: &[MdceEntry]) -> MdceEntryView`

Two conversions the contract requires and the UI must never do itself:

- `origin` is the **resolved alias**, not the raw NodeId. Fall back to the
  fingerprint when the origin is not in the trust store, never to the bare id.
- `safe_twin` is found by scanning `all` for an entry whose `derived_from`
  equals this entry's `content_hash`. Resolved daemon-side, per the contract.

- [ ] **Step 1: Write the failing test**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use link_types::Visibility;

    fn entry(key: &str, hash: &str, derived: Option<&str>) -> MdceEntry {
        MdceEntry {
            id: key.into(), scope: "vault/finance/q3".into(), key: key.into(),
            content_hash: hash.into(), content_size: 10,
            origin_device_id: "node-xyz".into(), vector_clock: 1, modified_at: 1,
            ttl_seconds: None, tags: vec![], visibility: Visibility::MeshLocked,
            provider: Some("sovereign-vault".into()),
            derived_from: derived.map(str::to_string), deleted: false,
        }
    }

    #[test]
    fn origin_resolves_to_the_trusted_alias() {
        let mut aliases = HashMap::new();
        aliases.insert("node-xyz".to_string(), "Workstation GPU".to_string());
        let raw = entry("receipts.csv", "b3_AAAA", None);
        let view = to_view(&raw, &aliases, &[raw.clone()]);
        assert_eq!(view.origin, "Workstation GPU");
    }

    #[test]
    fn an_unknown_origin_falls_back_to_a_fingerprint_not_a_raw_id() {
        let raw = entry("receipts.csv", "b3_AAAA", None);
        let view = to_view(&raw, &HashMap::new(), &[raw.clone()]);
        assert_ne!(view.origin, "node-xyz", "must not surface the raw NodeId");
    }

    #[test]
    fn safe_twin_is_linked_by_derived_from() {
        let raw = entry("locked.pdf", "b3_AAAA", None);
        let twin = entry("locked.safe.md", "b3_BBBB", Some("b3_AAAA"));
        let all = vec![raw.clone(), twin.clone()];
        let view = to_view(&raw, &HashMap::new(), &all);
        let t = view.safe_twin.expect("twin should be linked");
        assert_eq!(t.content_hash, "b3_BBBB");
    }

    #[test]
    fn an_entry_with_no_derivative_has_no_twin() {
        let raw = entry("plain.txt", "b3_CCCC", None);
        assert!(to_view(&raw, &HashMap::new(), &[raw.clone()]).safe_twin.is_none());
    }
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --offline -p link-daemon views`
Expected: FAIL — `cannot find function to_view`.

- [ ] **Step 3: Implement**

Serialize with `#[derive(Serialize)]` and field names exactly as in the contract.
For the unknown-origin fallback use `link_core::identity::fingerprint_of_str`,
falling back to `"unknown device"` if the id will not parse.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --offline -p link-daemon views`
Expected: PASS — 4 tests.

- [ ] **Step 5: Commit**

```bash
git add crates/link-daemon/src/views.rs crates/link-daemon/src/main.rs
git commit -m "Add UI-contract view types with alias and safe-twin resolution"
```

---

### Task 2: The command routes

**Files:**
- Modify: `crates/link-daemon/src/api.rs`

Map every command in `UI_CONTRACT.md` to a route. Keep the command name as the
path segment so the contract stays greppable in both directions:

| Command | Route |
|---|---|
| `get_identity` | `GET /v1/ui/get_identity` |
| `list_peers` | `GET /v1/ui/list_peers` |
| `list_providers` | `GET /v1/ui/list_providers` |
| `query_catalog` | `GET /v1/ui/query_catalog?scope=` |
| `list_grants` | `GET /v1/ui/list_grants` |
| `get_settings` | `GET /v1/ui/get_settings` |
| `set_setting` | `POST /v1/ui/set_setting` |
| `pair_device` | `POST /v1/ui/pair_device` |
| `unpair_device` | `POST /v1/ui/unpair_device` |
| `revoke_grant` | `POST /v1/ui/revoke_grant` |
| `send_payload` | `POST /v1/ui/send_payload` |
| `push_context` | `POST /v1/ui/push_context` |
| `respond_consent` | `POST /v1/ui/respond_consent` |

POST bodies use the exact argument names from the contract (`nodeId`, `alias`,
`requestId`, …) so the UI's existing call sites need no argument renaming.

Scope the v0.1 surface honestly rather than faking it:

- `list_providers` returns `[]` until provider registration lands (M3-full).
- `list_grants` / `revoke_grant` / `respond_consent` operate on an empty grant
  store until the consent flow lands (M3-full). `respond_consent` returns 501.
- `query_catalog` with `scope=*` returns the whole catalog.

**Do not invent placeholder data for these.** An empty list is truthful; a fake
provider is not, and the UI renders a designed empty state for exactly this case.

- [ ] **Step 1: Write the failing test**

```rust
    #[test]
    fn every_ui_contract_command_has_a_route() {
        let commands = [
            "get_identity", "list_peers", "list_providers", "query_catalog",
            "list_grants", "get_settings", "set_setting", "pair_device",
            "unpair_device", "revoke_grant", "send_payload", "push_context",
            "respond_consent",
        ];
        for c in commands {
            assert!(
                ui_routes().contains(&c),
                "UI_CONTRACT.md lists `{c}` but no route serves it"
            );
        }
    }
```

Back it with `pub fn ui_routes() -> Vec<&'static str>` listing the registered
command names, built from the same constant the router iterates, so the list
cannot drift from reality.

- [ ] **Step 2: Run to verify it fails, 3: implement, 4: verify it passes**

Run: `cargo test --offline -p link-daemon`

- [ ] **Step 5: Commit**

```bash
git add crates/link-daemon/src/api.rs
git commit -m "Serve the UI contract commands over loopback HTTP"
```

---

### Task 3: The event stream

**Files:**
- Create: `crates/link-daemon/src/events.rs`
- Modify: `crates/link-daemon/src/api.rs`

**Interfaces:**
- Produces: `pub struct Events(tokio::sync::broadcast::Sender<UiEvent>)` with
  `pub fn emit(&self, event: UiEvent)` and
  `pub enum UiEvent { Peers, Catalog, Grants, Transfer {..}, Consent {..} }`.

`WS /v1/events` sends one JSON frame per event: `{"event":"link://peers"}`, or
with the payload for `transfer` and `consent`, matching `UI_CONTRACT.md`.

Emit `Peers` from the discovery ingest, `Catalog` after any catalog upsert, and
`Transfer` from the transfer progress hook. Task 7 of the M1 plan already
collapses duplicate discovery events, which is what keeps this stream from
becoming a re-render storm.

- [ ] **Step 1–5:** Test that a subscriber receives an emitted event and that the
      serialized frame uses the `link://` names verbatim; implement; commit.

```bash
git commit -m "Add the WebSocket event stream for the UI"
```

---

### Task 4: The UI bridge

**Files:**
- Modify: `link-ui/index.html`

Add `httpBridge()` mirroring `tauriBridge()` method for method, and change the
one selection line:

```js
const API = "http://127.0.0.1:9482";
const IS_DAEMON = await probeDaemon();   // GET /v1/ui/get_identity, 1s timeout
const bridge = IS_TAURI ? tauriBridge() : IS_DAEMON ? httpBridge() : mockBridge;
```

`httpBridge` opens `ws://127.0.0.1:9482/v1/events` and routes frames into the
existing `emit(...)` calls, so every renderer keeps working untouched. Set
`bridge.mode = "daemon"`, which the About line and the mock-controls visibility
check already key off (`index.html` around the `#about-line` and `#mock-section`
handling).

On WebSocket close, fall back to polling every 5s rather than going silent, and
surface the degraded state in the About line. A UI that has quietly stopped
updating is worse than one that says it is polling.

- [ ] **Step 1: Verify by hand — there is no JS test harness in this repo**

```bash
cargo run --offline -p link-daemon &
python3 link-ui/serve.py
```

Open the printed address. Expected:
- About line reads `daemon mode`; the Mock controls section is hidden.
- The identity panel shows this node's real fingerprint, matching
  `cargo run --offline -p link-cli -- id`.
- With a second node running and paired, it appears in Share and Mesh.
- `link push mace/agent/test note.md "hello"` makes the entry appear in Agents
  without a reload.

- [ ] **Step 2: Commit**

```bash
git add link-ui/index.html link-ui/serve.py
git commit -m "Add daemon-backed HTTP bridge mode to the UI"
```

---

### Task 5: Update the contract document

**Files:**
- Modify: `docs/UI_CONTRACT.md`

Document the third mode: the command table gains an HTTP-route column, the
events table gains the WebSocket frame shape, and the mode-detection paragraph
covers the daemon probe. Note that `list_providers`, `list_grants`, and
`respond_consent` are stubs until M3-full, so the gap is recorded in the contract
rather than discovered later.

```bash
git commit -m "Document the daemon HTTP mode in the UI contract"
```

---

## v0.1 Acceptance

The four goals from the MVP definition, by hand, on one LAN:

- [ ] Two nodes pair with mutual fingerprint confirmation, both screens showing
      the same `xxxx-xxxx-xxxx`.
- [ ] A file sent from one arrives at the other.
- [ ] Context pushed through `POST /v1/context/push` on A appears in B's catalog.
- [ ] All of it visible and driveable from `link-ui/index.html` in daemon mode.

Known-absent in v0.1, and to be stated plainly in the README rather than left
for a user to discover: provider registration, the consent flow for
`mesh-locked` fetches, transfer progress and resumption, and the Tauri/mobile
shells.
