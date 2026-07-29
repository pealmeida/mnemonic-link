# M8 — Pairing in the UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let someone accept a pairing request from the desktop app, and stop a lapsed request from lingering in the queue as an un-answerable ghost.

**Architecture:** `PairingQueue` learns to clean up after itself when the waiting future is dropped. The UI gains two bridge methods, a pending-requests card at the top of the Mesh view showing the fingerprint prominently, and a Settings surface for the tailnet bridge.

**Tech Stack:** Rust 2021, tokio, plain JavaScript in a single HTML file.

**Context:** Found during the macOS ↔ Windows acceptance run on 2026-07-28. The daemon and CLI can complete a pairing; the desktop app cannot. It can *initiate* one via `pair_device` but has no way to see or answer an inbound request, so the app is strictly less capable than the CLI for the operation that bootstraps everything else.

## Global Constraints

- **No new crates and no new JS dependencies.** Cargo is offline; the UI is one dependency-free HTML file and stays that way. If you think you need a package not in `Cargo.lock`, STOP and report.
- **Every cargo command takes `--offline`.**
- `crates/link-daemon/src/api.rs` must keep binding `("127.0.0.1", api_port)`.
- **The fingerprint is the security control; the alias is decoration.** Anywhere a pairing request is shown, the fingerprint must be the most prominent element, with wording telling the user to compare it against the other device. A real device on the test tailnet announces itself as `"This Mac"` while being a Windows PC — that is the failure this guards against.
- **Do not change the pairing handshake.** M7 settled that surface.
- **`vault_status` is deliberately not wired into the UI.** M6 is descoped from v1 (see `docs/ROADMAP.md`), so surfacing it would advertise a feature that is not shipping.
- **Definition of done for every task** — all four must pass:
  1. `cargo clippy --workspace --all-targets --offline -- -D warnings` — clean.
  2. `cargo test -p link-types -p link-core -p link-daemon -p link-vault --offline --lib` — green. Run per-crate if the workspace run hangs: that is ADR-9, a known upstream iroh-blobs teardown bug, not yours.
  3. `cargo test --workspace --offline --bins` — green.
  4. `cargo test --workspace --offline --no-run` — compiles.
- Commit after every task with the message given in its final step.

---

## File structure

| File | Responsibility |
|---|---|
| `crates/link-daemon/src/pairing_queue.rs` | Add self-cleanup so a lapsed request leaves no entry behind. |
| `link-ui/index.html` | Bridge methods, the pending-pairing card, and the tailnet Settings row. |
| `docs/UI_CONTRACT.md` | Record what the UI now consumes. |

---

### Task 1: A lapsed request must leave no ghost

**A correctness bug, found reading the code during the acceptance run.** `PairingQueue::request` inserts an entry and then awaits its receiver. When the handshake times out, `pairing::respond`'s timeout cancels that future — but nothing removes the map entry. The result is an entry `pending()` still lists and `resolve()` still reports as answerable, while the peer that asked has long gone. A user would accept it, see "Accepted", and nothing would happen.

This matters now because M7 raised the budget to 120s, so lapsed requests are a routine occurrence rather than a rarity.

**Files:**
- Modify: `crates/link-daemon/src/pairing_queue.rs`

**Interfaces:**
- Consumes: nothing new.
- Produces: unchanged public surface — `request`, `pending`, `resolve`, `cancel_all` keep their signatures.

- [ ] **Step 1: Write the failing test**

Append to the test module in `crates/link-daemon/src/pairing_queue.rs`:

```rust
/// When the handshake times out, `pairing::respond` drops the future that
/// is awaiting our answer. The entry must go with it — otherwise the user
/// sees a request they can "accept" to no effect, because the peer that
/// asked is long gone.
#[tokio::test]
async fn a_lapsed_request_leaves_no_ghost() {
    let q = PairingQueue::new();
    {
        let fut = q.request(info("peer-a"));
        tokio::pin!(fut);
        // Poll once so the entry registers, without letting it resolve.
        tokio::select! {
            _ = &mut fut => panic!("nothing answered it, so it must not resolve"),
            _ = tokio::time::sleep(Duration::from_millis(60)) => {}
        }
        assert_eq!(q.pending().len(), 1, "visible while genuinely waiting");
    } // the handshake timed out: the future is dropped here

    assert!(
        q.pending().is_empty(),
        "a lapsed request must not linger in the listing"
    );
    assert!(
        !q.resolve("peer-a", true),
        "and must not report itself as answerable"
    );
}

/// Cleanup must not eat a newer request from the same peer. A device that
/// retries after a timeout should still be answerable.
#[tokio::test]
async fn cleanup_does_not_remove_a_newer_request_from_the_same_peer() {
    let q = PairingQueue::new();
    {
        let first = q.request(info("peer-b"));
        tokio::pin!(first);
        tokio::select! {
            _ = &mut first => panic!("must not resolve"),
            _ = tokio::time::sleep(Duration::from_millis(60)) => {}
        }
    } // first lapses

    let second = {
        let q = q.clone();
        tokio::spawn(async move { q.request(info("peer-b")).await })
    };
    for _ in 0..50 {
        if !q.pending().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(q.pending().len(), 1, "the retry is waiting");
    assert!(q.resolve("peer-b", true), "and can still be answered");
    assert!(second.await.unwrap());
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `cargo test -p link-daemon --offline --lib pairing_queue`
Expected: FAIL — `a_lapsed_request_leaves_no_ghost` finds the entry still present after the drop.

- [ ] **Step 3: Give each entry an identity**

In `crates/link-daemon/src/pairing_queue.rs`, add a monotonic ticket number so cleanup can tell its own entry from a newer one. Extend `Waiting`:

```rust
struct Waiting {
    /// Distinguishes this attempt from a later retry by the same peer, so
    /// cleanup never removes someone else's entry.
    ticket: u64,
    info: PendingPairing,
    responder: oneshot::Sender<bool>,
}
```

and the queue:

```rust
#[derive(Clone, Default)]
pub struct PairingQueue {
    inner: Arc<Mutex<HashMap<String, Waiting>>>,
    next_ticket: Arc<std::sync::atomic::AtomicU64>,
}
```

- [ ] **Step 4: Remove the entry when the waiter goes away**

Add a guard whose `Drop` cleans up, and use it in `request`:

```rust
/// Removes its entry when dropped — including when the caller's future is
/// cancelled by the handshake timeout. Without this a lapsed request stays
/// in the listing forever, answerable in appearance only.
struct Ticket {
    inner: Arc<Mutex<HashMap<String, Waiting>>>,
    node_id: String,
    ticket: u64,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut guard = self.inner.lock().expect("poisoned");
        // Only remove our own attempt. A retry that superseded us owns the
        // slot now and must survive our cleanup.
        if guard.get(&self.node_id).is_some_and(|w| w.ticket == self.ticket) {
            guard.remove(&self.node_id);
        }
    }
}
```

Rewrite `request`:

```rust
    pub async fn request(&self, info: PendingPairing) -> bool {
        let (tx, rx) = oneshot::channel();
        let node_id = info.node_id.clone();
        let ticket = self
            .next_ticket
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut guard = self.inner.lock().expect("poisoned");
            // A retry replaces the earlier attempt; the superseded sender is
            // dropped here, waking its waiter with an Err.
            guard.insert(
                node_id.clone(),
                Waiting {
                    ticket,
                    info,
                    responder: tx,
                },
            );
        }
        // Dropped on every exit path, including cancellation.
        let _cleanup = Ticket {
            inner: self.inner.clone(),
            node_id,
            ticket,
        };
        // A dropped sender means superseded or cancelled: refuse, never hang.
        rx.await.unwrap_or(false)
    }
```

`resolve` and `cancel_all` need no change: they remove the entry themselves, and the guard's ticket check makes its later drop a no-op.

- [ ] **Step 5: Run the tests**

Run: `cargo test -p link-daemon --offline --lib pairing_queue`
Expected: PASS, 7 tests.

- [ ] **Step 6: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test -p link-types -p link-core -p link-daemon -p link-vault --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 7: Commit**

```bash
git add crates/link-daemon/src/pairing_queue.rs
git commit -m "Remove a pairing request when its handshake lapses

request() inserted an entry then awaited its receiver. When the handshake
timed out the awaiting future was cancelled, but nothing removed the entry —
so pending() kept listing it and resolve() kept reporting it answerable,
while the peer that asked had gone. Accepting it would say 'Accepted' and do
nothing.

A drop guard cleans up on every exit path including cancellation, and a
ticket number stops it removing a newer retry from the same peer."
```

---

### Task 2: Bridge methods for pending pairings

`link-ui/index.html` holds three bridges — `mockBridge`, the Tauri `invoke` bridge, and `httpBridge`. All three expose the same method names so the views never learn which is live.

Note the Tauri `invoke` bridge is currently dead code: `crates/link-app/tauri.conf.json` points the window at `http://127.0.0.1:9482/`, so the app loads the daemon-served UI and `probeDaemon()` selects `httpBridge`. Add the methods to it anyway — a bridge that silently lacks a method is a trap for whoever revives it.

**Files:**
- Modify: `link-ui/index.html` — all three bridge definitions

**Interfaces:**
- Consumes: `GET /v1/ui/pending_pairings`, `POST /v1/ui/respond_pairing` (M7 Task 3).
- Produces: `bridge.getPendingPairings()` → array of `{node_id, fingerprint, alias, requested_at}`; `bridge.respondPairing(nodeId, accept)` → resolves on success.

- [ ] **Step 1: Add to the HTTP bridge**

In `httpBridge`, beside `pair:` and `unpair:`:

```js
    getPendingPairings: () => request("/v1/ui/pending_pairings"),
    respondPairing: (nodeId, accept) => request("/v1/ui/respond_pairing", json({ nodeId: nodeId, accept: accept })),
```

- [ ] **Step 2: Add to the Tauri bridge**

In the `invoke` bridge's returned object, beside `pair:`:

```js
    // Unused while the shell loads the daemon-served UI, but kept in step so
    // the bridges cannot silently diverge.
    getPendingPairings: () => invoke("pending_pairings"),
    respondPairing: (nodeId, accept) => invoke("respond_pairing", { nodeId: nodeId, accept: accept }),
```

- [ ] **Step 3: Add to the mock bridge**

Find `mockBridge` and give it a request to render against, so the card can be developed and demoed without two machines:

The mock keeps its data in a `MOCK` object and its methods are `async`, so
follow that shape exactly (see `mockBridge` at `link-ui/index.html:1150`):

```js
  getPendingPairings: async () => (MOCK.pendingPairings || []).slice(),

  respondPairing: async (nodeId, accept) => {
    MOCK.pendingPairings = (MOCK.pendingPairings || []).filter(p => p.node_id !== nodeId);
    if (accept) {
      const p = MOCK.peers.find(x => x.node_id === nodeId);
      if (p) p.paired = true;
    }
    emit("peers", null);
  },
```

Add a `pendingPairings: []` entry to the `MOCK` object beside `peers`, so
seeding one for Task 3's visual check is a one-line edit.

- [ ] **Step 4: Verify nothing broke**

Open `link-ui/index.html` in a browser with no daemon running. The mock bridge must still render every view without a console error. Adding methods to a bridge cannot break the views, but confirm rather than assume.

- [ ] **Step 5: Commit**

```bash
git add link-ui/index.html
git commit -m "Add pending-pairing bridge methods

All three bridges gain getPendingPairings and respondPairing. The Tauri
invoke bridge is dead code while the shell loads the daemon-served UI, but
it is kept in step so the bridges cannot silently diverge."
```

---

### Task 3: The pending-pairing card

**Files:**
- Modify: `link-ui/index.html` — `refresh()` (~line 1985), `renderMesh()` (~line 1437), the Mesh view markup, and the Mesh click handler

**Interfaces:**
- Consumes: `bridge.getPendingPairings()`, `bridge.respondPairing()` (Task 2).
- Produces: nothing later tasks depend on.

- [ ] **Step 1: Fetch pending requests on refresh**

In `refresh()`, extend the parallel fetch. Keep the existing indices stable by appending:

```js
async function refresh() {
  const r = await Promise.all([
    bridge.getIdentity(), bridge.getPeers(), bridge.getProviders(),
    bridge.getCatalog(), bridge.getGrants(), bridge.getSettings(),
    bridge.getPendingPairings(),
  ]);
  state.identity  = r[0];
  state.peers     = r[1];
  state.providers = r[2];
  state.catalog   = r[3];
  state.grants    = r[4];
  state.settings  = r[5];
  state.pendingPairings = r[6] || [];
  renderAll();
}
```

Initialise `state.pendingPairings = []` wherever `state` is first defined, so the first render before any fetch does not read `undefined`.

- [ ] **Step 2: Add the card markup**

In the Mesh view's HTML, immediately **above** the paired-devices section — an inbound request is the most urgent thing on that screen:

```html
          <section class="card" id="pending-pairing-card" hidden>
            <div class="card-head">
              <h2>Pairing requests</h2>
              <span class="pill pill-warn">action needed</span>
            </div>
            <div id="pending-pairing-list"></div>
          </section>
```

If `pill-warn` does not exist, use whatever class the consent prompt uses for its amber state — the visual language for "needs a human" is already established there.

- [ ] **Step 3: Render it**

At the top of `renderMesh()`:

```js
  const pending = state.pendingPairings || [];
  const card = $("#pending-pairing-card");
  card.hidden = pending.length === 0;
  $("#pending-pairing-list").innerHTML = pending.map(p =>
    '<div class="row">' +
      '<div class="glyph" style="--accent: var(--lock)">' + icon("shield", 19) + "</div>" +
      '<div class="row-main">' +
        '<div class="row-title">A device wants to pair</div>' +
        '<div style="margin-top:6px">' + fpChip(p.fingerprint) + "</div>" +
        '<div class="row-sub" style="margin-top:6px">Compare this fingerprint with the other device before accepting. ' +
          'It calls itself &ldquo;' + esc(p.alias) + '&rdquo;, which nothing verifies.</div>' +
      "</div>" +
      '<button class="btn btn-quiet" data-pair-deny="' + esc(p.node_id) + '">Deny</button>' +
      '<button class="btn" data-pair-accept="' + esc(p.node_id) + '">Accept</button>' +
    "</div>"
  ).join("");
```

`icon("shield", 19)` is correct — the file's icon set is `check`, `copy`,
`file`, `link`, `lock`, `shield`, `vault`, `x`. Do not invent a new glyph.

The alias wording is deliberate. On the test tailnet a Windows PC announces itself as `"This Mac"`; showing the alias without that caveat would invite exactly the wrong comparison.

- [ ] **Step 4: Wire the buttons**

In the Mesh view's click handler, beside the existing `data-pair` / `data-unpair` handling:

```js
        const accept = e.target.closest("[data-pair-accept]");
        if (accept) {
          const id = accept.getAttribute("data-pair-accept");
          accept.disabled = true;
          try {
            await bridge.respondPairing(id, true);
          } catch (err) {
            // A lapsed request is the common failure: the peer gave up while
            // the user was deciding. Say so rather than failing silently.
            accept.disabled = false;
            toast("That request has expired — ask the other device to try again.");
          }
          await refresh();
          return;
        }
        const deny = e.target.closest("[data-pair-deny]");
        if (deny) {
          await bridge.respondPairing(deny.getAttribute("data-pair-deny"), false);
          await refresh();
          return;
        }
```

`toast(msg)` exists at `link-ui/index.html:1075`. Use it; do not add a
second notification mechanism.

- [ ] **Step 5: Refresh on the peers event**

The daemon emits `UiEvent::Peers` when a request arrives, and the HTTP bridge polls `peers` every five seconds. Confirm the `peers` event handler calls `refresh()` (or at least re-fetches pending pairings) so a request appears without the user reloading. If it only re-renders from cached state, extend it to re-fetch.

- [ ] **Step 6: Verify against the mock**

Open `link-ui/index.html` directly in a browser (no daemon). Seed `mockState.pendingPairings` with one entry and confirm: the card appears above paired devices, the fingerprint is the visually dominant element, Accept removes it, and with an empty list the card is hidden entirely.

- [ ] **Step 7: Commit**

```bash
git add link-ui/index.html
git commit -m "Show inbound pairing requests in the Mesh view

The desktop app could initiate a pairing but had no way to see or answer an
inbound one, leaving it strictly less capable than the CLI for the operation
that bootstraps everything else.

The card sits above paired devices because an inbound request is the most
urgent thing on that screen, and leads with the fingerprint: on the test
tailnet a Windows PC announces itself as 'This Mac', so the alias is shown
only with the caveat that nothing verifies it."
```

---

### Task 4: Tailnet status in Settings

The daemon has exposed `GET /v1/ui/tailnet_status` and accepted `tailnet_enabled` since M5/M7, and the UI has never called either — so the bridge can only be turned on from a terminal.

**Files:**
- Modify: `link-ui/index.html` — bridges, `refresh()`, the Settings view markup and render

**Interfaces:**
- Consumes: `GET /v1/ui/tailnet_status`, `POST /v1/ui/set_setting` with key `tailnet_enabled`.
- Produces: nothing later tasks depend on.

- [ ] **Step 1: Add the bridge method**

`httpBridge`:

```js
    getTailnetStatus: () => request("/v1/ui/tailnet_status"),
```

Tauri bridge:

```js
    getTailnetStatus: () => invoke("tailnet_status"),
```

Mock bridge:

```js
    getTailnetStatus: () => Promise.resolve({ availability: { state: "available", peers: 2 }, enabled: false }),
```

- [ ] **Step 2: Fetch it**

Append `bridge.getTailnetStatus()` to the `Promise.all` in `refresh()` and store it as `state.tailnet = r[7]`. Initialise `state.tailnet = null` where `state` is defined.

- [ ] **Step 3: Render a Settings row**

In the Settings view, beside the existing toggles:

```js
  const t = state.tailnet;
  const host = $("#tailnet-setting");
  if (!t) {
    host.innerHTML = "";
  } else if (t.availability.state === "not-installed") {
    host.innerHTML = '<div class="row"><div class="row-main">' +
      '<div class="row-title">Reach devices on other networks</div>' +
      '<div class="row-sub">Tailscale is not installed on this device.</div>' +
      "</div></div>";
  } else if (t.availability.state === "inactive") {
    host.innerHTML = '<div class="row"><div class="row-main">' +
      '<div class="row-title">Reach devices on other networks</div>' +
      '<div class="row-sub">Tailscale is installed but not ready (' + esc(t.availability.reason) + '). ' +
      "Run <code>tailscale up</code> and log in.</div>" +
      "</div></div>";
  } else {
    host.innerHTML = '<div class="row"><div class="row-main">' +
      '<div class="row-title">Reach devices on other networks</div>' +
      '<div class="row-sub">' + t.availability.peers + " device(s) on your tailnet. " +
      "Pairing is still required — being on your tailnet grants nothing by itself.</div>" +
      "</div>" +
      '<button class="btn" data-tailnet="' + (t.enabled ? "off" : "on") + '">' +
      (t.enabled ? "Turn off" : "Turn on") + "</button></div>";
  }
```

Add `<div id="tailnet-setting"></div>` to the Settings markup where the row should appear.

The "pairing is still required" wording is load-bearing: ADR-10 turns on Tailscale supplying reachability and never trust, and a Settings screen is exactly where someone might assume otherwise.

- [ ] **Step 4: Wire the button**

In the Settings click handler:

```js
        const tn = e.target.closest("[data-tailnet]");
        if (tn) {
          const turnOn = tn.getAttribute("data-tailnet") === "on";
          tn.disabled = true;
          try {
            await bridge.setSetting("tailnet_enabled", turnOn);
          } catch (err) {
            tn.disabled = false;
            toast("Could not change the tailnet bridge — is Tailscale running?");
          }
          await refresh();
          return;
        }
```

The daemon returns 400 when `enable()` fails, so a real failure surfaces rather than appearing to succeed.

- [ ] **Step 5: Verify against the mock**

With the mock bridge, confirm all three states render: `not-installed`, `inactive` with its reason, and `available` with a working toggle label.

- [ ] **Step 6: Commit**

```bash
git add link-ui/index.html
git commit -m "Surface the tailnet bridge in Settings

The daemon has exposed tailnet_status since M5 and the UI never called it,
so the bridge could only be turned on from a terminal.

Says plainly that pairing is still required: a Settings screen is exactly
where someone might assume being on a tailnet grants access, and ADR-10
turns on it not doing so."
```

---

### Task 5: Documentation

**Files:**
- Modify: `docs/UI_CONTRACT.md`

- [ ] **Step 1: Record what the UI now consumes**

Add to `docs/UI_CONTRACT.md`:

```markdown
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
```

- [ ] **Step 2: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test -p link-types -p link-core -p link-daemon -p link-vault --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 3: Commit**

```bash
git add docs/UI_CONTRACT.md
git commit -m "Document what the UI consumes

Records the fingerprint-over-alias rule for pairing requests, and why
vault_status is deliberately not surfaced."
```

---

## Manual acceptance (human, not agent)

1. Start a daemon; open `http://127.0.0.1:9482/`.
2. From a second machine, initiate pairing.
3. The Mesh view shows a **Pairing requests** card above paired devices, leading with the fingerprint.
4. Compare it against the initiating device's screen, then Accept.
5. The card disappears, the device moves into paired devices, and a file transfers between them.
6. Leave a request unanswered for over two minutes, then click Accept: the UI must say the request expired, and the card must not reappear on refresh.
7. In Settings, the tailnet row reflects the real state and its toggle survives a daemon restart.
