# Prompt: Build MIMS (local-network messaging) — Go, single-binary, daemon + CLI + local web UI

You are an autonomous coding agent running inside a git repo workspace.
Your job is to implement **MIMS**: a local-network messaging system for Linux + macOS.

## Before doing anything

1. Inspect repository state (`ls`, existing files). If repo is empty, initialize a new Go module.
2. Create a clear plan/checklist and then execute it.
3. Prefer the simplest working implementation that meets requirements. Avoid gold-plating.

---

## Goal

Deliver a working **single-binary** Go implementation that provides:

- **`mims daemon`** (aka `mimsd`): background service
  - Discovers peers on the same LAN via UDP broadcast
  - Listens for incoming verified requests
  - Stores messages/files to disk
  - Serves a minimal local web UI (`http://127.0.0.1:<ui_port>`) with:
    - Peer list (last seen)
    - Conversation history
    - Input field + send button
    - Received files list + "Open" action (OS open)

- **`mims` CLI:**
  - `mims --list`
  - `mims -u <user> --ping`
  - `mims trust -u <user>` (trust discovered peer)
  - `mims -u <user> -m "message"`
  - `mims -u <user> -f ./path/to/file.pdf`
  - `mims inbox` (list recent)
  - `mims read <id>`
  - `mims open <id>` (open file or show message)

**Hard requirement:** installation must not require additional system packages.  
Implementation should be **Go standard library only** (no third-party deps), unless absolutely necessary and very small—prefer none.

---

## Core constraints / principles

- Keep it small: discovery, send, receive, verify, store, open, and a minimal UI.
- Verification is mandatory: daemon MUST reject untrusted/invalid messages.
- Default ports:
  - UDP discovery: `45454`
  - TCP API (HTTP): `45456`
  - Local UI HTTP: `45455`
- OS support: macOS + Linux.
- No DB required for day-1: use JSONL + files on disk.
- Avoid complexity: implement signed envelopes + anti-replay with timestamp + nonce.

---

## Technical spec (implement exactly)

### 1) Identity & trust

On first run of daemon:

- Generate Ed25519 keypair using Go stdlib (`crypto/ed25519`).
- Persist under app data dir:
  - macOS: `~/Library/Application Support/mims/`
  - Linux: `${XDG_DATA_HOME:-~/.local/share}/mims/`

Store:

- `identity/private_key` (0600)
- `identity/public_key` (0644)

Compute `fingerprint` as first 12 hex chars of SHA-256(public_key).

Trust store:

- `trusted_peers.json` mapping: handle → `{ public_key_b64, fingerprint, last_ip, last_seen }`

### 2) Discovery (UDP broadcast)

**Daemon:**

- Listen on UDP `45454`.
- If receives `MIMS_DISCOVER_V1` probe, respond unicast with JSON:
  - `{ "proto":"MIMS_DISCOVER_V1", "user":"<handle>", "device_id":"<fp>", "tcp_port":45456, "ui_port":45455, "fingerprint":"<fp>", "pubkey_b64":"...", "ts":<unix> }`

**CLI `--list`:**

- Broadcast probe to:
  - `255.255.255.255:45454`
  - and each interface broadcast if possible (best effort).
- Collect replies for ~500ms–1s, display table (user, ip, fingerprint, last_seen).

Maintain `peers_cache.json` (last seen discovered peers) as fallback display.

### 3) Message/API protocol (HTTP over TCP, signed envelope)

Daemon runs HTTP server on `:45456` exposing:

- `POST /v1/ping`
- `POST /v1/message`
- `POST /v1/file/init`
- `POST /v1/file/upload` (single-shot upload is OK for day-1)
- `POST /v1/file/commit`

All requests must be a JSON envelope:

```json
{
  "proto": "MIMS_V1",
  "type": "ping|message|file_init|file_upload|file_commit",
  "from_user": "nikola",
  "from_fingerprint": "ab12cd34ef56",
  "to_user": "sanja",
  "ts": 1700000000,
  "nonce": "base64(16-32 bytes)",
  "body": { "…type-specific…" },
  "sig": "base64(ed25519.Sign(privateKey, sha256(canonical_json_without_sig)))"
}
```

**Rules:**

- Receiver verifies:
  - `to_user` matches its configured handle (or allow `""` for ping)
  - `from_fingerprint` exists in `trusted_peers.json`
  - Signature verifies with trusted pubkey
  - `ts` within ±120 seconds of now
  - `nonce` not seen in last 5 minutes (in-memory map with expiry)

If any check fails: return HTTP 401 with JSON error `{ code, message }`.

**Type bodies:**

- `ping`: `{ "msg":"ping" }` → response `{ "ok": true, "your_ip": "...", "server_ts": ... }`
- `message`: `{ "text": "..." }`
- `file_init`: `{ "name":"file.pdf", "size":123, "sha256":"hex", "mime":"application/pdf" }` → response `{ "upload_id":"..." }`
- `file_upload`: `{ "upload_id":"...", "data_b64":"..." }` (day-1: accept up to 25MB; if larger, reject with helpful error)
- `file_commit`: `{ "upload_id":"..." }`

### 4) Storage format

Write to disk immediately.

**Maintain:**

- `inbox/messages.jsonl` append-only JSON lines (each line: message record)
- `inbox/files/<conversation_id>/<timestamp>_<safe_filename>` for files
- `inbox/index.json` (small) for fast UI load (optional but helpful)

**Message record:**

```json
{
  "id": "…",
  "kind": "message|file",
  "from": "sanja",
  "to": "nikola",
  "ts": 1700000000,
  "text": "…",
  "file_path": "…",
  "file_name": "…",
  "file_size": 123,
  "file_sha256": "hex",
  "from_fingerprint": "…"
}
```

- `text` — if message
- `file_path` — if file

Conversation id can be `min(from,to)+"__"+max(from,to)`.

### 5) Minimal local Web UI

Daemon serves on `127.0.0.1:45455`:

- `GET /` HTML+JS (no frameworks; embed assets using Go `embed`)
- **UI requirements:**
  - Left: list of peers (from cache/trust store)
  - Center: selected conversation messages (load from JSONL/index)
  - Bottom: input + send
  - Files: list + button "Open"

**UI talks to daemon** via localhost endpoints (no signature needed because localhost), e.g.:

- `GET /ui/peers`
- `GET /ui/conversations`
- `GET /ui/messages?conversation_id=...`
- `POST /ui/send` → triggers same sending flow as CLI (sign + send to peer)
- `POST /ui/open` → opens file with OS command:
  - macOS: `open <path>`
  - Linux: `xdg-open <path>` (best effort)

### 6) CLI commands

Implement as subcommands with `flag` package, e.g.:

- `mims daemon --user nikola` (or config file)
- `mims --list`
- `mims trust -u sanja` (trust discovered peer; if multiple, pick most recent; store pubkey)
- `mims -u sanja --ping`
- `mims -u sanja -m "hi"`
- `mims -u sanja -f ./a.pdf`
- `mims inbox`
- `mims read <id>`
- `mims open <id>`

### 7) Config

Support config file at:

- `${XDG_CONFIG_HOME:-~/.config}/mims/config.json` (Linux)
- `~/Library/Application Support/mims/config.json` (macOS acceptable)

**Config fields:**

- `user` (required for daemon)
- optional port overrides

If config missing, daemon must fail with a clear message telling how to set user.

---

## Deliverables (must exist in repo)

1. **Working Go code** with clear package structure:
   - `cmd/mims/main.go`
   - internal packages: `discovery`, `crypto`, `store`, `api`, `ui`, `config`, `peer`
2. **Embedded UI assets** (simple HTML/JS/CSS) using `//go:embed`.
3. **`README.md`** with:
   - what it is
   - install/build
   - run daemon
   - example CLI usage
   - pairing/trust explanation + fingerprints
   - ports + security notes (signatures; no encryption day-1)
4. **`Makefile`** (or `justfile`) with:
   - `make build`
   - `make run-daemon`
   - `make smoke` (basic local smoke tests)
5. **Smoke test script** (shell or Go) that:
   - starts two daemons on different ports (or same machine with port overrides)
   - discovers
   - trusts
   - sends ping + message
   - verifies message stored on disk

---

## Definition of Done

- Two daemons on same LAN (or same machine with different ports) can:
  - discover each other
  - trust
  - ping
  - send message
  - send small file
  - receiver stores to disk and shows in UI + inbox CLI
- Untrusted sender is rejected (401) and nothing is stored.
- Replay with same nonce is rejected.
- No third-party packages.
- Code is well-commented, especially around security envelope + canonicalization.

---

## Implementation notes (important)

- **Canonical JSON:** implement your own deterministic encoding for signing:
  - Create a struct without `Sig`, marshal with `encoding/json`, but ensure stable field order by using struct fields (not maps) in the "signable" payload.
  - Avoid maps in signable region or normalize them.
- **File size limit** day-1: 25MB; error message must suggest future chunking.
- **Handle multiple discovered devices** with same username: pick newest by ts, but show `fingerprint` in list.
- **Ensure file paths** are sanitized (no directory traversal).
- **Permissions:** private key file must be 0600.

---

## Watch-outs (agent self-checks before final report)

- Did you accidentally introduce third-party dependencies?
- Are you signing a deterministic payload (no map randomization)?
- Are ts window + nonce replay checks actually enforced?
- Do you ever store untrusted content to disk?
- Are ports configurable so smoke test can run two daemons on one machine?
- Are macOS/Linux data directories correct and created if missing?
- Is `open` implemented safely (no shell injection; use exec with args)?

---

## Final report

At the end, output:

- Summary of what was built
- How to run two daemons locally (exact commands)
- How to send a message + file
- Where data is stored on disk
- How verification/trust works (short)
- Smoke test command and expected output
