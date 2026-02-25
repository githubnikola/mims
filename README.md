# MIMS

MIMS is a local-network messaging tool for macOS/Linux implemented as a single Go binary.
It includes:
- `mims daemon` background service (`mimsd` equivalent)
- signed peer-to-peer API
- LAN discovery over UDP broadcast
- local web UI on `127.0.0.1`
- CLI for trust, ping, message, file send, and inbox access

## Build

```bash
make build
```

Binary output:
- `bin/mims`

## Configure

Create config:

Linux:
- `${XDG_CONFIG_HOME:-~/.config}/mims/config.json`

macOS:
- `~/Library/Application Support/mims/config.json`

Example:

```json
{
  "user": "nikola",
  "discovery_port": 45454,
  "ui_port": 45455,
  "tcp_port": 45456
}
```

Quick config updates from CLI:

```bash
bin/mims --config-name nikola
bin/mims --config-port 45454
```

These commands create `config.json` when missing, or update it when present.

## Run Daemon

```bash
bin/mims daemon
```

or with override:

```bash
bin/mims daemon --user nikola --ui-port 45465 --tcp-port 45466
```

UI is served at `http://127.0.0.1:<ui_port>`.

If `user` is not configured, daemon still starts but reports `status=requires_config` until config is set.

Daemon logs are written to:

- macOS: `~/Library/Application Support/mims/logs/daemon.log`
- Linux: `${XDG_DATA_HOME:-~/.local/share}/mims/logs/daemon.log`

## CLI Usage

```bash
# Discover peers
bin/mims --list

# Create/update config quickly
bin/mims --config-name nikola
bin/mims --config-port 45454

# Trust discovered peer (stores pubkey + fingerprint)
bin/mims trust -u sanja

# Ping
bin/mims -u sanja --ping

# Send message
bin/mims -u sanja -m "hello"

# Send file (<=25MB)
bin/mims -u sanja -f ./report.pdf

# Inbox operations
bin/mims inbox
bin/mims read <id>
bin/mims open <id>
```

## Pairing and Trust

Discovery provides username, IP, public key, and fingerprint.
`mims trust -u <user>` stores that peer in `trusted_peers.json`.

Incoming API messages are accepted only if:
- sender fingerprint exists in trust store
- Ed25519 signature verifies
- timestamp is within +/-120 seconds
- nonce is new (5-minute replay window)

Otherwise daemon returns `401` and rejects storage.

## Ports

Defaults:
- UDP discovery: `45454`
- TCP API: `45456`
- Local UI HTTP: `45455`

All ports are configurable in config or daemon flags.

## Storage

Linux data dir:
- `${XDG_DATA_HOME:-~/.local/share}/mims/`

macOS data dir:
- `~/Library/Application Support/mims/`

Stored artifacts:
- `identity/private_key` (0600)
- `identity/public_key` (0644)
- `trusted_peers.json`
- `peers_cache.json`
- `inbox/messages.jsonl`
- `inbox/index.json`
- `inbox/files/<conversation_id>/...`

## Security Notes

- Authentication + integrity are provided via signed envelopes (Ed25519 + SHA-256 over canonical signable JSON payload).
- Day-1 transport is plain HTTP on LAN (no encryption).
- Local UI endpoints are localhost-only and unsiged by design.

## Smoke Test

Run end-to-end local validation:

```bash
make smoke
```

Smoke test starts two daemons, performs discovery + trust + ping + message + file send, and verifies receiver disk storage.
