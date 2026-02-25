#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

BIN="$ROOT_DIR/bin/mims"
mkdir -p "$ROOT_DIR/bin" "$ROOT_DIR/.gocache"
GOCACHE="$ROOT_DIR/.gocache" go build -o "$BIN" ./cmd/mims

TMP="$(mktemp -d)"
A_HOME="$TMP/alice-home"
B_HOME="$TMP/bob-home"
mkdir -p "$A_HOME" "$B_HOME"

mkcfg() {
  local home="$1"
  local user="$2"
  local dport="$3"
  local uiport="$4"
  local tcpport="$5"
  local cfg
  if [[ "$(uname -s)" == "Darwin" ]]; then
    cfg="$home/Library/Application Support/mims/config.json"
  else
    cfg="$home/.config/mims/config.json"
  fi
  mkdir -p "$(dirname "$cfg")"
  cat > "$cfg" <<JSON
{
  "user": "$user",
  "discovery_port": $dport,
  "ui_port": $uiport,
  "tcp_port": $tcpport
}
JSON
}

mkcfg "$A_HOME" "alice" 45454 45555 45556
mkcfg "$B_HOME" "bob" 45454 45655 45656

ALOG="$TMP/alice.log"
BLOG="$TMP/bob.log"

cleanup() {
  set +e
  [[ -n "${A_PID:-}" ]] && kill "$A_PID" >/dev/null 2>&1
  [[ -n "${B_PID:-}" ]] && kill "$B_PID" >/dev/null 2>&1
  wait >/dev/null 2>&1 || true
}
trap cleanup EXIT

HOME="$A_HOME" "$BIN" daemon >"$ALOG" 2>&1 &
A_PID=$!
HOME="$B_HOME" "$BIN" daemon >"$BLOG" 2>&1 &
B_PID=$!

sleep 1

echo "[smoke] waiting for discovery"
for _ in $(seq 1 20); do
  if HOME="$A_HOME" "$BIN" --list | grep -q "bob" && HOME="$B_HOME" "$BIN" --list | grep -q "alice"; then
    break
  fi
  sleep 0.4
done

echo "[smoke] trusting peers"
HOME="$A_HOME" "$BIN" trust -u bob >/dev/null
HOME="$B_HOME" "$BIN" trust -u alice >/dev/null

echo "[smoke] ping"
HOME="$A_HOME" "$BIN" -u bob --ping >/dev/null

echo "[smoke] message"
MSG="smoke-hello-$(date +%s)"
HOME="$A_HOME" "$BIN" -u bob -m "$MSG" >/dev/null

echo "[smoke] file"
TEST_FILE="$TMP/hello.txt"
echo "smoke-file" > "$TEST_FILE"
HOME="$A_HOME" "$BIN" -u bob -f "$TEST_FILE" >/dev/null

sleep 1

if [[ "$(uname -s)" == "Darwin" ]]; then
  B_MSG_PATH="$B_HOME/Library/Application Support/mims/inbox/messages.jsonl"
else
  B_MSG_PATH="$B_HOME/.local/share/mims/inbox/messages.jsonl"
fi

if [[ ! -f "$B_MSG_PATH" ]]; then
  echo "[smoke] FAIL: expected inbox at $B_MSG_PATH"
  exit 1
fi

if ! grep -q "$MSG" "$B_MSG_PATH"; then
  echo "[smoke] FAIL: message not stored"
  exit 1
fi

if ! grep -q '"kind":"file"' "$B_MSG_PATH"; then
  echo "[smoke] FAIL: file record not stored"
  exit 1
fi

echo "[smoke] PASS"
echo "[smoke] logs: $ALOG $BLOG"
