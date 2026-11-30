#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${CEED_TEST_PORT:-19999}"
PSK="TestPSK_CEED_2026_Integration"
MSG="E2E_BURN_AFTER_READING_OK"

SRV_LOG="$(mktemp)"
CLI_LOG="$(mktemp)"
SRV_PID=""

cleanup() {
    if [ -n "$SRV_PID" ] && kill -0 "$SRV_PID" 2>/dev/null; then
        kill "$SRV_PID" 2>/dev/null || true
        wait "$SRV_PID" 2>/dev/null || true
    fi
    rm -f "$SRV_LOG" "$CLI_LOG"
}
trap cleanup EXIT

echo "[E2E 1] Test client/serveur avec PSK valide..."
"$DIR/ceed_server" -p "$PORT" -k "$PSK" -1 >"$SRV_LOG" 2>&1 &
SRV_PID=$!

for _ in $(seq 1 20); do
    if grep -q "Ecoute sur le port" "$SRV_LOG" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

"$DIR/ceed_client" -p "$PORT" -k "$PSK" 127.0.0.1 "$MSG" >"$CLI_LOG" 2>&1
wait "$SRV_PID"
SRV_PID=""

grep -q "Message recu.*$MSG" "$SRV_LOG"
grep -q "Etat detruit : OUI" "$SRV_LOG"
grep -q "Accuse de reception recu du serveur" "$CLI_LOG"
echo "[E2E 1] OK"

echo "[E2E 2] Test rejet MITM / mauvais PSK..."
: >"$SRV_LOG"
: >"$CLI_LOG"
"$DIR/ceed_server" -p "$PORT" -k "$PSK" -1 >"$SRV_LOG" 2>&1 &
SRV_PID=$!

for _ in $(seq 1 20); do
    if grep -q "Ecoute sur le port" "$SRV_LOG" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

if "$DIR/ceed_client" -p "$PORT" -k "WrongPSK" 127.0.0.1 "$MSG" >"$CLI_LOG" 2>&1; then
    echo "ERREUR: le client avec mauvais PSK aurait du echouer"
    exit 1
fi
wait "$SRV_PID"
SRV_PID=""

grep -q "Echec authentification" "$CLI_LOG"
echo "[E2E 2] OK"
