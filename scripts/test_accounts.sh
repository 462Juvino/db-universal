#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --quiet
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BIN="$ROOT/target/debug/db-fase0"
"$BIN" identity --output "$TMP/identity-a.json" >/dev/null
"$BIN" identity --output "$TMP/identity-b.json" >/dev/null
"$BIN" account-create --account-id principal --identity "$TMP/identity-a.json" --path "$TMP/accounts.json" >"$TMP/first.txt"
"$BIN" account-create --account-id segundo --identity "$TMP/identity-b.json" --path "$TMP/accounts.json" >"$TMP/second.txt"
"$BIN" account-create --account-id usuario --identity "$TMP/identity-a.json" --path "$TMP/accounts.json" >"$TMP/member.txt"
"$BIN" account-status --path "$TMP/accounts.json" >"$TMP/status.txt"
grep -q 'role: ADM geral' "$TMP/first.txt"
grep -q 'NOT_CREATED' "$TMP/second.txt"
grep -q 'role: usuário' "$TMP/member.txt"
grep -q 'accounts: 2' "$TMP/status.txt"
printf 'ACCOUNT_REGRESSION=OK\n'
