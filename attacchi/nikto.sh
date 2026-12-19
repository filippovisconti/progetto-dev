#!/usr/bin/env bash
# Nikto contro il solo TARGET_URL della rete interna: nessun indirizzo esterno.
set -euo pipefail

target="${1:-${TARGET_URL:-}}"
xff="${2:-}"

if [ -z "$target" ]; then
    printf 'ERRORE: nikto.sh richiede il bersaglio (TARGET_URL).\n' >&2
    exit 2
fi
# Bersaglio accettato: solo TARGET_URL o un suo sottopercorso, mai un altro host.
if [ -z "${TARGET_URL:-}" ]; then
    printf 'ERRORE: TARGET_URL non impostata: bersaglio non verificabile.\n' >&2
    exit 2
fi
base="${TARGET_URL%/}"
case "$target" in
    "$base"|"$base"/*) ;;
    *)
        printf 'ERRORE: bersaglio %s fuori da TARGET_URL %s.\n' "$target" "$TARGET_URL" >&2
        exit 2
        ;;
esac

args=(-h "$target")
if [ -n "$xff" ]; then
    args+=(-Header "X-Forwarded-For: $xff")
fi
exec perl /opt/nikto/program/nikto.pl "${args[@]}"
