#!/usr/bin/env bash
# sqlmap su TARGET_URL con X-Forwarded-For: nessun indirizzo esterno (regola 4).
set -euo pipefail

target="${1:-${TARGET_URL:-}}"
xff="${2:-}"
data="${3:-}"

if [ -z "$target" ]; then
    printf 'ERRORE: sqlmap.sh richiede il bersaglio (TARGET_URL).\n' >&2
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

args=(-u "$target" --batch --flush-session --ignore-redirects)
if [ -n "$data" ]; then
    args+=(--data="$data")
fi
if [ -n "$xff" ]; then
    args+=(--headers="X-Forwarded-For: $xff")
fi
exec python /opt/sqlmap/sqlmap.py "${args[@]}"
