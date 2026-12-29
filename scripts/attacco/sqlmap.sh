#!/usr/bin/env bash
# sqlmap su TARGET_URL con X-Forwarded-For: solo nginx nella rete interna, mai indirizzi esterni.
set -euo pipefail

# Tetto wall-clock anti-saturazione: nessun default cablato, va in config/config.esperimento.env.
if [ -z "${SQLMAP_MAX_DURATION_SEC:-}" ]; then
    printf 'ERRORE: SQLMAP_MAX_DURATION_SEC non impostata: impostarla in config/config.esperimento.env.\n' >&2
    exit 2
fi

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
if [ -n "${ATTACK_USER_AGENT:-}" ]; then
    # UA univoco per episodio (D27), propagato dalla campagna via ambiente.
    args+=(-A "$ATTACK_USER_AGENT")
fi
if [ -n "$data" ]; then
    args+=(--data="$data")
fi
if [ -n "$xff" ]; then
    args+=(--headers="X-Forwarded-For: $xff")
fi
# timeout evita che sqlmap superi la finestra prevista dalla campagna.
exec timeout "$SQLMAP_MAX_DURATION_SEC" python /opt/sqlmap/sqlmap.py "${args[@]}"
