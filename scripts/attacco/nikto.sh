#!/usr/bin/env bash
# Nikto contro il solo TARGET_URL della rete interna: nessun indirizzo esterno.
set -euo pipefail

# Limiti anti-saturazione: nessun default cablato, vanno configurati in config/config.esperimento.env.
for var in NIKTO_MAX_DURATION_SEC NIKTO_PAUSE_SEC; do
    if [ -z "${!var:-}" ]; then
        printf 'ERRORE: %s non impostata: impostarla in config/config.esperimento.env.\n' "$var" >&2
        exit 2
    fi
done

target="${1:-${TARGET_URL:-}}"
xff="${2:-}"

if [ -z "$target" ]; then
    printf 'ERRORE: nikto.sh richiede il bersaglio (TARGET_URL).\n' >&2
    exit 2
fi
if [ -z "$xff" ]; then
    printf 'ERRORE: nikto.sh richiede IP attaccante per X-Forwarded-For.\n' >&2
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

# Plugin httpoptions escluso: i suoi probe TRACE/PROPFIND non applicano
# -Add-header e uscirebbero con l'IP del container invece di quello dell'episodio.
args=(-h "$target" -Plugins "@@DEFAULT;-httpoptions")
if [ -n "${ATTACK_USER_AGENT:-}" ]; then
    # UA univoco per episodio (D27), propagato dalla campagna via ambiente.
    args+=(-useragent "$ATTACK_USER_AGENT")
fi
args+=(-Add-header "X-Forwarded-For: $xff")
# timeout evita che Nikto satur juice-shop per l'intera finestra (504 su Locust).
exec timeout "$NIKTO_MAX_DURATION_SEC" perl /opt/nikto/program/nikto.pl "${args[@]}" -Pause "$NIKTO_PAUSE_SEC"
