#!/usr/bin/env bash
# Helper condivisi dagli script lanciati sull'host (si sorgono, non si eseguono):
# percorsi del progetto e unico punto di lettura di config.env.

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    printf 'ERRORE: scripts/lib.sh va sorgato da bash, non eseguito.\n' >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_FILE="$ROOT_DIR/config.env"

# read_config <chiave>: valore esatto da config.env, commenti e righe vuote ignorati.
read_config() {
    local key="$1"
    local value
    if [ -z "${CONFIG_FILE:-}" ] || [ ! -f "$CONFIG_FILE" ]; then
        printf 'ERRORE: config.env non trovato: %s\n' "${CONFIG_FILE:-<non impostato>}" >&2
        return 1
    fi
    value="$(awk -F= -v key="$key" '
        /^[[:space:]]*#/ { next }
        $1 == key {
            sub(/^[^=]*=/, "")
            print
            exit
        }
    ' "$CONFIG_FILE")"
    if [ -z "$value" ]; then
        printf 'ERRORE: parametro %s mancante o vuoto in %s\n' "$key" "$CONFIG_FILE" >&2
        return 1
    fi
    printf '%s\n' "$value"
}

# resolve_profile: risolve RUN_PROFILE (override da shell o config.env) e imposta PROFILE_SUFFIX.
# Condivisa da 01_genera_traffico.sh e 02_attacchi.sh: messaggi e codice di uscita identici.
resolve_profile() {
    RUN_PROFILE="${RUN_PROFILE:-$(read_config RUN_PROFILE)}"
    case "$RUN_PROFILE" in
        prod) PROFILE_SUFFIX=PROD ;;
        dev) PROFILE_SUFFIX=DEV ;;
        *)
            printf 'ERRORE: RUN_PROFILE non valido "%s" (ammessi: prod, dev).\n' "$RUN_PROFILE" >&2
            exit 2
            ;;
    esac
}
