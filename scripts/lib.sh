#!/usr/bin/env bash
# Helper condivisi dagli script lanciati sull'host (si sorgono, non si eseguono):
# percorsi del progetto e unico punto di lettura di config.env (D6).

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
