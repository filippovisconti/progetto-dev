#!/usr/bin/env bash
# Helper condivisi dagli script lanciati sull'host (si sorgono, non si eseguono):
# percorsi del progetto e unico punto di lettura di config/config.env e
# config/config.esperimento.env (chiavi disgiunte).

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    printf 'ERRORE: scripts/lib.sh va sorgato da bash, non eseguito.\n' >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_FILE="$ROOT_DIR/config/config.env"
CONFIG_ESPERIMENTO_FILE="$ROOT_DIR/config/config.esperimento.env"

# read_config <chiave>: valore esatto da config/config.env o config/config.esperimento.env,
# commenti e righe vuote ignorati.
read_config() {
    local key="$1"
    local value
    if [ -z "${CONFIG_FILE:-}" ] || [ ! -f "$CONFIG_FILE" ]; then
        printf 'ERRORE: config/config.env non trovato: %s\n' "${CONFIG_FILE:-<non impostato>}" >&2
        return 1
    fi
    if [ -z "${CONFIG_ESPERIMENTO_FILE:-}" ] || [ ! -f "$CONFIG_ESPERIMENTO_FILE" ]; then
        printf 'ERRORE: config/config.esperimento.env non trovato: %s\n' \
            "${CONFIG_ESPERIMENTO_FILE:-<non impostato>}" >&2
        return 1
    fi
    value="$(awk -F= -v key="$key" '
        /^[[:space:]]*#/ { next }
        $1 == key {
            sub(/^[^=]*=/, "")
            print
            exit
        }
    ' "$CONFIG_FILE" "$CONFIG_ESPERIMENTO_FILE")"
    if [ -z "$value" ]; then
        printf 'ERRORE: parametro %s mancante o vuoto in %s e %s\n' \
            "$key" "$CONFIG_FILE" "$CONFIG_ESPERIMENTO_FILE" >&2
        return 1
    fi
    printf '%s\n' "$value"
}

# resolve_profile: risolve RUN_PROFILE (override da shell o config/config.env) e imposta PROFILE_SUFFIX.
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

# expand_run_pattern <pattern> <run>: sostituisce <run> nel pattern letto da config/config.env.
expand_run_pattern() {
    printf '%s\n' "${1//<run>/$2}"
}

# run_pattern_file <chiave>: risolve un pattern di config/config.env per la run in RUN.
run_pattern_file() {
    local pattern
    pattern="$(read_config "$1")"
    expand_run_pattern "$pattern" "$RUN"
}

# resolve_run <run>: valida la run contro RUNS_* e imposta RUN, RUN_GROUP e ATTACK_MODE
# (matrice per RUNS_TEST, challenge per RUNS_CHALLENGE, generalizzazione per RUNS_CONFERMA,
# vuoto per le run senza campagna).
resolve_run() {
    local run="$1" key list
    case "$run" in
        ''|*[!a-z0-9]*)
            printf 'ERRORE: run non valida "%s" (ammesse: RUNS_* in config/config.env).\n' "$run" >&2
            exit 2
            ;;
    esac
    for key in TRAIN VAL TEST CHALLENGE CONFERMA; do
        list="$(read_config "RUNS_$key")"
        case ",$list," in
            *",$run,"*)
                RUN="$run"
                RUN_GROUP="$key"
                case "$key" in
                    TEST) ATTACK_MODE=matrice ;;
                    CHALLENGE) ATTACK_MODE=challenge ;;
                    CONFERMA) ATTACK_MODE=generalizzazione ;;
                    *) ATTACK_MODE="" ;;
                esac
                return 0
                ;;
        esac
    done
    printf 'ERRORE: run non valida "%s" (ammesse: RUNS_* in config/config.env).\n' "$run" >&2
    exit 2
}
