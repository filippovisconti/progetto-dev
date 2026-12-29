#!/usr/bin/env bash
# Genera una run di traffico normale con Locust: train, cal o test.
# Apre lo stack, tronca il log di Nginx, scrive il manifest e chiude tutto anche su errore.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$SCRIPT_DIR/lib.sh"
MANIFEST_TOOL="src.admin.strumenti.manifest_traffico"
cd "$ROOT_DIR"

usage() {
    printf 'Uso: bash scripts/01_genera_traffico.sh <train|cal|test>\n' >&2
}

if [ "$#" -ne 1 ]; then
    usage
    exit 2
fi

# RUN_PROFILE e RUN_DURATION possono arrivare da shell (prove brevi); altrimenti config/config.esperimento.env.
resolve_profile
resolve_run "$1"

if [ "$RUN_PROFILE" = "dev" ]; then
    DURATION_KEY="RUN_DURATION_DEV"
else
    DURATION_KEY="RUN_DURATION_$RUN_GROUP"
fi
RUN_DURATION="${RUN_DURATION:-$(read_config "$DURATION_KEY")}"
# I secondi servono per planned_end_utc e per la finestra della campagna; date -d non è portabile.
DURATION_SEC="$(python3 -m "$MANIFEST_TOOL" durata "$RUN_DURATION")"

RUN_UPPER="$(printf '%s' "$RUN" | tr '[:lower:]' '[:upper:]')"
SEED="$(read_config "SEED_$RUN_UPPER")"
USERS="$(read_config "LOCUST_USERS_$PROFILE_SUFFIX")"
# Costanti locali dello script (non più in config/config.env): attesa readiness e spawn-rate Locust.
READINESS_TIMEOUT_SEC=180
READINESS_POLL_SEC=2
LOCUST_SPAWN_RATE=2
SPAWN_RATE="$LOCUST_SPAWN_RATE"
TARGET_URL="$(read_config TARGET_URL)"
ACCESS_LOG="$(read_config NGINX_ACCESS_LOG)"
DATA_DIR="$(read_config DATA_DIR)"
RESULTS_DIR="$(read_config RESULTS_DIR)"
LOG_FILE="$(run_pattern_file LOG_FILE_PATTERN)"
MANIFEST="$ROOT_DIR/$RESULTS_DIR/$(run_pattern_file MANIFEST_FILE_PATTERN)"
ATTACK_SCRIPT="$SCRIPT_DIR/02_attacchi.sh"

ATTACK_DELAY=""
ATTACK_MARGIN=""
if [ -n "$ATTACK_MODE" ]; then
    ATTACK_DELAY="$(read_config "ATTACK_START_DELAY_$PROFILE_SUFFIX")"
    ATTACK_MARGIN="$(read_config "ATTACK_END_MARGIN_$PROFILE_SUFFIX")"
    if [ "$((ATTACK_DELAY + ATTACK_MARGIN))" -ge "$DURATION_SEC" ]; then
        printf 'ERRORE: %ss di ritardo + %ss di margine non lasciano finestra alla campagna in una run da %ss (%s).\n' \
            "$ATTACK_DELAY" "$ATTACK_MARGIN" "$DURATION_SEC" "$RUN_DURATION" >&2
        exit 1
    fi
    if [ ! -f "$ATTACK_SCRIPT" ]; then
        printf 'ERRORE: %s non trovato.\n' "$ATTACK_SCRIPT" >&2
        exit 1
    fi
fi

STACK_STARTED=0
RUN_STARTED=0
RUN_FINALIZED=0

# Aggiorna il manifest e copia il log prima che il cleanup spenga lo stack.
finalize_run() {
    if [ "$RUN_FINALIZED" = "1" ]; then
        return 0
    fi
    RUN_FINALIZED=1
    if [ "$RUN_STARTED" != "1" ]; then
        return 0
    fi
    python3 -m "$MANIFEST_TOOL" finalizza "$MANIFEST" nginx "$ACCESS_LOG" \
        "$ROOT_DIR/$DATA_DIR/$LOG_FILE" "$DATA_DIR/$LOG_FILE"
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    for pid in $(jobs -p); do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    finalize_run || true
    if [ "$STACK_STARTED" = "1" ]; then
        printf '[01_genera_traffico] Arresto dello stack...\n'
        docker compose -f "$ROOT_DIR/deploy/docker-compose.yml" --env-file "$CONFIG_FILE" down || true
    fi
    exit "$status"
}
trap cleanup EXIT INT TERM

# Readiness senza porte host: un container one-off sulla lab_net chiama TARGET_URL.
wait_for_target() {
    printf '[01_genera_traffico] Attesa readiness di %s (max %ss)...\n' "$TARGET_URL" "$READINESS_TIMEOUT_SEC"
    docker compose -f "$ROOT_DIR/deploy/docker-compose.yml" --env-file "$CONFIG_FILE" --profile traffic run -T --rm --no-deps \
        --entrypoint python locust - "$TARGET_URL" "$READINESS_TIMEOUT_SEC" "$READINESS_POLL_SEC" \
        < "$ROOT_DIR/src/admin/strumenti/attendi_nginx.py"
}

# Attende start_run_utc + ATTACK_START_DELAY_*: la finestra si misura dal manifest.
sleep_until_attack() {
    python3 -m "$MANIFEST_TOOL" attendi "$MANIFEST" "$ATTACK_DELAY"
}

printf '[01_genera_traffico] Run %s — profilo %s, durata %s (%ss), seed %s, utenti %s, spawn-rate %s.\n' \
    "$RUN" "$RUN_PROFILE" "$RUN_DURATION" "$DURATION_SEC" "$SEED" "$USERS" "$SPAWN_RATE"

printf '[01_genera_traffico] Avvio dello stack (juice-shop, nginx)...\n'
STACK_STARTED=1
docker compose -f "$ROOT_DIR/deploy/docker-compose.yml" --env-file "$CONFIG_FILE" up -d juice-shop nginx

wait_for_target

printf '[01_genera_traffico] Troncamento di %s nel container nginx...\n' "$ACCESS_LOG"
docker exec nginx sh -c ': > "$1"' sh "$ACCESS_LOG"

# Il volume nominato nasce root:root mentre Locust gira come utente non root:
# un one-off root riallinea il proprietario di /results prima della run.
printf "[01_genera_traffico] Preparazione del volume /results per l'utente locust...\n"
docker compose -f "$ROOT_DIR/deploy/docker-compose.yml" --env-file "$CONFIG_FILE" --profile traffic run -T --rm --no-deps \
    --user root --entrypoint sh locust -c 'chown -R locust:locust /results'

mkdir -p "$ROOT_DIR/$RESULTS_DIR" "$ROOT_DIR/$DATA_DIR"
python3 -m "$MANIFEST_TOOL" crea \
    "$MANIFEST" "$RUN" "$RUN_PROFILE" "$SEED" "$USERS" "$DURATION_SEC"
RUN_STARTED=1
printf 'OK    manifest %s/%s\n' "$RESULTS_DIR" "$(basename "$MANIFEST")"

LOCUST_ARGS=(
    -f /mnt/locust/locustfile.py
    --host "$TARGET_URL"
    --headless
    --users "$USERS"
    --spawn-rate "$SPAWN_RATE"
    --run-time "$RUN_DURATION"
    --csv "/results/$RUN"
    # Gli errori di richiesta (504/timeout) restano nel report Locust: la
    # politica del progetto non li filtra e non devono far fallire lo script.
    --exit-code-on-error 0
)

# Gli override passano dallo script, non dal command di docker-compose.yml.
run_locust() {
    docker compose -f "$ROOT_DIR/deploy/docker-compose.yml" --env-file "$CONFIG_FILE" --profile traffic run -T --rm --no-deps \
        -e RUN_NAME="$RUN" -e RUN_PROFILE="$RUN_PROFILE" \
        locust "${LOCUST_ARGS[@]}"
}

# Attende la finestra di attacco controllando che Locust non sia già uscito:
# il timer gira in background e viene interrotto appena Locust termina in anticipo.
wait_for_attack_window() {
    local timer_pid
    sleep_until_attack &
    timer_pid=$!
    while kill -0 "$timer_pid" 2>/dev/null; do
        if ! kill -0 "$LOCUST_PID" 2>/dev/null; then
            kill "$timer_pid" 2>/dev/null || true
            wait "$timer_pid" 2>/dev/null || true
            return 1
        fi
        sleep 0.2
    done
    wait "$timer_pid"
}

# Attende Locust e la campagna in parallelo; il primo errore termina l'altro processo.
wait_parallel_run() {
    local locust_done=0
    local attack_done=0
    LOCUST_STATUS=0
    ATTACK_STATUS=0
    while [ "$locust_done" -eq 0 ] || [ "$attack_done" -eq 0 ]; do
        if [ "$locust_done" -eq 0 ] && ! kill -0 "$LOCUST_PID" 2>/dev/null; then
            wait "$LOCUST_PID" || LOCUST_STATUS=$?
            locust_done=1
            if [ "$LOCUST_STATUS" -ne 0 ] && [ "$attack_done" -eq 0 ]; then
                kill "$ATTACK_PID" 2>/dev/null || true
            fi
        fi
        if [ "$attack_done" -eq 0 ] && ! kill -0 "$ATTACK_PID" 2>/dev/null; then
            wait "$ATTACK_PID" || ATTACK_STATUS=$?
            attack_done=1
            if [ "$ATTACK_STATUS" -ne 0 ] && [ "$locust_done" -eq 0 ]; then
                kill "$LOCUST_PID" 2>/dev/null || true
            fi
        fi
        if [ "$locust_done" -eq 0 ] || [ "$attack_done" -eq 0 ]; then
            sleep 0.2
        fi
    done
}

if [ -n "$ATTACK_MODE" ]; then
    printf '[01_genera_traffico] Campagna in parallelo (%s): attesa di %ss da start_run_utc...\n' "$ATTACK_MODE" "$ATTACK_DELAY"
    run_locust &
    LOCUST_PID=$!
    if ! wait_for_attack_window; then
        LOCUST_STATUS=0
        if ! kill -0 "$LOCUST_PID" 2>/dev/null; then
            wait "$LOCUST_PID" || LOCUST_STATUS=$?
            printf 'ERRORE: run Locust=%s prima della campagna.\n' "$LOCUST_STATUS" >&2
        else
            printf 'ERRORE: attesa della finestra di attacco fallita.\n' >&2
        fi
        exit 1
    fi
    RUN_PROFILE="$RUN_PROFILE" bash "$ATTACK_SCRIPT" "$RUN" &
    ATTACK_PID=$!
    wait_parallel_run
    if [ "$LOCUST_STATUS" -ne 0 ] || [ "$ATTACK_STATUS" -ne 0 ]; then
        printf 'ERRORE: run Locust=%s, campagna=%s.\n' "$LOCUST_STATUS" "$ATTACK_STATUS" >&2
        exit 1
    fi
else
    run_locust
fi

finalize_run
printf '[01_genera_traffico] Completato: manifest %s, log %s/%s.\n' "$MANIFEST" "$DATA_DIR" "$LOG_FILE"
