#!/usr/bin/env bash
# Fase 2 (T2.3) — genera una run di traffico normale con Locust: train, val o test.
# Apre lo stack, tronca il log di Nginx, scrive il manifest e chiude tutto anche su errore.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$SCRIPT_DIR/lib.sh"
cd "$ROOT_DIR"

usage() {
    printf 'Uso: bash scripts/01_genera_traffico.sh <train|val|test>\n' >&2
}

if [ "$#" -ne 1 ]; then
    usage
    exit 2
fi
RUN="$1"
case "$RUN" in
    train|val|test) ;;
    *)
        printf 'ERRORE: run non valida "%s".\n' "$RUN" >&2
        usage
        exit 2
        ;;
esac

# RUN_PROFILE e RUN_DURATION possono arrivare da shell (prove brevi); altrimenti config.env.
RUN_PROFILE="${RUN_PROFILE:-$(read_config RUN_PROFILE)}"
case "$RUN_PROFILE" in
    prod) PROFILE_SUFFIX=PROD ;;
    dev) PROFILE_SUFFIX=DEV ;;
    *)
        printf 'ERRORE: RUN_PROFILE non valido "%s" (ammessi: prod, dev).\n' "$RUN_PROFILE" >&2
        exit 2
        ;;
esac

RUN_DURATION="${RUN_DURATION:-$(read_config "RUN_DURATION_$PROFILE_SUFFIX")}"
# I secondi servono per planned_end_utc e per la finestra della campagna; date -d non è portabile.
DURATION_SEC="$(python3 - "$RUN_DURATION" <<'PY'
import re
import sys

raw = sys.argv[1].strip()
match = re.fullmatch(r"([1-9][0-9]*)([smh])", raw)
if match is None:
    sys.exit(f'ERRORE: durata non valida "{raw}" (attesi es. 60s, 2m, 1h)')
multiplier = {"s": 1, "m": 60, "h": 3600}[match.group(2)]
print(int(match.group(1)) * multiplier)
PY
)"

case "$RUN" in
    train) SEED="$(read_config SEED_TRAIN)" ;;
    val) SEED="$(read_config SEED_VAL)" ;;
    test) SEED="$(read_config SEED_TEST)" ;;
esac
USERS="$(read_config "LOCUST_USERS_$PROFILE_SUFFIX")"
SPAWN_RATE="$(read_config LOCUST_SPAWN_RATE)"
READINESS_TIMEOUT_SEC="$(read_config READINESS_TIMEOUT_SEC)"
READINESS_POLL_SEC="$(read_config READINESS_POLL_SEC)"
TARGET_URL="$(read_config TARGET_URL)"
ACCESS_LOG="$(read_config NGINX_ACCESS_LOG)"
DATA_DIR="$(read_config DATA_DIR)"
RESULTS_DIR="$(read_config RESULTS_DIR)"
case "$RUN" in
    train) LOG_FILE="$(read_config TRAIN_LOG_FILE)" ;;
    val) LOG_FILE="$(read_config VAL_LOG_FILE)" ;;
    test) LOG_FILE="$(read_config TEST_LOG_FILE)" ;;
esac
MANIFEST="$ROOT_DIR/$RESULTS_DIR/run_$RUN.json"
ATTACK_SCRIPT="$SCRIPT_DIR/02_attacchi.sh"

ATTACK_DELAY=""
ATTACK_MARGIN=""
if [ "$RUN" = "test" ]; then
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

# Aggiorna il manifest e copia il log prima che il cleanup spenga lo stack (D16).
finalize_run() {
    if [ "$RUN_FINALIZED" = "1" ]; then
        return 0
    fi
    RUN_FINALIZED=1
    if [ "$RUN_STARTED" != "1" ]; then
        return 0
    fi
    python3 - "$MANIFEST" <<'PY'
import json
import sys
from datetime import datetime, timezone

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    manifest = json.load(handle)
manifest["end_run_utc"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
with open(path, "w", encoding="utf-8") as handle:
    json.dump(manifest, handle, indent=2)
    handle.write("\n")
PY
    if [ "$(docker inspect -f '{{.State.Running}}' nginx 2>/dev/null || true)" = "true" ]; then
        if docker exec nginx cat "$ACCESS_LOG" > "$ROOT_DIR/$DATA_DIR/$LOG_FILE"; then
            printf 'OK    log Nginx copiato in %s/%s\n' "$DATA_DIR" "$LOG_FILE"
        else
            printf 'ATTENZIONE: copia del log Nginx fallita.\n' >&2
        fi
    else
        printf 'ATTENZIONE: container nginx non attivo, log non copiato.\n' >&2
    fi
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
        docker compose --env-file "$CONFIG_FILE" down || true
    fi
    exit "$status"
}
trap cleanup EXIT INT TERM

# Readiness senza porte host: un container one-off sulla lab_net chiama TARGET_URL.
wait_for_target() {
    printf '[01_genera_traffico] Attesa readiness di %s (max %ss)...\n' "$TARGET_URL" "$READINESS_TIMEOUT_SEC"
    docker compose --env-file "$CONFIG_FILE" --profile traffic run -T --rm --no-deps \
        --entrypoint python locust - "$TARGET_URL" "$READINESS_TIMEOUT_SEC" "$READINESS_POLL_SEC" <<'PY'
import sys
import time
import urllib.error
import urllib.request

url, timeout, poll = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
deadline = time.monotonic() + timeout
last_error = "nessun tentativo"
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            if response.getcode() < 500:
                print(f"OK    {url} -> HTTP {response.getcode()}")
                sys.exit(0)
    except (urllib.error.URLError, OSError) as exc:
        last_error = str(exc)
    time.sleep(poll)
sys.exit(f"ERRORE: {url} non pronto entro {timeout:.0f}s (ultimo errore: {last_error})")
PY
}

# Attende start_run_utc + ATTACK_START_DELAY_*: la finestra si misura dal manifest (D15).
sleep_until_attack() {
    python3 - "$MANIFEST" "$ATTACK_DELAY" <<'PY'
import json
import sys
import time
from datetime import datetime

with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)
start = datetime.fromisoformat(manifest["start_run_utc"].replace("Z", "+00:00"))
remaining = start.timestamp() + int(sys.argv[2]) - time.time()
if remaining > 0:
    time.sleep(remaining)
PY
}

printf '[01_genera_traffico] Run %s — profilo %s, durata %s (%ss), seed %s, utenti %s, spawn-rate %s.\n' \
    "$RUN" "$RUN_PROFILE" "$RUN_DURATION" "$DURATION_SEC" "$SEED" "$USERS" "$SPAWN_RATE"

printf '[01_genera_traffico] Avvio dello stack (juice-shop, nginx)...\n'
STACK_STARTED=1
docker compose --env-file "$CONFIG_FILE" up -d juice-shop nginx

wait_for_target

printf '[01_genera_traffico] Troncamento di %s nel container nginx...\n' "$ACCESS_LOG"
docker exec nginx sh -c ': > "$1"' sh "$ACCESS_LOG"

# Il volume nominato nasce root:root mentre Locust gira come utente non root (P11):
# un one-off root riallinea il proprietario di /results prima della run.
printf "[01_genera_traffico] Preparazione del volume /results per l'utente locust...\n"
docker compose --env-file "$CONFIG_FILE" --profile traffic run -T --rm --no-deps \
    --user root --entrypoint sh locust -c 'chown -R locust:locust /results'

mkdir -p "$ROOT_DIR/$RESULTS_DIR" "$ROOT_DIR/$DATA_DIR"
python3 - "$MANIFEST" "$RUN" "$RUN_PROFILE" "$SEED" "$USERS" "$DURATION_SEC" <<'PY'
import json
import sys
from datetime import datetime, timedelta, timezone

manifest_path, run, profile, seed, users, duration = sys.argv[1:7]
start = datetime.now(timezone.utc)
payload = {
    "run": run,
    "profile": profile,
    "seed": int(seed),
    "users": int(users),
    "start_run_utc": start.isoformat().replace("+00:00", "Z"),
    "planned_end_utc": (start + timedelta(seconds=int(duration))).isoformat().replace("+00:00", "Z"),
}
with open(manifest_path, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, indent=2)
    handle.write("\n")
PY
RUN_STARTED=1
printf 'OK    manifest %s/run_%s.json\n' "$RESULTS_DIR" "$RUN"

LOCUST_ARGS=(
    -f /mnt/locust/locustfile.py
    --host "$TARGET_URL"
    --headless
    --users "$USERS"
    --spawn-rate "$SPAWN_RATE"
    --run-time "$RUN_DURATION"
    --csv "/results/$RUN"
)

# D20: gli override passano dallo script, non dal command di docker-compose.yml.
run_locust() {
    docker compose --env-file "$CONFIG_FILE" --profile traffic run -T --rm --no-deps \
        -e RUN_NAME="$RUN" -e RUN_PROFILE="$RUN_PROFILE" \
        locust "${LOCUST_ARGS[@]}"
}

if [ "$RUN" = "test" ] && [ -s "$ATTACK_SCRIPT" ]; then
    printf '[01_genera_traffico] Campagna in parallelo: attesa di %ss da start_run_utc...\n' "$ATTACK_DELAY"
    run_locust &
    LOCUST_PID=$!
    sleep_until_attack
    bash "$ATTACK_SCRIPT" &
    ATTACK_PID=$!
    LOCUST_STATUS=0
    wait "$LOCUST_PID" || LOCUST_STATUS=$?
    ATTACK_STATUS=0
    wait "$ATTACK_PID" || ATTACK_STATUS=$?
    if [ "$LOCUST_STATUS" -ne 0 ] || [ "$ATTACK_STATUS" -ne 0 ]; then
        printf 'ERRORE: run Locust=%s, campagna=%s.\n' "$LOCUST_STATUS" "$ATTACK_STATUS" >&2
        exit 1
    fi
else
    if [ "$RUN" = "test" ]; then
        printf '[01_genera_traffico] SALTO campagna: scripts/02_attacchi.sh è vuoto (stub di Fase 3/T3.1). Eseguo la sola run Locust.\n'
    fi
    run_locust
fi

finalize_run
printf '[01_genera_traffico] Completato: manifest %s, log %s/%s.\n' "$MANIFEST" "$DATA_DIR" "$LOG_FILE"
