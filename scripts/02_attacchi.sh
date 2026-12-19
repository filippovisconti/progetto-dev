#!/usr/bin/env bash
# Fase 3 (T3.3) — lancia la campagna di attacco in parallelo a Locust (D24),
# raccoglie il registro dal volume attacker_out e restituisce lo stato della campagna.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$SCRIPT_DIR/lib.sh"

cd "$ROOT_DIR"

# RUN_PROFILE può arrivare dalla shell (come in 01_genera_traffico.sh), altrimenti da config.env.
RUN_PROFILE="${RUN_PROFILE:-$(read_config RUN_PROFILE)}"
case "$RUN_PROFILE" in
    prod) PROFILE_SUFFIX=PROD ;;
    dev) PROFILE_SUFFIX=DEV ;;
    *)
        printf 'ERRORE: RUN_PROFILE non valido "%s" (ammessi: prod, dev).\n' "$RUN_PROFILE" >&2
        exit 2
        ;;
esac

RESULTS_DIR="$(read_config RESULTS_DIR)"
DATA_DIR="$(read_config DATA_DIR)"
ATTACK_LOG_FILE="$(read_config ATTACK_LOG_FILE)"
ATTACK_MARGIN="$(read_config "ATTACK_END_MARGIN_$PROFILE_SUFFIX")"
MANIFEST="$ROOT_DIR/$RESULTS_DIR/run_test.json"

if [ ! -f "$MANIFEST" ]; then
    printf 'ERRORE: manifest non trovato: %s\n' "$MANIFEST" >&2
    exit 1
fi

# Deadline = planned_end_utc - margine, calcolata in Python (nessun `date -d`, portabile GNU/BSD).
DEADLINE_UTC="$(python3 - "$MANIFEST" "$ATTACK_MARGIN" <<'PY'
import json
import sys
from datetime import datetime, timedelta, timezone

manifest_path, margin = sys.argv[1], int(sys.argv[2])
with open(manifest_path, encoding="utf-8") as handle:
    manifest = json.load(handle)
planned_end = datetime.fromisoformat(manifest["planned_end_utc"].replace("Z", "+00:00"))
deadline = (planned_end - timedelta(seconds=margin)).astimezone(timezone.utc)
print(deadline.isoformat().replace("+00:00", "Z"))
PY
)"

printf '[02_attacchi] Campagna verso nginx, deadline %s (profilo %s, margine %ss).\n' \
    "$DEADLINE_UTC" "$RUN_PROFILE" "$ATTACK_MARGIN"

CONTAINER_NAME="attacker-campaign-$$"
ATTACK_STATUS=0
docker compose --env-file "$CONFIG_FILE" --profile attack run -T --no-deps \
    --name "$CONTAINER_NAME" \
    -e "ATTACK_DEADLINE_UTC=$DEADLINE_UTC" \
    -e "RUN_PROFILE=$RUN_PROFILE" \
    attacker || ATTACK_STATUS=$?

# Raccolta del registro anche se la campagna è fallita, per diagnosi.
mkdir -p "$ROOT_DIR/$DATA_DIR"
if docker cp "$CONTAINER_NAME:/work/out/$ATTACK_LOG_FILE" "$ROOT_DIR/$DATA_DIR/$ATTACK_LOG_FILE"; then
    printf 'OK    registro copiato in %s/%s\n' "$DATA_DIR" "$ATTACK_LOG_FILE"
else
    printf 'ERRORE: impossibile copiare %s dal container %s\n' "$ATTACK_LOG_FILE" "$CONTAINER_NAME" >&2
    if [ "$ATTACK_STATUS" -eq 0 ]; then
        ATTACK_STATUS=1
    fi
fi

docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true

exit "$ATTACK_STATUS"
