#!/usr/bin/env bash
# Lancia la campagna di attacco in parallelo a Locust per una run,
# raccoglie registro attacchi e registro richieste dal volume attacker_out.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$SCRIPT_DIR/lib.sh"

cd "$ROOT_DIR"

usage() {
    printf 'Uso: bash scripts/02_attacchi.sh <test1|test2|test3|challenge>\n' >&2
}

if [ "$#" -ne 1 ]; then
    usage
    exit 2
fi

# RUN_PROFILE può arrivare dalla shell (come in 01_genera_traffico.sh), altrimenti da config.env.
resolve_profile
resolve_run "$1"
if [ -z "$ATTACK_MODE" ]; then
    printf 'ERRORE: la run "%s" non prevede una campagna di attacco.\n' "$RUN" >&2
    exit 2
fi

RESULTS_DIR="$(read_config RESULTS_DIR)"
DATA_DIR="$(read_config DATA_DIR)"
ATTACKER_RESULTS_DIR="$(read_config ATTACKER_RESULTS_DIR)"
ATTACK_MARGIN="$(read_config "ATTACK_END_MARGIN_$PROFILE_SUFFIX")"
RUN_UPPER="$(printf '%s' "$RUN" | tr '[:lower:]' '[:upper:]')"
ATTACK_SEED="$(read_config "SEED_ATTACK_$RUN_UPPER")"
MANIFEST="$ROOT_DIR/$RESULTS_DIR/$(run_pattern_file MANIFEST_FILE_PATTERN)"
ATTACK_LOG_NAME="$(run_pattern_file ATTACK_LOG_PATTERN)"
REQUEST_LOG_NAME="$(run_pattern_file REQUEST_LOG_PATTERN)"
IP_POOL_PATH="$ATTACKER_RESULTS_DIR/$(run_pattern_file IP_POOL_FILE_PATTERN)"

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

printf '[02_attacchi] Campagna %s (%s) verso nginx, deadline %s (profilo %s, margine %ss).\n' \
    "$RUN" "$ATTACK_MODE" "$DEADLINE_UTC" "$RUN_PROFILE" "$ATTACK_MARGIN"

CONTAINER_NAME="attacker-campaign-$$"
ATTACK_STATUS=0
docker compose --env-file "$CONFIG_FILE" --profile attack run -T --no-deps \
    --name "$CONTAINER_NAME" \
    -e "ATTACK_DEADLINE_UTC=$DEADLINE_UTC" \
    -e "RUN_PROFILE=$RUN_PROFILE" \
    -e "RUN_NAME=$RUN" \
    -e "RUN_SEED=$ATTACK_SEED" \
    -e "SEED_ATTACK=$ATTACK_SEED" \
    -e "ATTACK_MODE=$ATTACK_MODE" \
    -e "IP_POOL_PATH=$IP_POOL_PATH" \
    attacker || ATTACK_STATUS=$?

# Raccolta dei registri anche se la campagna è fallita, per diagnosi.
mkdir -p "$ROOT_DIR/$DATA_DIR"
copy_artifact() {
    local name="$1"
    if docker cp "$CONTAINER_NAME:/work/out/$name" "$ROOT_DIR/$DATA_DIR/$name"; then
        printf 'OK    %s copiato in %s/%s\n' "$name" "$DATA_DIR" "$name"
    else
        printf 'ERRORE: impossibile copiare %s dal container %s\n' "$name" "$CONTAINER_NAME" >&2
        if [ "$ATTACK_STATUS" -eq 0 ]; then
            ATTACK_STATUS=1
        fi
    fi
}
copy_artifact "$ATTACK_LOG_NAME"
copy_artifact "$REQUEST_LOG_NAME"

docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true

exit "$ATTACK_STATUS"
