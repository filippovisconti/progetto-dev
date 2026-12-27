#!/usr/bin/env bash
# Prepara l'ambiente: immagini pinnate, coerenza Nginx,
# build dell'immagine di valutazione. Idempotente: si può rilanciare più volte.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$SCRIPT_DIR/lib.sh"
cd "$ROOT_DIR"

PLATFORM="$(read_config PLATFORM)"

printf '[00_prepara] Pull delle quattro immagini pinnate (%s)...\n' "$PLATFORM"
for key in JUICE_SHOP_IMAGE PYTHON_SLIM_IMAGE NGINX_IMAGE LOCUST_IMAGE; do
    image="$(read_config "$key")"
    printf '  - pull %s\n' "$image"
    docker pull --platform "$PLATFORM" "$image"
    actual="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")"
    if [ "$actual" != "$PLATFORM" ]; then
        printf 'ERRORE: immagine %s ha piattaforma %s, atteso %s\n' "$key" "$actual" "$PLATFORM" >&2
        exit 1
    fi
    printf '  OK   %s (%s)\n' "$key" "$actual"
done

printf '[00_prepara] Confronto deploy/nginx/nginx.conf con config/config.env...\n'
python3 -m src.admin.strumenti.confronta_nginx

VALUTAZIONE_IMAGE="$(read_config VALUTAZIONE_IMAGE)"
printf '[00_prepara] Build immagine di valutazione %s...\n' "$VALUTAZIONE_IMAGE"
PYTHON_SLIM_IMAGE="$(read_config PYTHON_SLIM_IMAGE)"
# L'immagine base arriva da config/config.env via build-arg (niente digest cablati).
docker build --platform "$PLATFORM" \
    --build-arg "PYTHON_SLIM_IMAGE=$PYTHON_SLIM_IMAGE" \
    -f deploy/Dockerfile -t "$VALUTAZIONE_IMAGE" .
actual="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$VALUTAZIONE_IMAGE")"
if [ "$actual" != "$PLATFORM" ]; then
    printf 'ERRORE: immagine %s ha piattaforma %s, atteso %s\n' "$VALUTAZIONE_IMAGE" "$actual" "$PLATFORM" >&2
    exit 1
fi
printf 'OK    %s (%s)\n' "$VALUTAZIONE_IMAGE" "$actual"

if [ -s deploy/Dockerfile.attacker ]; then
    printf '[00_prepara] Build immagine attacker tramite Compose (build-arg da config/config.env)...\n'
    docker compose -f deploy/docker-compose.yml --env-file config/config.env build attacker
    ATTACKER_IMAGE="$(read_config ATTACKER_IMAGE)"
    actual="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$ATTACKER_IMAGE")"
    if [ "$actual" != "$PLATFORM" ]; then
        printf 'ERRORE: immagine %s ha piattaforma %s, atteso %s\n' "$ATTACKER_IMAGE" "$actual" "$PLATFORM" >&2
        exit 1
    fi
    printf 'OK    %s (%s)\n' "$ATTACKER_IMAGE" "$actual"
else
    printf '[00_prepara] SALTO build attacker: deploy/Dockerfile.attacker è vuoto (immagine attacker non ancora definita).\n'
fi

printf '[00_prepara] Completato.\n'
