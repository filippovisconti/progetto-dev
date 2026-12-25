#!/usr/bin/env bash
# Prepara l'ambiente: immagini pinnate, piano B njs, coerenza Nginx,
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

printf '[00_prepara] Verifica piano B njs (D14)...\n'
NGINX_IMAGE="$(read_config NGINX_IMAGE)"
# Il marcatore distingue l'assenza reale del modulo da un errore di Docker.
if njs_check="$(docker run --rm --platform "$PLATFORM" "$NGINX_IMAGE" \
    sh -c 'if [ -f /usr/lib/nginx/modules/ngx_http_js_module.so ]; then echo yes; else echo no; fi')"; then
    case "$njs_check" in
        yes)
            printf 'OK    ngx_http_js_module.so presente in %s\n' "$NGINX_IMAGE"
            ;;
        no)
            printf 'ERRORE: piano B D14 non disponibile: ngx_http_js_module.so assente in %s\n' "$NGINX_IMAGE" >&2
            exit 1
            ;;
        *)
            printf 'ERRORE: verifica njs inattesa in %s, output "%s"\n' "$NGINX_IMAGE" "$njs_check" >&2
            exit 1
            ;;
    esac
else
    printf 'ERRORE Docker: impossibile eseguire la verifica njs con %s\n' "$NGINX_IMAGE" >&2
    exit 1
fi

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
    printf '[00_prepara] SALTO build attacker: deploy/Dockerfile.attacker è vuoto (stub di Fase 3/T3.1). La build sarà esercitata in Fase 3.\n'
fi

printf '[00_prepara] Completato.\n'
