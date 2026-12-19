#!/usr/bin/env bash
# Fase 1 — prepara l'ambiente: immagini pinnate, piano B njs, coerenza Nginx,
# build dell'immagine di valutazione. Idempotente: si può rilanciare più volte.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_FILE="$ROOT_DIR/config.env"
NGINX_CONF="$ROOT_DIR/nginx/nginx.conf"

cd "$ROOT_DIR"

# Unico punto di lettura di config.env (D6): chiave esatta, commenti ignorati.
read_config() {
    local key="$1"
    local value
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

# Primo argomento di una direttiva attiva di nginx.conf (commenti esclusi).
nginx_value() {
    awk -v key="$1" '
        /^[[:space:]]*#/ { next }
        $1 == key {
            value = $2
            sub(/;$/, "", value)
            print value
            exit
        }
    ' "$NGINX_CONF"
}

# Converte un valore con suffisso k/m in byte (case sul suffisso, portabile BSD/GNU).
size_to_bytes() {
    local raw="$1" number multiplier
    case "$raw" in
        *k|*K) number="${raw%?}"; multiplier=1024 ;;
        *m|*M) number="${raw%?}"; multiplier=1048576 ;;
        *) number="$raw"; multiplier=1 ;;
    esac
    case "$number" in
        ''|*[!0-9]*)
            printf 'ERRORE: dimensione non valida "%s"\n' "$raw" >&2
            return 1
            ;;
    esac
    printf '%s\n' "$((number * multiplier))"
}

MISMATCHES=0

check_match() {
    # $1 etichetta, $2 valore atteso (config.env), $3 valore trovato, $4 file
    if [ "$2" = "$3" ]; then
        printf 'OK    %s = %s\n' "$1" "$2"
    else
        printf 'ERRORE %s: config.env=%s, %s=%s\n' "$1" "$2" "$4" "$3" >&2
        MISMATCHES=$((MISMATCHES + 1))
    fi
}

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

printf '[00_prepara] Confronto nginx/nginx.conf con config.env...\n'
subnet_config="$(read_config DOCKER_INTERNAL_SUBNET)"
subnet_nginx="$(nginx_value set_real_ip_from)"
check_match "set_real_ip_from (DOCKER_INTERNAL_SUBNET)" "$subnet_config" "$subnet_nginx" "nginx/nginx.conf"

port_config="$(read_config TARGET_PORT)"
port_nginx="$(nginx_value listen)"
check_match "listen (TARGET_PORT)" "$port_config" "$port_nginx" "nginx/nginx.conf"

# Valore letterale della direttiva richiesto da T1.2, non un parametro di config.env.
real_ip_header="$(nginx_value real_ip_header)"
if [ "$real_ip_header" = "X-Forwarded-For" ]; then
    printf 'OK    real_ip_header = X-Forwarded-For\n'
else
    printf 'ERRORE real_ip_header: atteso X-Forwarded-For, nginx/nginx.conf=%s\n' "$real_ip_header" >&2
    MISMATCHES=$((MISMATCHES + 1))
fi

buffer_config="$(read_config CLIENT_BODY_BUFFER_SIZE)"
buffer_nginx="$(nginx_value client_body_buffer_size)"
check_match "client_body_buffer_size (CLIENT_BODY_BUFFER_SIZE)" "$buffer_config" "$buffer_nginx" "nginx/nginx.conf"

max_body_config="$(read_config CLIENT_MAX_BODY_SIZE)"
max_body_nginx="$(nginx_value client_max_body_size)"
check_match "client_max_body_size (CLIENT_MAX_BODY_SIZE)" "$max_body_config" "$max_body_nginx" "nginx/nginx.conf"

access_log_config="$(read_config NGINX_ACCESS_LOG)"
access_log_nginx="$(nginx_value access_log)"
check_match "access_log (NGINX_ACCESS_LOG)" "$access_log_config" "$access_log_nginx" "nginx/nginx.conf"

max_log_bytes="$(read_config MAX_BODY_LOG_BYTES)"
buffer_bytes="$(size_to_bytes "$buffer_config")"
nginx_buffer_bytes=""
if [ -n "$buffer_nginx" ]; then
    nginx_buffer_bytes="$(size_to_bytes "$buffer_nginx")"
fi
if [ "$buffer_bytes" = "$max_log_bytes" ] && [ "$nginx_buffer_bytes" = "$max_log_bytes" ]; then
    printf 'OK    client_body_buffer_size = %s byte (MAX_BODY_LOG_BYTES)\n' "$buffer_bytes"
else
    printf 'ERRORE buffer: config.env CLIENT_BODY_BUFFER_SIZE=%s (%s byte), MAX_BODY_LOG_BYTES=%s byte, nginx/nginx.conf=%s (%s byte)\n' \
        "$buffer_config" "$buffer_bytes" "$max_log_bytes" "$buffer_nginx" "$nginx_buffer_bytes" >&2
    MISMATCHES=$((MISMATCHES + 1))
fi

if [ "$MISMATCHES" -ne 0 ]; then
    printf 'ERRORE: %s divergenze tra config.env e nginx/nginx.conf; correggere prima di proseguire.\n' "$MISMATCHES" >&2
    exit 1
fi

VALUTAZIONE_IMAGE="$(read_config VALUTAZIONE_IMAGE)"
printf '[00_prepara] Build immagine di valutazione %s...\n' "$VALUTAZIONE_IMAGE"
PYTHON_SLIM_IMAGE="$(read_config PYTHON_SLIM_IMAGE)"
# L'immagine base arriva da config.env via build-arg (D2, niente digest cablati).
docker build --platform "$PLATFORM" \
    --build-arg "PYTHON_SLIM_IMAGE=$PYTHON_SLIM_IMAGE" \
    -f Dockerfile -t "$VALUTAZIONE_IMAGE" .
actual="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$VALUTAZIONE_IMAGE")"
if [ "$actual" != "$PLATFORM" ]; then
    printf 'ERRORE: immagine %s ha piattaforma %s, atteso %s\n' "$VALUTAZIONE_IMAGE" "$actual" "$PLATFORM" >&2
    exit 1
fi
printf 'OK    %s (%s)\n' "$VALUTAZIONE_IMAGE" "$actual"

if [ -s Dockerfile.attacker ]; then
    printf '[00_prepara] Build immagine attacker tramite Compose (build-arg da config.env)...\n'
    docker compose --env-file config.env build attacker
    ATTACKER_IMAGE="$(read_config ATTACKER_IMAGE)"
    actual="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$ATTACKER_IMAGE")"
    if [ "$actual" != "$PLATFORM" ]; then
        printf 'ERRORE: immagine %s ha piattaforma %s, atteso %s\n' "$ATTACKER_IMAGE" "$actual" "$PLATFORM" >&2
        exit 1
    fi
    printf 'OK    %s (%s)\n' "$ATTACKER_IMAGE" "$actual"
else
    printf '[00_prepara] SALTO build attacker: Dockerfile.attacker è vuoto (stub di Fase 3/T3.1). La build sarà esercitata in Fase 3.\n'
fi

printf '[00_prepara] Completato.\n'
