#!/usr/bin/env bash
# Fase 4 (T4.3) — calcola le impronte SHA-256 lato host e pubblica la release del dataset.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$SCRIPT_DIR/lib.sh"

cd "$ROOT_DIR"

DATA_DIR="$(read_config DATA_DIR)"
RESULTS_DIR="$(read_config RESULTS_DIR)"
CHECKSUM_FILE="$(read_config CHECKSUM_FILE)"
TRAIN_LOG_FILE="$(read_config TRAIN_LOG_FILE)"
VAL_LOG_FILE="$(read_config VAL_LOG_FILE)"
TEST_LOG_FILE="$(read_config TEST_LOG_FILE)"
ATTACK_LOG_FILE="$(read_config ATTACK_LOG_FILE)"
GITHUB_REPO="$(read_config GITHUB_REPO)"
RELEASE_TAG="$(read_config RELEASE_TAG)"

# Il segnaposto va compilato a mano: non si indovina mai un repository.
case "$GITHUB_REPO" in
    "<utente-o-org>/<nome-repo>"|"")
        printf 'ERRORE: GITHUB_REPO non configurato in config.env; compilare con il repository effettivo.\n' >&2
        exit 1
        ;;
esac

# Nessuna pubblicazione senza GitHub CLI autenticato.
if ! command -v gh >/dev/null 2>&1; then
    printf 'ERRORE: GitHub CLI (gh) non trovato; installarlo e autenticarsi prima di pubblicare.\n' >&2
    exit 1
fi
if ! gh auth status >/dev/null 2>&1; then
    printf 'ERRORE: gh non autenticato; eseguire "gh auth login" prima di pubblicare.\n' >&2
    exit 1
fi

# Quattro log da config.env più i manifest delle tre run presenti.
FILES=(
    "$DATA_DIR/$TRAIN_LOG_FILE"
    "$DATA_DIR/$VAL_LOG_FILE"
    "$DATA_DIR/$TEST_LOG_FILE"
    "$DATA_DIR/$ATTACK_LOG_FILE"
)
for manifest in "$RESULTS_DIR"/run_*.json; do
    [ -f "$manifest" ] || continue
    FILES+=("$manifest")
done

MISSING=0
for file in "${FILES[@]}"; do
    if [ ! -f "$file" ]; then
        printf 'ERRORE: file del dataset mancante: %s\n' "$file" >&2
        MISSING=1
    fi
done
if [ "$MISSING" -ne 0 ]; then
    exit 1
fi

# SHA-256 lato host con hashlib: sha256sum/shasum sono ammessi solo nel RUN di Dockerfile.
python3 - "$CHECKSUM_FILE" "${FILES[@]}" <<'PY'
import hashlib
import os
import sys

checksum_path, *files = sys.argv[1:]
righe = []
for path in files:
    with open(path, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    righe.append((os.path.basename(path), digest))
righe.sort(key=lambda item: item[0])
with open(checksum_path, "w", encoding="utf-8", newline="\n") as handle:
    for name, digest in righe:
        handle.write(f"{digest}  {name}\n")
PY

printf 'OK    impronte scritte in %s\n' "$CHECKSUM_FILE"

# Pubblica tutti i file e il checksum come asset della release.
gh release create "$RELEASE_TAG" --repo "$GITHUB_REPO" \
    --title "Dataset $RELEASE_TAG" --generate-notes \
    "${FILES[@]}" "$CHECKSUM_FILE"

printf 'OK    release %s pubblicata su %s\n' "$RELEASE_TAG" "$GITHUB_REPO"
