#!/usr/bin/env bash
# gobuster su percorsi comuni: solo TARGET_URL, wordlist versionata e X-Forwarded-For.
set -euo pipefail

target="${1:-${TARGET_URL:-}}"
xff="${2:-}"
wordlist="${3:-${WORDLIST_PATH:-}}"

if [ -z "$target" ] || [ -z "$wordlist" ]; then
    printf 'ERRORE: gobuster.sh richiede bersaglio e wordlist.\n' >&2
    exit 2
fi
# Bersaglio accettato: solo TARGET_URL o un suo sottopercorso, mai un altro host.
if [ -z "${TARGET_URL:-}" ]; then
    printf 'ERRORE: TARGET_URL non impostata: bersaglio non verificabile.\n' >&2
    exit 2
fi
base="${TARGET_URL%/}"
case "$target" in
    "$base"|"$base"/*) ;;
    *)
        printf 'ERRORE: bersaglio %s fuori da TARGET_URL %s.\n' "$target" "$TARGET_URL" >&2
        exit 2
        ;;
esac
if [ ! -r "$wordlist" ]; then
    printf 'ERRORE: wordlist non leggibile: %s\n' "$wordlist" >&2
    exit 2
fi

args=(dir -u "$target" -w "$wordlist" -q --no-progress)
if [ -n "${ATTACK_USER_AGENT:-}" ]; then
    # UA univoco per episodio (D27), propagato dalla campagna via ambiente.
    args+=(-a "$ATTACK_USER_AGENT")
fi
if [ -n "$xff" ]; then
    args+=(-H "X-Forwarded-For: $xff")
fi
exec /usr/local/bin/gobuster "${args[@]}"
