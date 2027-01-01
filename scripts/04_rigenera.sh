#!/usr/bin/env bash
# Rigenera dataset verificato, elusione, tabella, figure opzionali e relazione dai dati pubblicati.
# Non genera traffico: nessuno stack, nessun carico e nessuno strumento di attacco.

set -euo pipefail

usage() {
    printf 'Uso: bash scripts/04_rigenera.sh [--figures]\n'
    printf '  --figures  esegue anche lo sweep dei parametri e genera le figure\n'
}

FIGURES=0
for arg in "$@"; do
    case "$arg" in
        --figures) FIGURES=1 ;;
        -h|--help) usage; exit 0 ;;
        *)
            printf 'ERRORE: opzione non riconosciuta: %s\n' "$arg" >&2
            usage >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$SCRIPT_DIR/lib.sh"
cd "$ROOT_DIR"
RESULTS_DIR="$(read_config RESULTS_DIR)"

printf '==> Download degli asset della release e verifica delle impronte\n'
python3 -m src.admin.scarica_dati

printf '==> Valutazione, addestramento e spiegazione degli allarmi\n'
python3 -m src.esperimento.valutazione.esecuzione

printf '==> Esperimento offline di elusione\n'
python3 -m src.esperimento.valutazione.elusione

if [ "$FIGURES" -eq 1 ]; then
    printf '==> Sweep dei parametri e figure\n'
    python3 -m src.esperimento.valutazione.sweep_parametri
fi

printf '==> Compilazione della relazione\n'
python3 -m src.admin.compila_relazione

printf '==> Generazione del PDF della relazione\n'
mkdir -p "$RESULTS_DIR"
pandoc "$RESULTS_DIR/relazione_compilata.md" -o "$RESULTS_DIR/relazione.pdf" \
    --pdf-engine=xelatex -V lang=it -V papersize:a4 -V geometry:margin=2cm \
    --include-in-header=docs/relazione_stile.tex --toc --number-sections

printf '==> Verifica del limite di parole della relazione\n'
# Controllo sul sorgente docs/relazione.md: non blocca la rigenerazione anche se il limite è superato.
if ! python3 -m src.admin.conteggio --sorgente; then
    printf 'AVVISO: controllo del limite di parole fallito (non bloccante)\n' >&2
fi

printf 'OK    rigenerazione completata\n'
