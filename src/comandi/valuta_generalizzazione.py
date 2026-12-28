"""CLI: valutazione della run di conferma con modelli e soglie congelati."""
from __future__ import annotations

from src.esperimento.valutazione.generalizzazione import (
    esegui_valutazione_generalizzazione,
)


def main() -> int:
    """Esegue la valutazione di conferma e stampa il percorso del report."""
    risultati = esegui_valutazione_generalizzazione()
    print(risultati["report"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
