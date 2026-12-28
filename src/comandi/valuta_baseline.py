"""CLI: valutazione separata del baseline 04_isolation_forest (fuori criteri D28)."""
from __future__ import annotations

from src.esperimento.valutazione.baseline import esegui_valutazione_baseline


def main() -> int:
    """Esegue il baseline e stampa il percorso del report."""
    risultati = esegui_valutazione_baseline()
    print(risultati["report"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
