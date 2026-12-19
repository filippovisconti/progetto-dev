#!/usr/bin/env python3
"""T9.5: verifica il limite di parole della relazione, escluse Appendici e Riferimenti.

Il limite arriva da `MAX_REPORT_WORDS` in config.env, mai cablato. Per default
si conta `relazione_compilata.md`, cioè il documento da cui T9.3 genera il PDF;
un argomento opzionale permette di controllare un altro file (es. `relazione.md`).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    from src.dataset import load_config
except ModuleNotFoundError:  # eseguito da script: in sys.path c'è src/, non la radice
    from dataset import load_config

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORT = ROOT / "relazione_compilata.md"

# Appendici e Riferimenti stanno in fondo (T9.4): da lì in poi non si conta più.
SEZIONI_ESCLUSE = frozenset({"Appendici", "Riferimenti"})
HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*#*\s*$", re.MULTILINE)


def conta_parole(testo: str) -> int:
    """Conta i token alfanumerici, saltando Appendici, Riferimenti e i marcatori HTML."""
    # I marcatori TABELLA non sono prosa della relazione.
    senza_marcatori = re.sub(r"<!--.*?-->", " ", testo, flags=re.DOTALL)
    righe: list[str] = []
    escluso = False
    for riga in senza_marcatori.splitlines():
        heading = HEADING_RE.match(riga)
        if heading is not None and heading.group(1).strip() in SEZIONI_ESCLUSE:
            escluso = True
        if not escluso:
            righe.append(riga)
    # Token alfanumerici: le barre delle tabelle non sono parole, i numeri sì.
    return len(re.findall(r"\b\w+\b", "\n".join(righe)))


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    percorso = Path(args[0]) if args else DEFAULT_REPORT

    config = load_config(ROOT / "config.env")
    if "MAX_REPORT_WORDS" not in config:
        raise KeyError("MAX_REPORT_WORDS mancante in config.env")
    limite = int(config["MAX_REPORT_WORDS"])

    parole = conta_parole(percorso.read_text(encoding="utf-8"))
    print(f"[conteggio] {parole}/{limite} parole ({percorso})")
    if parole > limite:
        print(
            f"[conteggio] ERRORE: limite di parole superato ({parole} > {limite})",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
