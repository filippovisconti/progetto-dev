#!/usr/bin/env python3
"""Verifica il limite di parole della relazione, escluse Appendici e Riferimenti."""

import re
import subprocess
import sys
from pathlib import Path

try:
    from src.dataset import load_config
except ModuleNotFoundError:  # eseguito da script: in sys.path c'è src/, non la radice
    from dataset import load_config

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "relazione_compilata.md"


def main() -> int:
    config = load_config(ROOT / "config.env")
    if "MAX_REPORT_WORDS" not in config:
        raise KeyError("MAX_REPORT_WORDS mancante nella configurazione")
    limite = int(config["MAX_REPORT_WORDS"])

    percorso = Path(sys.argv[1]) if len(sys.argv) > 1 else REPORT
    testo = percorso.read_text(encoding="utf-8")
    testo = re.sub(r"<!--.*?-->", " ", testo, flags=re.DOTALL)
    testo = re.split(r"^#{1,6}\s+(?:Appendici|Riferimenti)\b", testo, maxsplit=1, flags=re.MULTILINE)[0]
    result = subprocess.run(
        ["wc", "-w"], input=testo, text=True, capture_output=True, check=True
    )
    parole = int(result.stdout.split()[0])
    print(f"{parole}/{limite}")
    if parole > limite:
        print(
            f"ERRORE: limite di parole superato ({parole} > {limite})",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
