#!/usr/bin/env python3
"""Verifica il limite di parole della relazione, escluse Appendici e Riferimenti."""

import re
import subprocess
import sys
from pathlib import Path

from src.esperimento.dataset import load_config

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "results" / "relazione_compilata.md"
SOURCE = ROOT / "docs" / "relazione.md"


def main() -> int:
    config = load_config(ROOT / "config" / "config.env")
    if "MAX_REPORT_WORDS" not in config:
        raise KeyError("MAX_REPORT_WORDS mancante nella configurazione")
    limite = int(config["MAX_REPORT_WORDS"])

    argomenti = sys.argv[1:]
    # Il default conta il sorgente; `--compilata` ripristina la modalità storica.
    compilata = "--compilata" in argomenti
    posizionali = [a for a in argomenti if a not in ("--sorgente", "--compilata")]
    if posizionali:
        percorso = Path(posizionali[0])
    else:
        percorso = REPORT if compilata else SOURCE
    testo = percorso.read_text(encoding="utf-8")
    testo = re.sub(r"<!--.*?-->", " ", testo, flags=re.DOTALL)
    testo = re.split(
        r"^#{1,6}\s+(?:Appendic[ei]|Riferimenti)\b", testo, maxsplit=1, flags=re.MULTILINE
    )[0]
    result = subprocess.run(
        ["wc", "-w"], input=testo, text=True, capture_output=True, check=True
    )
    parole = int(result.stdout.split()[0])
    if not compilata and not posizionali:
        print(f"file: {percorso}")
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
