#!/usr/bin/env python3
"""Compila `docs/relazione.md` sostituendo i marcatori `<!-- TABELLA: ... -->` e
`<!-- TABELLA_ORIZZONTALE: ... -->`, e scrive `results/relazione_compilata.md`.

Il percorso dentro il marcatore è relativo alla radice del repo. I file
referenziati sono l'unica fonte dei numeri: lo script non ne scrive nessuno a
mano. Un file marcato mancante è un errore esplicito, non una sostituzione
silenziosa, altrimenti la relazione risulterebbe incompleta senza avviso.
Il marcatore orizzontale avvolge la tabella in un ambiente LaTeX `landscape`
per ruotare la sola pagina che la contiene.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SORGENTE = ROOT / "docs" / "relazione.md"
DESTINAZIONE = ROOT / "results" / "relazione_compilata.md"

MARKER_RE = re.compile(
    r"<!--\s*TABELLA(?P<orizzontale>_ORIZZONTALE)?:\s*(?P<percorso>.+?)\s*-->"
)


def _contenuto_tabella(percorso: str, root: Path) -> str:
    """Legge il file di un marcatore, segnalando con errore la sua assenza."""
    target = root / percorso.strip()
    if not target.is_file():
        raise FileNotFoundError(f"marcatore TABELLA: file non trovato: {target}")
    # Si tolgono solo i newline finali: il template gestisce già gli spazi tra blocchi.
    return target.read_text(encoding="utf-8").rstrip("\n")


def _sostituisci(match: re.Match[str], root: Path) -> str:
    """Rende il contenuto del marcatore, ruotando la pagina se richiesto."""
    contenuto = _contenuto_tabella(match.group("percorso"), root)
    if not match.group("orizzontale"):
        return contenuto
    return (
        "```{=latex}\n"
        "\\clearpage\n"
        "\\begin{landscape}\n"
        "\\begingroup\\scriptsize\\setlength{\\tabcolsep}{4pt}\n"
        "```\n\n"
        f"{contenuto}\n\n"
        "```{=latex}\n"
        "\\endgroup\n"
        "\\end{landscape}\n"
        "\\clearpage\n"
        "```"
    )


def compila(sorgente: Path, destinazione: Path, root: Path = ROOT) -> int:
    """Sostituisce i marcatori in `sorgente`, scrive `destinazione` e restituisce il numero di marcatori."""
    testo = sorgente.read_text(encoding="utf-8")
    sostituiti = len(MARKER_RE.findall(testo))
    compilato = MARKER_RE.sub(lambda m: _sostituisci(m, root), testo)
    destinazione.write_text(compilato, encoding="utf-8", newline="\n")
    return sostituiti


def main() -> None:
    sostituiti = compila(SORGENTE, DESTINAZIONE)
    print(
        f"[compila_relazione] {sostituiti} marcatori sostituiti -> {DESTINAZIONE}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
