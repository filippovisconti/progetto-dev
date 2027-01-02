"""Formattazione condivisa dei valori mostrati in tabelle, criteri ed esempi.

I formatter cambiano solo la resa per il lettore: punteggi, soglie e metriche
interni non vengono toccati, così i calcoli e i confronti restano invariati.

Regola unica di visualizzazione:
- metriche, tassi, punteggi e soglie: 2 decimali;
- p-value, probabilità e parametri di smoothing: 4 decimali, con
  «<0.0001» per i valori sotto la precisione di visualizzazione (compreso lo
  zero esatto di un bootstrap finito, che non significa probabilità nulla).
"""
from __future__ import annotations

import math
from typing import Any

METRIC_DECIMAL_PLACES = 2
PROBABILITY_DECIMAL_PLACES = 4
PROBABILITY_DISPLAY_FLOOR = 10 ** -PROBABILITY_DECIMAL_PLACES


def formatta_metrica(valore: Any) -> str:
    """Formatta metriche, tassi, punteggi e soglie a 2 decimali."""
    if isinstance(valore, bool):
        return "sì" if valore else "no"
    if valore is None:
        return "—"
    if isinstance(valore, int):
        return str(valore)
    if isinstance(valore, float):
        if math.isinf(valore):
            return "disabilitato"
        return f"{valore:.{METRIC_DECIMAL_PLACES}f}"
    return str(valore)


def formatta_probabilita(valore: Any) -> str:
    """Formatta p-value, probabilità e smoothing a 4 decimali o «<0.0001»."""
    if isinstance(valore, bool):
        return "sì" if valore else "no"
    if valore is None:
        return "—"
    if isinstance(valore, (int, float)):
        numero = float(valore)
        if 0.0 <= numero < PROBABILITY_DISPLAY_FLOOR:
            return f"<{PROBABILITY_DISPLAY_FLOOR:.{PROBABILITY_DECIMAL_PLACES}f}"
        return f"{numero:.{PROBABILITY_DECIMAL_PLACES}f}"
    return str(valore)


# Caratteri che in LaTeX grezzo (tabelle) cambiano significato: vanno protetti.
_LATEX_SPECIALI = {
    "\\": r"\textbackslash{}",
    "&": r"\&",
    "%": r"\%",
    "$": r"\$",
    "#": r"\#",
    "_": r"\_",
    "{": r"\{",
    "}": r"\}",
    "~": r"\textasciitilde{}",
    "^": r"\textasciicircum{}",
    "|": r"\textbar{}",
}


def _escape_latex(testo: str) -> str:
    """Rende sicuro un testo dentro una tabella LaTeX grezza."""
    testo = testo.replace("\r", " ").replace("\n", " ")
    return "".join(_LATEX_SPECIALI.get(carattere, carattere) for carattere in testo)


def _cella_latex(testo: str) -> str:
    """Converte gli apici inversi Markdown in monospace LaTeX e protegge i simboli."""
    parti = testo.split("`")
    if len(parti) % 2 == 0:
        return _escape_latex(testo)
    return "".join(
        rf"\texttt{{{_escape_latex(parte)}}}"
        if indice % 2
        else _escape_latex(parte)
        for indice, parte in enumerate(parti)
    )


def _tabella_latex(
    intestazioni: list[str],
    righe: list[list[str]],
    didascalia: str,
    colonne: str | None = None,
) -> list[str]:
    """Tabella LaTeX con didascalia; `tabulary` calcola le larghezze."""
    if colonne is None:
        colonne = "@{}l" + "L" * (len(intestazioni) - 1) + "@{}"
    uscita = [
        "```{=latex}",
        r"\par\smallskip",
        r"\noindent",
        rf"\captionof{{table}}{{{_cella_latex(didascalia)}}}",
        r"\par\smallskip",
        rf"\begin{{tabulary}}{{\linewidth}}{{{colonne}}}",
        r"\toprule",
        (
            " & ".join(rf"\textbf{{{_cella_latex(cella)}}}" for cella in intestazioni)
            + r" \\"
        ),
        r"\midrule",
    ]
    for indice, riga in enumerate(righe):
        uscita.append(" & ".join(_cella_latex(cella) for cella in riga) + r" \\")
        if indice < len(righe) - 1:
            uscita.append(r"\midrule")
    uscita.extend(
        [r"\bottomrule", r"\end{tabulary}", r"\par\smallskip", "```"]
    )
    return uscita
