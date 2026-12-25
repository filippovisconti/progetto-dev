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
