"""Intervalli di confidenza esatti per tassi di eventi e proporzioni.

Usa le funzioni di distribuzione di `scipy.stats` (versione fissata in
`requirements.txt`) invece di reimplementare CDF e quantili: gli intervalli
restano esatti anche con pochi eventi o proporzioni vicine a 0 e 1.
"""
from __future__ import annotations

from scipy import stats


def _valida_alpha(alpha: float) -> None:
    if not 0.0 < alpha < 1.0:
        raise ValueError(f"alpha non valida: {alpha!r}")


def intervallo_poisson(
    eventi: int, ore: float, alpha: float = 0.05
) -> tuple[float, float]:
    """IC esatto di Garwood per un tasso di eventi su `ore` esposte.

    Il metodo esatto evita approssimazioni normali che con pochi eventi
    (es. 0 o 1 falso incidente) darebbero intervalli vuoti o troppo stretti.
    """
    if eventi < 0:
        raise ValueError(f"intervallo_poisson: eventi negativi {eventi!r}")
    if ore <= 0.0:
        raise ValueError("intervallo_poisson: ore esposte non positive")
    _valida_alpha(alpha)
    livello = alpha / 2.0
    limite_inf = (
        0.0
        if eventi == 0
        else float(stats.chi2.ppf(livello, 2 * eventi)) / (2.0 * ore)
    )
    limite_sup = float(stats.chi2.ppf(1.0 - livello, 2 * (eventi + 1))) / (2.0 * ore)
    return limite_inf, limite_sup


def intervallo_binomiale(
    rilevati: int, totali: int, alpha: float = 0.05
) -> tuple[float, float]:
    """IC esatto di Clopper-Pearson per una proporzione rilevati/totali.

    Con pochi episodi (es. challenge con 6 episodi per categoria) l'IC esatto
    è più prudente di Wald e resta valido anche a 0 o totali rilevati.
    """
    if totali <= 0:
        raise ValueError("intervallo_binomiale: totali non positivi")
    if not 0 <= rilevati <= totali:
        raise ValueError(
            f"intervallo_binomiale: rilevati {rilevati!r} fuori da 0..{totali}"
        )
    _valida_alpha(alpha)
    livello = alpha / 2.0
    limite_inf = (
        0.0
        if rilevati == 0
        else float(stats.beta.ppf(livello, rilevati, totali - rilevati + 1))
    )
    limite_sup = (
        1.0
        if rilevati == totali
        else float(stats.beta.ppf(1.0 - livello, rilevati + 1, totali - rilevati))
    )
    return limite_inf, limite_sup
