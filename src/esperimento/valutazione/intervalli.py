"""Intervalli di confidenza esatti per tassi di eventi e proporzioni.

Nessuna dipendenza esterna: servono solo la gamma incompleta e la beta
incompleta regolarizzate per invertire le CDF esatte. Il livello di
confidenza è `1 - alpha`, con lo stesso `BOOTSTRAP_ALPHA` della
configurazione, così bootstrap e IC restano coerenti.
"""
from __future__ import annotations

import math

_EPS = 1e-15
_MIN = 1e-300
_MAX_ITER = 10000


def _gamma_p(a: float, x: float) -> float:
    """Gamma incompleta regolarizzata inferiore P(a, x)."""
    if x <= 0.0:
        return 0.0
    if x < a + 1.0:
        # Serie: converge rapidamente nella regione x < a + 1.
        ap = a
        somma = 1.0 / a
        delta = somma
        for _ in range(_MAX_ITER):
            ap += 1.0
            delta *= x / ap
            somma += delta
            if abs(delta) <= abs(somma) * _EPS:
                break
        log_termine = -x + a * math.log(x) - math.lgamma(a)
        return somma * math.exp(log_termine)
    # Frazione continua per il complementare Q(a, x) quando x >= a + 1.
    b = x + 1.0 - a
    c = 1.0 / _MIN
    d = 1.0 / b
    h = d
    for i in range(1, _MAX_ITER):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < _MIN:
            d = _MIN
        c = b + an / c
        if abs(c) < _MIN:
            c = _MIN
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) <= _EPS:
            break
    log_termine = -x + a * math.log(x) - math.lgamma(a)
    return 1.0 - math.exp(log_termine) * h


def _beta_cf(x: float, a: float, b: float) -> float:
    """Frazione continua di Lentz per la beta incompleta."""
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < _MIN:
        d = _MIN
    d = 1.0 / d
    h = d
    for m in range(1, 1001):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < _MIN:
            d = _MIN
        c = 1.0 + aa / c
        if abs(c) < _MIN:
            c = _MIN
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < _MIN:
            d = _MIN
        c = 1.0 + aa / c
        if abs(c) < _MIN:
            c = _MIN
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) <= _EPS:
            break
    return h


def _beta_cdf(x: float, a: float, b: float) -> float:
    """Beta incompleta regolarizzata I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    if x > (a + 1.0) / (a + b + 2.0):
        return 1.0 - _beta_cdf(1.0 - x, b, a)
    log_prefattore = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log1p(-x)
    )
    return math.exp(log_prefattore) * _beta_cf(x, a, b) / a


def _poisson_cdf(eventi: int, lam: float) -> float:
    """P(X <= eventi) per X ~ Poisson(lam), esatta via gamma incompleta."""
    if eventi < 0:
        return 0.0
    if lam <= 0.0:
        return 1.0
    return 1.0 - _gamma_p(float(eventi + 1), lam)


def _binomiale_cdf(rilevati: int, totali: int, p: float) -> float:
    """P(X <= rilevati) per X ~ Binomial(totali, p), esatta via beta incompleta."""
    if rilevati < 0:
        return 0.0
    if rilevati >= totali:
        return 1.0
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    return _beta_cdf(1.0 - p, float(totali - rilevati), float(rilevati + 1))


def _radice_decrescente(funzione, obiettivo: float, basso: float, alto: float) -> float:
    """Inverte una CDF monotona decrescente con bisezione deterministica."""
    for _ in range(200):
        medio = (basso + alto) / 2.0
        if funzione(medio) > obiettivo:
            basso = medio
        else:
            alto = medio
        if alto - basso <= 1e-12 * max(1.0, alto):
            break
    return (basso + alto) / 2.0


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
    if eventi == 0:
        # Limite superiore esatto: e^{-lambda} = alpha/2.
        return 0.0, -math.log(livello) / ore
    atteso = eventi / ore
    limite_inf = _radice_decrescente(
        lambda lam: _poisson_cdf(eventi - 1, lam),
        1.0 - livello,
        0.0,
        atteso,
    )
    alto = max(atteso * 2.0, 1.0)
    for _ in range(1000):
        if _poisson_cdf(eventi, alto) <= livello:
            break
        alto *= 2.0
    else:
        raise ValueError("intervallo_poisson: limite superiore non trovato")
    limite_sup = _radice_decrescente(
        lambda lam: _poisson_cdf(eventi, lam),
        livello,
        atteso,
        alto,
    )
    return limite_inf / ore, limite_sup / ore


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
    if rilevati == 0:
        return 0.0, 1.0 - livello ** (1.0 / totali)
    if rilevati == totali:
        return livello ** (1.0 / totali), 1.0
    proporzione = rilevati / totali
    limite_inf = _radice_decrescente(
        lambda p: _binomiale_cdf(rilevati - 1, totali, p),
        1.0 - livello,
        0.0,
        proporzione,
    )
    limite_sup = _radice_decrescente(
        lambda p: _binomiale_cdf(rilevati, totali, p),
        livello,
        proporzione,
        1.0,
    )
    return limite_inf, limite_sup
