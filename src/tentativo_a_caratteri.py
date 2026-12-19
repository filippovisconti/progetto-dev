#!/usr/bin/env python3
"""Tentativo A: distribuzione dei caratteri per parametro (Kruegel & Vigna, T5.2)."""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Any

from src.rilevatori_comuni import (
    Allarme,
    arrotonda_score,
    calibra_soglia,
    ordina_eventi,
    parametri_evento,
)


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Allarma per richiesta quando i caratteri dei parametri sono improbabili."""
    alpha = float(config["TA_SMOOTHING_ALPHA"])
    percentile = float(config["TA_VAL_PERCENTILE"])

    # Impariamo solo da train: per parametro conta i caratteri dei suoi valori.
    conteggi: dict[str, Counter[str]] = defaultdict(Counter)
    globali: Counter[str] = Counter()
    for evento in ordina_eventi(train):
        for chiave, valore in parametri_evento(evento):
            conteggi[chiave].update(valore)
            globali.update(valore)

    # Il bucket extra (+1) dà probabilità non nulla ai caratteri mai visti:
    # evita log(0) senza soglie inventate. La distribuzione globale copre i
    # parametri nuovi, che altrimenti riceverebbero uno score zero e sfuggirebbero.
    denom_globali = sum(globali.values()) + alpha * (len(globali) + 1)
    modelli = {
        chiave: (counter, sum(counter.values()) + alpha * (len(counter) + 1))
        for chiave, counter in conteggi.items()
    }

    def score_evento(evento: dict[str, Any]) -> tuple[float, list[tuple[str, str]]]:
        coppie = parametri_evento(evento)
        totale = 0.0
        for chiave, valore in coppie:
            counter, denom = modelli.get(chiave, (globali, denom_globali))
            for carattere in valore:
                # Log-verosimiglianza negativa: più un carattere è raro, più cresce.
                totale -= math.log((counter.get(carattere, 0) + alpha) / denom)
        return arrotonda_score(totale, config), coppie

    # Soglia calibrata su val soltanto; test produce solo punteggi.
    soglia = arrotonda_score(
        calibra_soglia([score_evento(e)[0] for e in ordina_eventi(val)], percentile),
        config,
    )

    allarmi: list[Allarme] = []
    for evento in ordina_eventi(test):
        valore, coppie = score_evento(evento)
        if valore > soglia:
            chiavi = sorted({chiave for chiave, _ in coppie})
            allarmi.append(
                Allarme(
                    tentativo="A",
                    granularita="richiesta",
                    timestamp_utc=evento["timestamp_utc"],
                    ip=str(evento["ip"]),
                    request_id=str(evento["request_id"]),
                    score=valore,
                    features={
                        "n_parametri": len(coppie),
                        "n_caratteri": sum(len(valore) for _, valore in coppie),
                        "parametri": chiavi,
                    },
                    valori_normali={
                        "alfa_smoothing": alpha,
                        "percentile_val": percentile,
                        "soglia": soglia,
                        "n_parametri_train": len(modelli),
                    },
                )
            )
    return allarmi
