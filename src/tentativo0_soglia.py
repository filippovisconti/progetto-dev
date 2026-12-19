#!/usr/bin/env python3
"""Tentativo 0: mediana e MAD sulla lunghezza della URI (PLAN.md T5.1)."""
from __future__ import annotations

import statistics
from typing import Any

from src.rilevatori_comuni import (
    Allarme,
    arrotonda_score,
    ordina_eventi,
)


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Allarma per richiesta se la URI dista più di K MAD dalla mediana (slide 2.7)."""
    k = float(config["T0_MAD_K"])
    lunghezze_train = [len(event["raw_uri"]) for event in ordina_eventi(train)]
    if not lunghezze_train:
        raise ValueError("tentativo0_soglia: train vuoto, impossibile stimare mediana e MAD")

    # Mediana e MAD invece di media/deviazione standard: un outlier non li sposta
    # (slide 2.7), quindi un attacco non allarga la banda che deve rilevarlo.
    mediana = statistics.median(lunghezze_train)
    mad = statistics.median([abs(x - mediana) for x in lunghezze_train])
    # Se il train è tutto uguale il MAD è zero: usare 1/K come piano fa valere
    # esattamente K a uno scarto di un carattere, evitando divisione per zero
    # senza introdurre un numero magico (K viene da config.env).
    mad_effettiva = mad if mad > 0 else 1.0 / k

    def score(evento: dict[str, Any]) -> float:
        scarto = abs(len(evento["raw_uri"]) - mediana)
        return arrotonda_score(scarto / mad_effettiva, config)

    # T0 usa la regola fissa del laboratorio (>K MAD): il percentile del normale
    # serve solo al confronto della Fase 6, non alla decisione né a `val`.
    soglia = k

    allarmi: list[Allarme] = []
    for evento in ordina_eventi(test):
        lunghezza = len(evento["raw_uri"])
        scarto = abs(lunghezza - mediana)
        valore = score(evento)
        if valore > soglia:
            allarmi.append(
                Allarme(
                    tentativo="0",
                    granularita="richiesta",
                    timestamp_utc=evento["timestamp_utc"],
                    ip=str(evento["ip"]),
                    request_id=str(evento["request_id"]),
                    score=valore,
                    features={
                        "lunghezza_uri": lunghezza,
                        "scarto_dalla_mediana": scarto,
                    },
                    valori_normali={
                        "mediana_lunghezza_uri": mediana,
                        "mad": mad,
                        "mad_effettiva": mad_effettiva,
                        "k_mad": k,
                        "soglia": soglia,
                    },
                )
            )
    return allarmi
