#!/usr/bin/env python3
"""Variante «onesta» del Tentativo C: nessuna whitelist globale di path.

Il Tentativo C originale conta come anomalia i path mai visti in train: una
campagna che usa endpoint leciti ma nuovi alzerebbe i falsi allarmi. Qui si
contano solo (1) le richieste senza il consueto ingresso del flusso e (2) lo
scarto robusto del numero di richieste per finestra/IP rispetto a train.
"""
from __future__ import annotations

import statistics
from datetime import timedelta
from typing import Any

from src.rilevatori_comuni import (
    Allarme,
    arrotonda_score,
    calibra_soglia,
    finestre_per_ip,
)
from src.tentativo_c_sequenze import apprendi_flusso


def conta_senza_ingresso(
    events: list[dict[str, Any]], ingressi: list[str]
) -> int:
    """Conta i path non-ingresso solo se l'IP non ha fatto ingresso nella finestra."""
    ingressi_set = set(ingressi)
    if any(str(evento["path"]) in ingressi_set for evento in events):
        return 0
    # QUALUNQUE path non-ingresso conta, noto o no: nessuna whitelist globale.
    return sum(
        1 for evento in events if str(evento["path"]) not in ingressi_set
    )


def mediana_mad_conteggi(
    train: list[dict[str, Any]], finestra_sec: int
) -> tuple[float, float]:
    """Mediana e MAD dei conteggi per (finestra, IP) su train, in ordine esplicito."""
    # La baseline deve avere la stessa unità del valore di test (richieste per
    # finestra/IP): confrontare una finestra con il totale per IP sarebbe fuori scala.
    conteggi = [
        len(events) for _, _, events in finestre_per_ip(train, finestra_sec)
    ]
    if not conteggi:
        raise ValueError(
            "c_flusso: train senza finestre, impossibile stimare mediana e MAD"
        )
    # Mediana/MAD invece di media/deviazione standard: pochi picchi di traffico
    # non devono spostare la baseline del traffico normale.
    mediana = statistics.median(conteggi)
    mad = statistics.median([abs(conto - mediana) for conto in conteggi])
    return float(mediana), float(mad)


def mad_effettiva(mad: float, config: dict[str, str]) -> float:
    """Floor anti-MAD-zero: come in T0, uno scarto di 1 vale K MAD."""
    k = float(config["T0_MAD_K"])
    return mad if mad > 0 else 1.0 / k


def tasso_deviante(
    conteggio: int, mediana: float, mad: float, config: dict[str, str]
) -> float:
    """Scarto del conteggio in finestra in unità di MAD, arrotondato e non negativo."""
    scarto = abs(conteggio - mediana)
    return arrotonda_score(max(0.0, scarto / mad_effettiva(mad, config)), config)


def score_finestra(
    events: list[dict[str, Any]],
    ingressi: list[str],
    mediana: float,
    mad: float,
    config: dict[str, str],
) -> dict[str, float]:
    """Score di una finestra/IP: senza-ingresso + tasso deviante."""
    senza_ingresso = conta_senza_ingresso(events, ingressi)
    tasso = tasso_deviante(len(events), mediana, mad, config)
    return {
        "senza_ingresso": senza_ingresso,
        "tasso_deviante": tasso,
        "score": arrotonda_score(senza_ingresso + tasso, config),
    }


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Allarma per finestra/IP se manca l'ingresso atteso o il traffico devia."""
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    percentile = float(config["TC_VAL_PERCENTILE"])
    # Ingressi appresi solo da train, riusando il helper del Tentativo C originale.
    ingressi, _ = apprendi_flusso(train)
    mediana, mad = mediana_mad_conteggi(train, finestra_sec)

    # Soglia e percentili di contesto solo su val: test resta fatto solo di score.
    conteggi_val = [
        score_finestra(events, ingressi, mediana, mad, config)
        for _, _, events in finestre_per_ip(val, finestra_sec)
    ]
    soglia = arrotonda_score(
        calibra_soglia([conteggio["score"] for conteggio in conteggi_val], percentile),
        config,
    )

    allarmi: list[Allarme] = []
    for fine, ip, events in finestre_per_ip(test, finestra_sec):
        conteggio = score_finestra(events, ingressi, mediana, mad, config)
        valore = conteggio["score"]
        if valore > soglia:
            # build_windows produce finestre di lunghezza fissa: start = end - step.
            allarmi.append(
                Allarme(
                    tentativo="C-flusso",
                    granularita="finestra",
                    timestamp_utc=fine,
                    ip=ip,
                    request_id="",
                    score=valore,
                    features={
                        "senza_ingresso": conteggio["senza_ingresso"],
                        "tasso_deviante": conteggio["tasso_deviante"],
                    },
                    finestra_start=fine - timedelta(seconds=finestra_sec),
                    finestra_end=fine,
                    valori_normali={
                        "soglia": soglia,
                        "percentile_val": percentile,
                        "mediana_conteggi": arrotonda_score(mediana, config),
                        "mad_conteggi": arrotonda_score(mad, config),
                        "mad_effettiva": arrotonda_score(
                            mad_effettiva(mad, config), config
                        ),
                        "k_mad": arrotonda_score(float(config["T0_MAD_K"]), config),
                        "entry_endpoints": ingressi,
                    },
                )
            )
    return allarmi
