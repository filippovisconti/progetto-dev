#!/usr/bin/env python3
"""Tentativo B: Isolation Forest su feature per IP in finestre."""
from __future__ import annotations

import math
from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from src.rilevatori_comuni import (
    Allarme,
    arrotonda_score,
    calibra_soglia,
    finestre_per_ip,
    parametri_evento,
)

# Ordine fisso: uno scambio di colonne tra fit e scoring cambierebbe i risultati.
FEATURE_B: tuple[str, ...] = (
    "n_richieste",
    "quota_4xx",
    "quota_5xx",
    "lunghezza_media_parametri",
    "quota_caratteri_speciali",
    "entropia_path",
    "n_path_distinti",
)


def feature_finestra(events: list[dict[str, Any]]) -> dict[str, float]:
    """Estrae le feature da una finestra di un IP."""
    if not events:
        raise ValueError("feature_finestra: finestra vuota")
    n = len(events)
    n_4xx = sum(1 for e in events if 400 <= e["status"] < 500)
    n_5xx = sum(1 for e in events if 500 <= e["status"] < 600)

    valori_parametri = [
        valore for evento in events for _, valore in parametri_evento(evento)
    ]
    lunghezze = [len(valore) for valore in valori_parametri]
    media_parametri = sum(lunghezze) / len(lunghezze) if lunghezze else 0.0

    caratteri = "".join(valori_parametri)
    # "Speciale" = carattere non alfanumerico: spazi e simboli sono il segnale
    # che nei payload di injection il modello deve saper vedere.
    n_speciali = sum(1 for c in caratteri if not c.isalnum())
    quota_speciali = n_speciali / len(caratteri) if caratteri else 0.0

    conteggi_path = Counter(str(e["path"]) for e in events)
    # Entropia di Shannon in bit sulla frequenza dei path: 0 se c'è un solo path.
    entropia = -sum(
        (conta / n) * math.log2(conta / n) for conta in conteggi_path.values()
    )
    return {
        "n_richieste": float(n),
        "quota_4xx": n_4xx / n,
        "quota_5xx": n_5xx / n,
        "lunghezza_media_parametri": media_parametri,
        "quota_caratteri_speciali": quota_speciali,
        "entropia_path": entropia,
        "n_path_distinti": float(len(conteggi_path)),
    }


def vettore_finestra(events: list[dict[str, Any]]) -> list[float]:
    """Vettore nell'ordine di FEATURE_B, identico per fit, val e test."""
    features = feature_finestra(events)
    return [features[nome] for nome in FEATURE_B]


def _candidati_finestra(
    punteggi: list[float],
    gruppi: list[tuple[datetime, str, list[dict[str, Any]]]],
    config: dict[str, str],
    contesto: dict[str, Any],
) -> list[Allarme]:
    """Costruisce gli allarmi candidati (senza soglia) per le finestre date."""
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    candidati: list[Allarme] = []
    for (fine, ip, events), punteggio in zip(gruppi, punteggi):
        candidati.append(
            Allarme(
                tentativo="B",
                granularita="finestra",
                timestamp_utc=fine,
                ip=ip,
                request_id="",
                # score_samples è negativo per le anomalie: lo invertiamo per
                # avere "più è grande, più è anomalo", come negli altri tentativi.
                score=arrotonda_score(-float(punteggio), config),
                features=feature_finestra(events),
                finestra_start=fine - timedelta(seconds=finestra_sec),
                finestra_end=fine,
                valori_normali=dict(contesto),
            )
        )
    return candidati


def punteggi(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], list[Allarme]]:
    """Addestra su train e restituisce gli score grezzi di val e test.

    La soglia non viene applicata: serve al punto operativo e alle curve, così
    la calibrazione su val non dipende dal test.
    """
    # Import lazy: sklearn non è garantito negli ambienti di test locali.
    from sklearn.ensemble import IsolationForest

    n_jobs = int(config["TB_N_JOBS"])
    if n_jobs != 1:
        # n_jobs=-1 dipende dal numero di core dell'host: determinismo garantito dal config.
        raise ValueError("TB_N_JOBS deve essere 1 per il determinismo tra PC diversi")
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    gruppi_train = finestre_per_ip(train, finestra_sec)
    if not gruppi_train:
        raise ValueError("tentativo_b_iforest: train senza finestre, impossibile fare fit")

    # "auto" è il valore predefinito di sklearn; altrimenti è una frazione.
    grezzo = config["TB_CONTAMINATION"]
    contamination: float | str = grezzo if grezzo == "auto" else float(grezzo)
    modello = IsolationForest(
        n_estimators=int(config["TB_N_ESTIMATORS"]),
        contamination=contamination,
        max_samples=int(config["TB_MAX_SAMPLES"]),
        random_state=int(config["SEED_MODEL"]),
        n_jobs=n_jobs,
    )
    modello.fit([vettore_finestra(events) for _, _, events in gruppi_train])
    contesto = {
        "percentile_val": float(config["TB_VAL_PERCENTILE"]),
        "n_estimators": int(config["TB_N_ESTIMATORS"]),
        "contamination": contamination,
        "random_state": int(config["SEED_MODEL"]),
        "n_jobs": n_jobs,
    }

    def _score(gruppi: list[tuple[datetime, str, list[dict[str, Any]]]]) -> list[float]:
        if not gruppi:
            return []
        return list(
            modello.score_samples(
                [vettore_finestra(events) for _, _, events in gruppi]
            )
        )

    gruppi_val = finestre_per_ip(val, finestra_sec)
    gruppi_test = finestre_per_ip(test, finestra_sec)
    return (
        _candidati_finestra(_score(gruppi_val), gruppi_val, config, contesto),
        _candidati_finestra(_score(gruppi_test), gruppi_test, config, contesto),
    )


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Addestra Isolation Forest solo su train e allarma per finestra/IP."""
    candidati_val, candidati_test = punteggi(train, val, test, config)
    if not candidati_val:
        raise ValueError(
            "tentativo_b_iforest: val senza finestre, impossibile calibrare la soglia"
        )
    percentile = float(config["TB_VAL_PERCENTILE"])
    soglia = arrotonda_score(
        calibra_soglia([a.score for a in candidati_val], percentile), config
    )
    allarmi: list[Allarme] = []
    for allarme in candidati_test:
        if allarme.score > soglia:
            allarmi.append(
                replace(
                    allarme,
                    valori_normali={**allarme.valori_normali, "soglia": soglia},
                )
            )
    return allarmi
