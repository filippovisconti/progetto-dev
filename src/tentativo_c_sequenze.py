#!/usr/bin/env python3
"""Tentativo C: sequenza degli endpoint delle slide 31-32, senza n-grammi né modelli probabilistici."""
from __future__ import annotations

from typing import Any

from src.rilevatori_comuni import (
    Allarme,
    arrotonda_score,
    calibra_soglia,
    finestre_per_ip,
    ordina_eventi,
)

FEATURE_C: tuple[str, ...] = ("interni_senza_ingresso", "path_mai_visti")


def apprendi_flusso(train: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Impara da train gli ingressi del flusso e tutti i path normali, ordinati."""
    ingressi: set[str] = set()
    ips_visti: set[str] = set()
    # Solo train, ordinato: il primo path di ogni IP è l'ingresso del flusso normale.
    for evento in ordina_eventi(train):
        ip = str(evento["ip"])
        if ip not in ips_visti:
            ips_visti.add(ip)
            ingressi.add(str(evento["path"]))
    normali = {str(evento["path"]) for evento in train}
    return sorted(ingressi), sorted(normali)


def conteggi_finestra(
    events: list[dict[str, Any]], ingressi: list[str], normali: list[str]
) -> dict[str, int]:
    """Conta path interni visti senza ingresso e path mai visti in train."""
    ingressi_set = set(ingressi)
    normali_set = set(normali)
    ha_ingresso = any(str(e["path"]) in ingressi_set for e in events)
    interni = 0
    mai_visti = 0
    for evento in events:
        path = str(evento["path"])
        if path not in normali_set:
            # Frequency analysis delle slide: un path mai visto è di per sé sospetto.
            mai_visti += 1
        elif not ha_ingresso and path not in ingressi_set:
            # Un path noto ma raggiunto senza il consueto ingresso suggerisce bot/fuzzing.
            interni += 1
    return {"interni_senza_ingresso": interni, "path_mai_visti": mai_visti}


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Allarma per finestra/IP quando la sequenza degli endpoint devia dal flusso."""
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    percentile = float(config["TC_VAL_PERCENTILE"])
    ingressi, normali = apprendi_flusso(train)

    # Soglia e percentili di contesto solo su val; test resta fatto solo di score.
    gruppi_val = finestre_per_ip(val, finestra_sec)
    conteggi_val = [
        conteggi_finestra(events, ingressi, normali) for _, _, events in gruppi_val
    ]
    score_val = [
        arrotonda_score(sum(conteggi.values()), config) for conteggi in conteggi_val
    ]
    soglia = arrotonda_score(calibra_soglia(score_val, percentile), config)
    percentile_interni = arrotonda_score(
        calibra_soglia(
            [conteggi["interni_senza_ingresso"] for conteggi in conteggi_val],
            percentile,
        ),
        config,
    )
    percentile_mai_visti = arrotonda_score(
        calibra_soglia(
            [conteggi["path_mai_visti"] for conteggi in conteggi_val], percentile
        ),
        config,
    )

    allarmi: list[Allarme] = []
    for fine, ip, events in finestre_per_ip(test, finestra_sec):
        conteggi = conteggi_finestra(events, ingressi, normali)
        valore = arrotonda_score(sum(conteggi.values()), config)
        if valore > soglia:
            allarmi.append(
                Allarme(
                    tentativo="C",
                    granularita="finestra",
                    timestamp_utc=fine,
                    ip=ip,
                    request_id="",
                    score=valore,
                    features=conteggi,
                    valori_normali={
                        "soglia": soglia,
                        "percentile_val": percentile,
                        "percentile_interni_senza_ingresso": percentile_interni,
                        "percentile_path_mai_visti": percentile_mai_visti,
                        "entry_endpoints": ingressi,
                        "n_normal_paths": len(normali),
                    },
                )
            )
    return allarmi
