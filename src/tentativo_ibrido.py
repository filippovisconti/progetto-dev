#!/usr/bin/env python3
"""Rilevatore ibrido: payload (A) + progressione (C-progressione) + rate.

La fusione è max-p (massimo dell'evidenza, cioè minimo p-value empirico):
i tre componenti vivono su scale diverse e non sono indipendenti, quindi
Fisher (che assume indipendenza e somma evidenze) non è adatto. I p-value
sono calibrati solo sulla distribuzione di validazione; test non partecipa
alla calibrazione. Ogni allarme resta per richiesta e conserva i tre p-value.
"""
from __future__ import annotations

import math
from dataclasses import replace
from datetime import datetime
from typing import Any

from src import tentativo_a_caratteri
from src.progressione import punteggi_progressione
from src.rilevatori_comuni import (
    Allarme,
    arrotonda_score,
    finestre_per_ip,
    mediana_mad_conteggi,
    ordina_eventi,
    p_value_empirico,
    tasso_deviante,
)
from src.tentativo_c_sequenze import apprendi_flusso

COMPONENTI = ("payload", "progressione", "rate")


def _chiave_finestra_eventi(
    events: list[dict[str, Any]], finestra_sec: int
) -> dict[str, tuple[datetime, str]]:
    """Mappa request_id -> (fine finestra, IP) senza duplicare il windowing."""
    mappa: dict[str, tuple[datetime, str]] = {}
    for fine, ip, eventi_finestra in finestre_per_ip(events, finestra_sec):
        for evento in eventi_finestra:
            request_id = str(evento["request_id"])
            if request_id in mappa:
                raise ValueError(f"ibrido: request_id duplicato {request_id!r}")
            mappa[request_id] = (fine, ip)
    if len(mappa) != len(events):
        raise ValueError("ibrido: eventi non assegnati a nessuna finestra")
    return mappa


def _valori_rate(
    events: list[dict[str, Any]],
    mediana: float,
    mad: float,
    finestra_sec: int,
    config: dict[str, str],
) -> dict[str, float]:
    """Tasso deviante per richiesta, riusando l'helper robusto condiviso."""
    valori: dict[str, float] = {}
    for _, _, eventi_finestra in finestre_per_ip(events, finestra_sec):
        valore = tasso_deviante(len(eventi_finestra), mediana, mad, config)
        for evento in eventi_finestra:
            valori[str(evento["request_id"])] = valore
    return valori


def _valori_progressione(
    events: list[dict[str, Any]],
    interni: set[str],
    chiavi: dict[str, tuple[datetime, str]],
    config: dict[str, str],
) -> dict[str, float]:
    """Secondi in ingresso per richiesta dalla finestra di C-progressione."""
    per_finestra = punteggi_progressione(events, interni, config)
    valori: dict[str, float] = {}
    for request_id, chiave in chiavi.items():
        if chiave not in per_finestra:
            raise ValueError(f"ibrido: finestra mancante per {chiave!r}")
        valori[request_id] = float(per_finestra[chiave]["secondi_in_ingresso"])
    return valori


def _componenti_eventi(
    events: list[dict[str, Any]],
    payload_allarmi: list[Allarme],
    interni: set[str],
    mediana: float,
    mad: float,
    config: dict[str, str],
) -> list[dict[str, Any]]:
    """Un record deterministico per evento con i tre valori grezzi dei componenti."""
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    chiavi = _chiave_finestra_eventi(events, finestra_sec)
    rate = _valori_rate(events, mediana, mad, finestra_sec, config)
    progressione = _valori_progressione(events, interni, chiavi, config)
    per_id = {str(allarme.request_id): allarme for allarme in payload_allarmi}
    if len(per_id) != len(events):
        raise ValueError("ibrido: payload non allineato agli eventi")
    componenti: list[dict[str, Any]] = []
    for evento in ordina_eventi(events):
        request_id = str(evento["request_id"])
        if request_id not in per_id or request_id not in rate or request_id not in progressione:
            raise ValueError(f"ibrido: componente mancante per {request_id!r}")
        componenti.append(
            {
                "evento": evento,
                "payload": per_id[request_id],
                "progressione": progressione[request_id],
                "rate": rate[request_id],
                "finestra": chiavi[request_id],
            }
        )
    return componenti


def _fonde_eventi(
    componenti: list[dict[str, Any]],
    campioni_val: dict[str, list[float]],
    config: dict[str, str],
) -> list[Allarme]:
    """Calcola i p-value empirici su val e fonde con il minimo p (max-p)."""
    allarmi: list[Allarme] = []
    for voce in componenti:
        evento = voce["evento"]
        payload: Allarme = voce["payload"]
        valori = {
            "payload": float(payload.score),
            "progressione": float(voce["progressione"]),
            "rate": float(voce["rate"]),
        }
        p_values = {
            nome: p_value_empirico(valore, campioni_val[nome])
            for nome, valore in valori.items()
        }
        # Ordine fisso per lo spareggio: payload, progressione, rate.
        componente = min(COMPONENTI, key=lambda nome: p_values[nome])
        p_fuso = p_values[componente]
        # Score monotono in p_fuso: più grande = più anomalo, come gli altri.
        score = arrotonda_score(-math.log(p_fuso), config)
        allarmi.append(
            Allarme(
                tentativo="ibrido",
                granularita="richiesta",
                timestamp_utc=evento["timestamp_utc"],
                ip=str(evento["ip"]),
                request_id=str(evento["request_id"]),
                score=score,
                features={
                    "p_payload": p_values["payload"],
                    "p_progressione": p_values["progressione"],
                    "p_rate": p_values["rate"],
                    "p_fuso": p_fuso,
                    "componente": componente,
                    "score_payload": float(payload.score),
                    "secondi_in_ingresso": valori["progressione"],
                    "tasso_deviante": valori["rate"],
                    "parametri": list(payload.features.get("parametri", [])),
                },
                valori_normali={
                    "metodo": "min-p",
                    "n_val": len(campioni_val["payload"]),
                    "percentile_val": float(config["TA_VAL_PERCENTILE"]),
                },
            )
        )
    return allarmi


def punteggi(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], list[Allarme]]:
    """Score fusi (non filtrati) di val e test; base per punto operativo e curva."""
    if not val:
        raise ValueError("tentativo_ibrido: val vuoto, impossibile calibrare i p-value")
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    payload_val, payload_test = tentativo_a_caratteri.punteggi(train, val, test, config)
    ingressi, normali = apprendi_flusso(train)
    interni = set(normali) - set(ingressi)
    mediana, mad = mediana_mad_conteggi(train, finestra_sec)
    componenti_val = _componenti_eventi(
        val, payload_val, interni, mediana, mad, config
    )
    # Campioni ordinati una sola volta: p-value empirico coerente e deterministico.
    campioni_val = {
        "payload": sorted(float(c["payload"].score) for c in componenti_val),
        "progressione": sorted(float(c["progressione"]) for c in componenti_val),
        "rate": sorted(float(c["rate"]) for c in componenti_val),
    }
    allarmi_val = _fonde_eventi(componenti_val, campioni_val, config)
    if not test:
        return allarmi_val, []
    componenti_test = _componenti_eventi(
        test, payload_test, interni, mediana, mad, config
    )
    return allarmi_val, _fonde_eventi(componenti_test, campioni_val, config)


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Allarma per richiesta quando il minimo p-value empirico scende sotto alpha."""
    percentile = float(config["TA_VAL_PERCENTILE"])
    if not 0.0 < percentile < 100.0:
        raise ValueError(f"tentativo_ibrido: percentile non valido {percentile!r}")
    # Correlazione Šidák sul minimo di n componenti: senza correzione il minimo
    # di 3 p-value (~3x falsi allarmi nominali sul test).
    alpha = 1.0 - (percentile / 100.0) ** (1.0 / len(COMPONENTI))
    soglia = arrotonda_score(-math.log(alpha), config)
    _, punteggi_test = punteggi(train, val, test, config)
    allarmi: list[Allarme] = []
    for allarme in punteggi_test:
        if allarme.score > soglia:
            allarmi.append(
                replace(
                    allarme,
                    valori_normali={
                        **allarme.valori_normali,
                        "alpha": alpha,
                        "soglia": soglia,
                    },
                )
            )
    return allarmi
