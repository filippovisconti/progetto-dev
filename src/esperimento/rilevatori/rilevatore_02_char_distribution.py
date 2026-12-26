#!/usr/bin/env python3
"""02_char_distribution: distribuzione dei caratteri per parametro (Kruegel & Vigna)."""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import replace
from typing import Any

from src.esperimento.rilevatori.comuni import (
    Allarme,
    arrotonda_score,
    calibra_soglia,
    ordina_eventi,
    parametri_evento,
)


def addestra(train: list[dict[str, Any]], config: dict[str, str]) -> dict[str, Any]:
    """Stima da train (e solo da train) la distribuzione dei caratteri per parametro."""
    alpha = float(config["CHAR_DISTRIBUTION_SMOOTHING_ALPHA"])
    # Impariamo solo da train: per parametro conta i caratteri dei suoi valori.
    conteggi: dict[str, Counter[str]] = defaultdict(Counter)
    globali: Counter[str] = Counter()
    nomi: set[str] = set()
    totale_nomi = 0
    for evento in ordina_eventi(train):
        for chiave, valore in parametri_evento(evento):
            conteggi[chiave].update(valore)
            globali.update(valore)
            nomi.add(chiave)
            totale_nomi += 1

    # Il bucket extra (+1) dà probabilità non nulla ai caratteri mai visti:
    # evita log(0) senza soglie inventate. La distribuzione globale copre i
    # parametri nuovi, che altrimenti riceverebbero uno score zero e sfuggirebbero.
    denom_globali = sum(globali.values()) + alpha * (len(globali) + 1)
    # Anche un nome di parametro mai visto è un token raro: stessa smoothing
    # alpha con bucket +1, così il costo non è una soglia arbitraria.
    denom_nomi = totale_nomi + alpha * (len(nomi) + 1)
    costo_nome_sconosciuto = (
        -math.log(alpha / denom_nomi) if denom_nomi > 0 else 0.0
    )
    modelli = {
        chiave: (counter, sum(counter.values()) + alpha * (len(counter) + 1))
        for chiave, counter in conteggi.items()
    }
    return {
        "alpha": alpha,
        "conteggi": conteggi,
        "globali": globali,
        "denom_globali": denom_globali,
        "modelli": modelli,
        "nomi": nomi,
        "costo_nome_sconosciuto": costo_nome_sconosciuto,
    }


def score_evento(
    modello: dict[str, Any], evento: dict[str, Any], config: dict[str, str]
) -> tuple[float, list[tuple[str, str]], dict[str, Any]]:
    """Score, coppie parametro-valore e carattere/parametro a maggior contributo."""
    coppie = parametri_evento(evento)
    alpha = float(modello["alpha"])
    totale = 0.0
    migliore: tuple[float, str, str] | None = None
    sconosciuti: set[str] = set()
    for chiave, valore in coppie:
        if chiave not in modello["nomi"]:
            sconosciuti.add(chiave)
        counter, denom = modello["modelli"].get(
            chiave,
            (modello["globali"], modello["denom_globali"]),
        )
        for carattere in valore:
            # Log-verosimiglianza negativa: più un carattere è raro, più cresce.
            contributo = -math.log((counter.get(carattere, 0) + alpha) / denom)
            totale += contributo
            # Parità risolte in ordine lessicografico: scelta deterministica.
            if migliore is None or contributo > migliore[0] or (
                contributo == migliore[0]
                and (carattere, chiave) < (migliore[1], migliore[2])
            ):
                migliore = (contributo, carattere, chiave)
    # Ogni nome di parametro mai visto in train paga una volta il costo del
    # token raro, indipendentemente da quante volte appare nella richiesta.
    costo_nome = float(modello["costo_nome_sconosciuto"])
    totale += len(sconosciuti) * costo_nome
    dettaglio = {
        "carattere_piu_raro": migliore[1] if migliore else "",
        "parametro_piu_raro": migliore[2] if migliore else "",
        "contributo": arrotonda_score(migliore[0], config) if migliore else 0.0,
        "n_parametri_sconosciuti": len(sconosciuti),
        "parametri_sconosciuti": sorted(sconosciuti),
    }
    return arrotonda_score(totale, config), coppie, dettaglio


def _allarme_evento(
    modello: dict[str, Any],
    evento: dict[str, Any],
    config: dict[str, str],
) -> Allarme:
    """Costruisce l'allarme (non ancora filtrato da soglia) per un evento."""
    valore, coppie, dettaglio = score_evento(modello, evento, config)
    chiavi = sorted({chiave for chiave, _ in coppie})
    return Allarme(
        tentativo="02_char_distribution",
        granularita="richiesta",
        timestamp_utc=evento["timestamp_utc"],
        ip=str(evento["ip"]),
        request_id=str(evento["request_id"]),
        score=valore,
        features={
            "n_parametri": len(coppie),
            "n_caratteri": sum(len(valore) for _, valore in coppie),
            "parametri": chiavi,
            **dettaglio,
        },
        valori_normali={
            "alfa_smoothing": float(modello["alpha"]),
            "percentile_val": float(config["CHAR_DISTRIBUTION_VAL_PERCENTILE"]),
            "n_parametri_train": len(modello["conteggi"]),
            "nomi_parametro_train": len(modello["nomi"]),
            "n_parametri_sconosciuti_max": 0.0,
        },
    )


def prepara_punteggi(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], dict[str, Any]]:
    """Addestra una volta su train e score val; lo stato riusa il modello per i test."""
    modello = addestra(train, config)
    punteggi_val = [
        _allarme_evento(modello, evento, config) for evento in ordina_eventi(val)
    ]
    return punteggi_val, {"modello": modello}


def punteggi_test(
    stato: dict[str, Any], test: list[dict[str, Any]], config: dict[str, str]
) -> list[Allarme]:
    """Score di test riusando il modello già addestrato da `prepara_punteggi`."""
    modello = stato["modello"]
    return [_allarme_evento(modello, evento, config) for evento in ordina_eventi(test)]


def punteggi(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], list[Allarme]]:
    """Score grezzi di val e test, senza applicare la soglia: base per punto operativo e curva."""
    punteggi_val, stato = prepara_punteggi(train, val, config)
    return punteggi_val, punteggi_test(stato, test, config)


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Allarma per richiesta quando i caratteri dei parametri sono improbabili."""
    percentile = float(config["CHAR_DISTRIBUTION_VAL_PERCENTILE"])
    punteggi_val, punteggi_test = punteggi(train, val, test, config)
    # Soglia calibrata su val soltanto; test produce solo punteggi.
    soglia = arrotonda_score(
        calibra_soglia([allarme.score for allarme in punteggi_val], percentile),
        config,
    )

    allarmi: list[Allarme] = []
    for allarme in punteggi_test:
        if allarme.score > soglia:
            allarmi.append(
                replace(
                    allarme,
                    valori_normali={**allarme.valori_normali, "soglia": soglia},
                )
            )
    return allarmi
