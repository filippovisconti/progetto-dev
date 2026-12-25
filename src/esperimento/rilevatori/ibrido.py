#!/usr/bin/env python3
"""Rilevatore ibrido: payload (A) + progressione + rate.

La fusione è min-p con correzione Bonferroni (valida anche sotto dipendenza):
i tre componenti vivono su scale diverse e non sono indipendenti, quindi
Fisher (che assume indipendenza e somma evidenze) non è adatto. I p-value
sono calibrati solo sulla distribuzione di validazione; test non partecipa
alla calibrazione. Payload allarma per richiesta; progressione e rate,
costanti sulla finestra, producono un solo allarme per finestra e IP.

Persistenza del rate (regola pre-registrata): per una finestra attiva il
p-value grezzo del rate contribuisce solo se almeno K delle ultime M finestre
attive disponibili dell'IP (inclusa la corrente) sono a loro volta anomale
(p_grezzo < alpha = 1 - TA_VAL_PERCENTILE/100); altrimenti il p-value
effettivo del rate è 1.0. Solo finestre attive, senza zeri sintetici per i gap,
e storia sempre causale dall'inizio del dataset passato a `punteggi`.
"""
from __future__ import annotations

import math
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from src.esperimento.impostazioni import DEFAULTS
from src.esperimento.rilevatori import caratteri
from src.esperimento.rilevatori.comuni import (
    Allarme,
    arrotonda_score,
    finestre_per_ip,
    ordina_eventi,
    p_value_empirico,
    tasso_deviante,
)
from src.esperimento.rilevatori.progressione import (
    apprendi_flusso,
    punteggi_progressione,
)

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
    events: list[dict[str, Any]], finestra_sec: int, config: dict[str, str]
) -> dict[str, float]:
    """Rate causale per richiesta: deviazione dalla storia precedente dello stesso IP.

    La storia contiene solo le finestre attive (con almeno una richiesta)
    precedenti dello stesso IP, in ordine cronologico: i gap inattivi non
    inseriscono zeri sintetici che cambierebbero mediana/MAD.
    """
    try:
        n_storia = int(
            config.get("RATE_HISTORY_WINDOWS", DEFAULTS["RATE_HISTORY_WINDOWS"])
        )
    except ValueError:
        n_storia = 0
    if n_storia < 1:
        raise ValueError(
            f"ibrido: RATE_HISTORY_WINDOWS non valido "
            f"{config.get('RATE_HISTORY_WINDOWS')!r}"
        )
    per_ip: dict[str, list[list[dict[str, Any]]]] = {}
    for _, ip, eventi_finestra in finestre_per_ip(events, finestra_sec):
        per_ip.setdefault(ip, []).append(eventi_finestra)
    valori: dict[str, float] = {}
    for ip in sorted(per_ip):
        storia: list[int] = []
        for eventi_finestra in per_ip[ip]:
            conteggio = len(eventi_finestra)
            # Solo finestre precedenti: il valore corrente non entra nella storia.
            valore = tasso_deviante(conteggio, storia[-n_storia:], config)
            for evento in eventi_finestra:
                valori[str(evento["request_id"])] = valore
            storia.append(conteggio)
    return valori


def _valori_progressione(
    events: list[dict[str, Any]],
    interni: set[str],
    chiavi: dict[str, tuple[datetime, str]],
    config: dict[str, str],
) -> dict[str, float]:
    """Secondi in ingresso per richiesta dalla finestra di progressione."""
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
    config: dict[str, str],
) -> list[dict[str, Any]]:
    """Un record deterministico per evento con i tre valori grezzi dei componenti."""
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    chiavi = _chiave_finestra_eventi(events, finestra_sec)
    rate = _valori_rate(events, finestra_sec, config)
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


def _campioni_val(componenti: list[dict[str, Any]]) -> dict[str, list[float]]:
    """Campioni di validazione ordinati: payload per richiesta, finestra per unità.

    Progressione e rate sono costanti su (finestra, IP): un solo campione per
    unità di allarme finestra, così il numero di richieste nella finestra non
    replica lo stesso valore e non distorce p-value o soglia.
    """
    per_finestra: dict[tuple[datetime, str], tuple[float, float]] = {}
    for voce in componenti:
        per_finestra[voce["finestra"]] = (
            float(voce["progressione"]),
            float(voce["rate"]),
        )
    valori = sorted(per_finestra.values())
    return {
        "payload": sorted(float(c["payload"].score) for c in componenti),
        "progressione": sorted(valore[0] for valore in valori),
        "rate": sorted(valore[1] for valore in valori),
    }


def _parametri_persistenza(config: dict[str, str]) -> tuple[int, int]:
    """Valida K e M della persistenza del rate (1 <= K <= M)."""
    try:
        k = int(config.get("RATE_PERSISTENCE_K", DEFAULTS["RATE_PERSISTENCE_K"]))
        m = int(config.get("RATE_PERSISTENCE_M", DEFAULTS["RATE_PERSISTENCE_M"]))
    except ValueError as exc:
        raise ValueError(
            "ibrido: RATE_PERSISTENCE_K/M non interi "
            f"({config.get('RATE_PERSISTENCE_K')!r}, "
            f"{config.get('RATE_PERSISTENCE_M')!r})"
        ) from exc
    if not 1 <= k <= m:
        raise ValueError(
            f"ibrido: RATE_PERSISTENCE_K/M non validi (K={k}, M={m}; serve 1<=K<=M)"
        )
    return k, m


def _p_rate_effettivi(
    componenti: list[dict[str, Any]],
    campioni_val: dict[str, list[float]],
    config: dict[str, str],
) -> dict[tuple[datetime, str], tuple[float, float, bool]]:
    """p-value rate grezzo, effettivo e flag di persistenza per finestra attiva.

    La storia è causale: per ogni IP le finestre attive sono ordinate per fine
    e ogni decisione usa solo la corrente e le M-1 precedenti disponibili.
    """
    k, m = _parametri_persistenza(config)
    alpha = 1.0 - float(config["TA_VAL_PERCENTILE"]) / 100.0
    per_finestra: dict[tuple[datetime, str], float] = {}
    for voce in componenti:
        per_finestra.setdefault(voce["finestra"], float(voce["rate"]))
    per_ip: dict[str, list[tuple[datetime, float]]] = {}
    for (fine, ip), rate in per_finestra.items():
        p_grezzo = p_value_empirico(rate, campioni_val["rate"])
        per_ip.setdefault(ip, []).append((fine, p_grezzo))
    risultato: dict[tuple[datetime, str], tuple[float, float, bool]] = {}
    for ip in sorted(per_ip):
        storia_anomala: list[bool] = []
        for fine, p_grezzo in sorted(per_ip[ip]):
            storia_anomala.append(p_grezzo < alpha)
            persistente = sum(storia_anomala[-m:]) >= k
            risultato[(fine, ip)] = (
                p_grezzo,
                p_grezzo if persistente else 1.0,
                persistente,
            )
    return risultato


def _fonde_eventi(
    componenti: list[dict[str, Any]],
    campioni_val: dict[str, list[float]],
    config: dict[str, str],
) -> list[Allarme]:
    """Calcola i p-value empirici su val e fonde con min-p corretto Bonferroni."""
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    normali_comuni = {
        "metodo": "min-p Bonferroni",
        "percentile_val": float(config["TA_VAL_PERCENTILE"]),
    }
    allarmi: list[Allarme] = []
    finestre: dict[tuple[datetime, str], Allarme] = {}
    p_rate_finestre = _p_rate_effettivi(componenti, campioni_val, config)
    for voce in componenti:
        evento = voce["evento"]
        payload: Allarme = voce["payload"]
        valori = {
            "payload": float(payload.score),
            "progressione": float(voce["progressione"]),
            "rate": float(voce["rate"]),
        }
        p_rate_grezzo, p_rate_effettivo, rate_persistente = p_rate_finestre[
            voce["finestra"]
        ]
        p_values = {
            "payload": p_value_empirico(valori["payload"], campioni_val["payload"]),
            "progressione": p_value_empirico(
                valori["progressione"], campioni_val["progressione"]
            ),
            "rate": p_rate_effettivo,
        }
        # Ordine fisso per lo spareggio: payload, progressione, rate.
        componente = min(COMPONENTI, key=lambda nome: p_values[nome])
        p_min = min(p_values.values())
        # Bonferroni: valido anche con componenti dipendenti, senza assumere
        # indipendenza; p_fuso è il p-value corretto sul minimo di m componenti.
        p_fuso = min(1.0, len(COMPONENTI) * p_min)
        # Score monotono in p_fuso: più grande = più anomalo, come gli altri.
        score = arrotonda_score(-math.log(p_fuso), config)
        if componente == "payload":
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
                        "p_rate_grezzo": p_rate_grezzo,
                        "rate_persistente": rate_persistente,
                        "p_min": p_min,
                        "p_fuso": p_fuso,
                        "componente": componente,
                        "score_payload": float(payload.score),
                        "secondi_in_ingresso": valori["progressione"],
                        "tasso_deviante": valori["rate"],
                        "parametri": list(payload.features.get("parametri", [])),
                    },
                    valori_normali={
                        **normali_comuni,
                        "n_val": len(campioni_val["payload"]),
                    },
                )
            )
            continue
        # Progressione e rate sono costanti sulla finestra: un solo allarme
        # per (finestra, IP), senza replicarlo su ogni richiesta.
        chiave = voce["finestra"]
        fine = chiave[0]
        candidato = Allarme(
            tentativo="ibrido",
            granularita="finestra",
            timestamp_utc=fine,
            ip=chiave[1],
            request_id="",
            score=score,
            features={
                "p_progressione": p_values["progressione"],
                "p_rate": p_values["rate"],
                "p_rate_grezzo": p_rate_grezzo,
                "rate_persistente": rate_persistente,
                "p_min": p_min,
                "p_fuso": p_fuso,
                "componente": componente,
                "secondi_in_ingresso": valori["progressione"],
                "tasso_deviante": valori["rate"],
            },
            valori_normali={
                **normali_comuni,
                "n_val": len(campioni_val[componente]),
            },
            finestra_start=fine - timedelta(seconds=finestra_sec),
            finestra_end=fine,
        )
        precedente = finestre.get(chiave)
        if precedente is None or candidato.score > precedente.score:
            finestre[chiave] = candidato
    allarmi.extend(finestre[chiave] for chiave in sorted(finestre))
    return allarmi


def prepara_punteggi(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], dict[str, Any]]:
    """Prepara una volta modello, calibrazione val e allarmi val da riusare sui test."""
    if not val:
        raise ValueError("ibrido: val vuoto, impossibile calibrare i p-value")
    payload_val, stato_caratteri = caratteri.prepara_punteggi(train, val, config)
    ingressi, normali = apprendi_flusso(train)
    interni = set(normali) - set(ingressi)
    componenti_val = _componenti_eventi(val, payload_val, interni, config)
    # Campioni ordinati una sola volta: p-value empirico coerente e deterministico.
    campioni_val = _campioni_val(componenti_val)
    allarmi_val = _fonde_eventi(componenti_val, campioni_val, config)
    return allarmi_val, {
        "caratteri": stato_caratteri,
        "interni": interni,
        "campioni_val": campioni_val,
    }


def punteggi_test(
    stato: dict[str, Any], test: list[dict[str, Any]], config: dict[str, str]
) -> list[Allarme]:
    """Allarmi di test riusando modello, ingressi e calibrazione già preparati."""
    if not test:
        return []
    payload_test = caratteri.punteggi_test(stato["caratteri"], test, config)
    componenti_test = _componenti_eventi(test, payload_test, stato["interni"], config)
    return _fonde_eventi(componenti_test, stato["campioni_val"], config)


def punteggi(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], list[Allarme]]:
    """Score fusi (non filtrati) di val e test; base per punto operativo e curva."""
    allarmi_val, stato = prepara_punteggi(train, val, config)
    return allarmi_val, punteggi_test(stato, test, config)


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Allarma quando p_fuso (min-p corretto Bonferroni) scende sotto q."""
    percentile = float(config["TA_VAL_PERCENTILE"])
    if not 0.0 < percentile < 100.0:
        raise ValueError(f"ibrido: percentile non valido {percentile!r}")
    # p_fuso = min(1, m * p_min) corretto con Bonferroni; q è il livello
    # nominale 1 - percentile/100 sul p-value corretto.
    alpha = 1.0 - percentile / 100.0
    soglia = arrotonda_score(-math.log(alpha), config)
    _, punteggi_test = punteggi(train, val, test, config)
    allarmi: list[Allarme] = []
    for allarme in punteggi_test:
        p_fuso = float(allarme.features.get("p_fuso", math.exp(-allarme.score)))
        if p_fuso < alpha:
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
