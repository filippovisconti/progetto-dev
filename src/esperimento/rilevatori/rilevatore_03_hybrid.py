#!/usr/bin/env python3
"""Rilevatore 03_hybrid: payload (02_char_distribution) + progressione + rate + enumerazione.

I quattro componenti vivono su scale diverse e sono dipendenti: ognuno espone
il proprio punteggio grezzo e riceve in valutazione una soglia calibrata solo
su cal con una quota del limite di falsi incidenti/ora. L'allarme
03_hybrid è l'unione (OR) dei componenti sopra la propria soglia: payload allarma
per richiesta; progressione, rate ed enumerazione, costanti sulla finestra,
producono un solo allarme per (finestra, IP). Test non partecipa alla
calibrazione.

Persistenza del rate: per una finestra attiva si calcola ancora il flag
(p_grezzo < alpha = 1 - CHAR_DISTRIBUTION_VAL_PERCENTILE/100 e almeno K delle
ultime M finestre attive disponibili dell'IP anomale) solo come diagnostica,
ma il punteggio efficace del rate è il tasso deviante grezzo: azzerarlo quando
la persistenza è falsa perdeva i primi picchi di una raffica e lasciava
soglie degenerate a 0 su cal. Solo finestre attive, senza zeri sintetici per i
gap, e storia sempre causale dall'inizio del dataset passato a `punteggi`.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from src.esperimento.impostazioni import DEFAULTS
from src.esperimento.rilevatori import enumerazione, rilevatore_02_char_distribution
from src.esperimento.rilevatori.comuni import (
    Allarme,
    arrotonda_score,
    calibra_soglia,
    filtra_candidati,
    finestre_per_ip,
    gruppi_per_componente,
    ordina_eventi,
    p_value_empirico,
    tasso_deviante,
)
from src.esperimento.rilevatori.progressione import (
    apprendi_flusso,
    punteggi_progressione,
)

COMPONENTI = ("payload", "progressione", "rate", "enumerazione")


def _chiave_finestra_eventi(
    events: list[dict[str, Any]], finestra_sec: int
) -> dict[str, tuple[datetime, str]]:
    """Mappa request_id -> (fine finestra, IP) senza duplicare il windowing."""
    mappa: dict[str, tuple[datetime, str]] = {}
    for fine, ip, eventi_finestra in finestre_per_ip(events, finestra_sec):
        for evento in eventi_finestra:
            request_id = str(evento["request_id"])
            if request_id in mappa:
                raise ValueError(f"03_hybrid: request_id duplicato {request_id!r}")
            mappa[request_id] = (fine, ip)
    if len(mappa) != len(events):
        raise ValueError("03_hybrid: eventi non assegnati a nessuna finestra")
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
            f"03_hybrid: RATE_HISTORY_WINDOWS non valido "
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
            raise ValueError(f"03_hybrid: finestra mancante per {chiave!r}")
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
        raise ValueError("03_hybrid: payload non allineato agli eventi")
    componenti: list[dict[str, Any]] = []
    for evento in ordina_eventi(events):
        request_id = str(evento["request_id"])
        if (
            request_id not in per_id
            or request_id not in rate
            or request_id not in progressione
        ):
            raise ValueError(f"03_hybrid: componente mancante per {request_id!r}")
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
    replica lo stesso valore e non distorce i riferimenti di validazione.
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


def _n_val(componenti: list[dict[str, Any]]) -> dict[str, int]:
    """Numerosità di validazione per componente, utile alla spiegazione."""
    finestre = {voce["finestra"] for voce in componenti}
    return {
        "payload": len(componenti),
        "progressione": len(finestre),
        "rate": len(finestre),
        "enumerazione": len(finestre),
    }


def _parametri_persistenza(config: dict[str, str]) -> tuple[int, int]:
    """Valida K e M della persistenza del rate (1 <= K <= M)."""
    try:
        k = int(config.get("RATE_PERSISTENCE_K", DEFAULTS["RATE_PERSISTENCE_K"]))
        m = int(config.get("RATE_PERSISTENCE_M", DEFAULTS["RATE_PERSISTENCE_M"]))
    except ValueError as exc:
        raise ValueError(
            "03_hybrid: RATE_PERSISTENCE_K/M non interi "
            f"({config.get('RATE_PERSISTENCE_K')!r}, "
            f"{config.get('RATE_PERSISTENCE_M')!r})"
        ) from exc
    if not 1 <= k <= m:
        raise ValueError(
            f"03_hybrid: RATE_PERSISTENCE_K/M non validi (K={k}, M={m}; serve 1<=K<=M)"
        )
    return k, m


def _p_rate_effettivi(
    componenti: list[dict[str, Any]],
    campioni_val: dict[str, list[float]],
    config: dict[str, str],
) -> dict[tuple[datetime, str], tuple[float, bool]]:
    """p-value rate grezzo e flag di persistenza per finestra attiva.

    La storia è causale: per ogni IP le finestre attive sono ordinate per fine
    e ogni decisione usa solo la corrente e le M-1 precedenti disponibili.
    """
    k, m = _parametri_persistenza(config)
    alpha = 1.0 - float(config["CHAR_DISTRIBUTION_VAL_PERCENTILE"]) / 100.0
    per_finestra: dict[tuple[datetime, str], float] = {}
    for voce in componenti:
        per_finestra.setdefault(voce["finestra"], float(voce["rate"]))
    per_ip: dict[str, list[tuple[datetime, float]]] = {}
    for (fine, ip), rate in per_finestra.items():
        p_grezzo = p_value_empirico(rate, campioni_val["rate"])
        per_ip.setdefault(ip, []).append((fine, p_grezzo))
    risultato: dict[tuple[datetime, str], tuple[float, bool]] = {}
    for ip in sorted(per_ip):
        storia_anomala: list[bool] = []
        for fine, p_grezzo in sorted(per_ip[ip]):
            storia_anomala.append(p_grezzo < alpha)
            persistente = sum(storia_anomala[-m:]) >= k
            risultato[(fine, ip)] = (p_grezzo, persistente)
    return risultato


def _candidati_eventi(
    componenti: list[dict[str, Any]],
    campioni_val: dict[str, list[float]],
    config: dict[str, str],
    n_val: dict[str, int] | None = None,
    enumerazione_val: dict[tuple[datetime, str], dict[str, Any]] | None = None,
) -> list[Allarme]:
    """Candidati grezzi per componente: payload per richiesta, finestra per IP.

    Progressione e rate vivono sulla stessa (finestra, IP) ma restano candidati
    separati con il proprio punteggio grezzo: la valutazione calibra una soglia
    per componente e l'unione finale li ricompone in un solo allarme finestra.
    """
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    if n_val is None:
        n_val = _n_val(componenti)
    normali_comuni = {"metodo": "soglie per componente su val"}
    p_rate_finestre = _p_rate_effettivi(componenti, campioni_val, config)
    allarmi: list[Allarme] = []
    finestre: dict[tuple[datetime, str], dict[str, float]] = {}
    for voce in componenti:
        evento = voce["evento"]
        payload: Allarme = voce["payload"]
        chiave = voce["finestra"]
        finestre.setdefault(
            chiave,
            {
                "progressione": float(voce["progressione"]),
                "rate": float(voce["rate"]),
            },
        )
        p_rate_grezzo, rate_persistente = p_rate_finestre[chiave]
        tasso = float(voce["rate"])
        score_rate = tasso
        allarmi.append(
            Allarme(
                tentativo="03_hybrid",
                granularita="richiesta",
                timestamp_utc=evento["timestamp_utc"],
                ip=str(evento["ip"]),
                request_id=str(evento["request_id"]),
                score=float(payload.score),
                features={
                    "componente": "payload",
                    "score_payload": float(payload.score),
                    "secondi_in_ingresso": float(voce["progressione"]),
                    "tasso_deviante": tasso,
                    "score_rate": score_rate,
                    "p_rate_grezzo": p_rate_grezzo,
                    "rate_persistente": rate_persistente,
                    "parametri": list(payload.features.get("parametri", [])),
                    "n_parametri_sconosciuti": int(
                        payload.features.get("n_parametri_sconosciuti", 0)
                    ),
                    "parametri_sconosciuti": list(
                        payload.features.get("parametri_sconosciuti", [])
                    ),
                },
                valori_normali={
                    **normali_comuni,
                    "n_val": n_val["payload"],
                    "n_parametri_sconosciuti_max": 0.0,
                },
            )
        )
    for chiave in sorted(finestre):
        fine, ip = chiave
        valori = finestre[chiave]
        progressione = valori["progressione"]
        tasso = valori["rate"]
        p_rate_grezzo, rate_persistente = p_rate_finestre[chiave]
        score_rate = tasso
        enum_info = (enumerazione_val or {}).get(
            chiave,
            {
                "punteggio": 0.0,
                "template_piu_enumerato": "",
                "valori_distinti_template": 0,
                "id_numerici_distinti": 0,
                "contributo_id": 0.0,
                "template_sconosciuti": 0,
                "contributo_template_sconosciuti": 0.0,
                "parametro_piu_enumerato": "",
                "valori_distinti_parametro": 0,
                "contributo_query": 0.0,
                "coppie_metodo_sconosciute": 0,
                "metodo_piu_anomalo": "",
                "contributo_metodo": 0.0,
                "esiti_sospetti": 0,
                "template_esiti": "",
                "contributo_esiti": 0.0,
                "path_esempio": "",
            },
        )
        score_enumerazione = float(enum_info["punteggio"])
        features_comuni = {
            "secondi_in_ingresso": progressione,
            "tasso_deviante": tasso,
            "score_rate": score_rate,
            "p_rate_grezzo": p_rate_grezzo,
            "rate_persistente": rate_persistente,
            "score_enumerazione": score_enumerazione,
        }
        for componente, score in (
            ("progressione", progressione),
            ("rate", score_rate),
            ("enumerazione", score_enumerazione),
        ):
            features = {"componente": componente, **features_comuni}
            if componente == "enumerazione":
                features.update(
                    {
                        "template_piu_enumerato": str(
                            enum_info["template_piu_enumerato"]
                        ),
                        "valori_distinti_template": int(
                            enum_info["valori_distinti_template"]
                        ),
                        "template_sconosciuti": int(enum_info["template_sconosciuti"]),
                        "parametro_piu_enumerato": str(
                            enum_info["parametro_piu_enumerato"]
                        ),
                        "valori_distinti_parametro": int(
                            enum_info["valori_distinti_parametro"]
                        ),
                        "id_numerici_distinti": int(
                            enum_info.get("id_numerici_distinti", 0)
                        ),
                        "contributo_id": float(enum_info.get("contributo_id", 0.0)),
                        "contributo_template_sconosciuti": float(
                            enum_info.get("contributo_template_sconosciuti", 0.0)
                        ),
                        "contributo_query": float(
                            enum_info.get("contributo_query", 0.0)
                        ),
                        "coppie_metodo_sconosciute": int(
                            enum_info.get("coppie_metodo_sconosciute", 0)
                        ),
                        "metodo_piu_anomalo": str(
                            enum_info.get("metodo_piu_anomalo", "")
                        ),
                        "contributo_metodo": float(
                            enum_info.get("contributo_metodo", 0.0)
                        ),
                        "esiti_sospetti": int(enum_info.get("esiti_sospetti", 0)),
                        "template_esiti": str(enum_info.get("template_esiti", "")),
                        "contributo_esiti": float(
                            enum_info.get("contributo_esiti", 0.0)
                        ),
                        "path_esempio": str(enum_info["path_esempio"]),
                    }
                )
            allarmi.append(
                Allarme(
                    tentativo="03_hybrid",
                    granularita="finestra",
                    timestamp_utc=fine,
                    ip=ip,
                    request_id="",
                    score=score,
                    features=features,
                    valori_normali={
                        **normali_comuni,
                        "n_val": n_val.get(componente, len(finestre)),
                    },
                    finestra_start=fine - timedelta(seconds=finestra_sec),
                    finestra_end=fine,
                )
            )
    return allarmi


def prepara_punteggi(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], dict[str, Any]]:
    """Prepara una volta modello, riferimenti val e candidati val per i test."""
    if not val:
        raise ValueError("03_hybrid: cal vuoto, impossibile calibrare le soglie")
    payload_val, stato_char_distribution = (
        rilevatore_02_char_distribution.prepara_punteggi(train, val, config)
    )
    ingressi, normali = apprendi_flusso(train, config)
    interni = set(normali) - set(ingressi)
    componenti_val = _componenti_eventi(val, payload_val, interni, config)
    vocabolario_enumerazione = enumerazione.impara_vocabolario(train)
    enumerazione_val = enumerazione.punteggi_finestra(
        val, vocabolario_enumerazione, config
    )
    # Campioni ordinati una sola volta: persistenza e riferimenti deterministici.
    campioni_val = _campioni_val(componenti_val)
    n_val = _n_val(componenti_val)
    n_val["enumerazione"] = len(enumerazione_val)
    allarmi_val = _candidati_eventi(
        componenti_val, campioni_val, config, n_val, enumerazione_val
    )
    return allarmi_val, {
        "char_distribution": stato_char_distribution,
        "interni": interni,
        "campioni_val": campioni_val,
        "n_val": n_val,
        "vocabolario_enumerazione": vocabolario_enumerazione,
    }


def punteggi_test(
    stato: dict[str, Any], test: list[dict[str, Any]], config: dict[str, str]
) -> list[Allarme]:
    """Candidati di test riusando modello, ingressi e riferimenti già preparati."""
    if not test:
        return []
    payload_test = rilevatore_02_char_distribution.punteggi_test(
        stato["char_distribution"], test, config
    )
    componenti_test = _componenti_eventi(test, payload_test, stato["interni"], config)
    enumerazione_test = enumerazione.punteggi_finestra(
        test, stato["vocabolario_enumerazione"], config
    )
    return _candidati_eventi(
        componenti_test,
        stato["campioni_val"],
        config,
        stato["n_val"],
        enumerazione_test,
    )


def punteggi(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], list[Allarme]]:
    """Candidati grezzi (non filtrati) di val e test; base per soglie e curva."""
    allarmi_val, stato = prepara_punteggi(train, val, config)
    return allarmi_val, punteggi_test(stato, test, config)


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Regola stand-alone: soglia percentile per componente calibrata su cal.

    La valutazione usa invece il limite di falsi incidenti/ora in `soglie.py`;
    qui si mantiene un'interfaccia uniforme senza leggere il registro attacchi.
    """
    percentile = float(config["CHAR_DISTRIBUTION_VAL_PERCENTILE"])
    if not 0.0 < percentile < 100.0:
        raise ValueError(f"03_hybrid: percentile non valido {percentile!r}")
    allarmi_val, stato = prepara_punteggi(train, val, config)
    gruppi = gruppi_per_componente(allarmi_val)
    soglie = {
        componente: arrotonda_score(
            calibra_soglia([float(a.score) for a in gruppo], percentile), config
        )
        for componente, gruppo in sorted(gruppi.items())
    }
    candidati_test = punteggi_test(stato, test, config)
    return filtra_candidati(candidati_test, soglie)
