#!/usr/bin/env python3
"""Progressione del flusso: tempo trascorso su path non interni.

Da train si apprendono ingressi esclusivi e path normali tramite
`apprendi_flusso`. Per ogni finestra e IP si misura la durata della sequenza
corrente di richieste a path non interni dopo l'ultimo percorso interno; la sequenza si
azzera quando compaiono abbastanza path interni o dopo un gap di sessione.
La soglia è calibrata solo su val; test produce allarmi per finestra.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from src.esperimento.impostazioni import DEFAULTS
from src.esperimento.rilevatori.comuni import (
    Allarme,
    arrotonda_score,
    calibra_soglia,
    finestre_per_ip,
    ordina_eventi,
)


def _gap_sessione(config: dict[str, str]) -> float:
    """Gap oltre il quale due eventi consecutivi dello stesso IP aprono sessioni."""
    try:
        gap_sec = float(
            config.get(
                "PROGRESSIONE_SESSION_GAP_SEC",
                DEFAULTS["PROGRESSIONE_SESSION_GAP_SEC"],
            )
        )
    except ValueError as exc:
        raise ValueError(
            "progressione: PROGRESSIONE_SESSION_GAP_SEC non numerico "
            f"{config.get('PROGRESSIONE_SESSION_GAP_SEC')!r}"
        ) from exc
    if gap_sec <= 0:
        raise ValueError(
            "progressione: PROGRESSIONE_SESSION_GAP_SEC deve essere positivo "
            f"({gap_sec!r})"
        )
    return gap_sec


def apprendi_flusso(
    train: list[dict[str, Any]], config: dict[str, str]
) -> tuple[list[str], list[str]]:
    """Impara da train gli ingressi di sessione e tutti i path normali, ordinati.

    Per ogni IP le sessioni si spezzano quando il gap tra eventi consecutivi
    supera `PROGRESSIONE_SESSION_GAP_SEC`: è ingresso il path che apre almeno
    una sessione. I path visti poi in altre sessioni restano ingressi, così
    considerare ingresso ogni primo path non assorbe tutto il traffico vario.
    """
    gap_sec = _gap_sessione(config)
    primi: set[str] = set()
    non_primi: set[str] = set()
    normali: set[str] = set()
    ultimo_per_ip: dict[str, datetime] = {}
    for evento in ordina_eventi(train):
        ip = str(evento["ip"])
        path = str(evento["path"])
        timestamp = evento["timestamp_utc"]
        normali.add(path)
        ultimo = ultimo_per_ip.get(ip)
        if ultimo is None or (timestamp - ultimo).total_seconds() > gap_sec:
            primi.add(path)
        else:
            non_primi.add(path)
        ultimo_per_ip[ip] = timestamp
    # Ingresso è solo un path visto esclusivamente come primo evento: un path
    # che in altre sessioni compare dopo l'ingresso è normale e interno.
    ingressi = primi - non_primi
    return sorted(ingressi), sorted(normali)


def _finestre_con_eventi(
    events: list[dict[str, Any]], finestra_sec: int
) -> tuple[
    dict[tuple[datetime, str], list[dict[str, Any]]],
    dict[tuple[datetime, str], datetime],
]:
    """Raggruppa gli eventi per (fine, IP) una volta e calcola gli inizi."""
    per_finestra: dict[tuple[datetime, str], list[dict[str, Any]]] = {}
    inizi: dict[tuple[datetime, str], datetime] = {}
    for fine, ip, eventi_finestra in finestre_per_ip(events, finestra_sec):
        chiave = (fine, ip)
        per_finestra[chiave] = eventi_finestra
        inizi[chiave] = fine - timedelta(seconds=finestra_sec)
    if sum(len(e) for e in per_finestra.values()) != len(events):
        # Ogni evento deve appartenere a una sola finestra: nessuno scarto
        # silenzioso se finestre_per_ip cambiasse semantica.
        raise ValueError("progressione: eventi non assegnati a nessuna finestra")
    return per_finestra, inizi


def punteggi_progressione(
    events: list[dict[str, Any]],
    interni: set[str],
    config: dict[str, str],
) -> dict[tuple[datetime, str], dict[str, Any]]:
    """Secondi di permanenza sulla sequenza d'ingresso per ogni (finestra, IP).

    Lo stato d'ingresso è per sessione: una pausa più lunga di
    `PROGRESSIONE_SESSION_GAP_SEC` tra due eventi dello stesso IP azzera i path
    interni visti e la sequenza corrente. Il punteggio misura da quanti secondi
    dura la sequenza corrente di richieste a path non interni, che inizia
    all'evento che la apre e si chiude quando compaiono abbastanza path interni.
    """
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    min_interni = int(config["PROGRESSIONE_MIN_INTERIOR"])
    gap_sec = _gap_sessione(config)
    per_finestra, inizi = _finestre_con_eventi(events, finestra_sec)

    # finestre_per_ip non emette finestre vuote: restano fuori e non allarmano.
    punteggi: dict[tuple[datetime, str], dict[str, Any]] = {
        chiave: {"secondi_in_ingresso": 0.0, "interni_distinti": 0}
        for chiave in sorted(inizi)
    }
    inizio_ingresso: dict[str, datetime | None] = {}
    ultimo_evento: dict[str, datetime] = {}
    visti: dict[str, set[str]] = {}
    # Ordine esplicito per (fine, IP): le finestre di un IP sono cronologiche.
    for chiave in sorted(per_finestra):
        fine, ip = chiave
        insieme = visti.setdefault(ip, set())
        for event in ordina_eventi(per_finestra[chiave]):
            ts = event["timestamp_utc"]
            if ip not in ultimo_evento or (
                ts - ultimo_evento[ip]
            ).total_seconds() > gap_sec:
                # Prima vista o pausa di inattività: nuova sessione d'ingresso.
                insieme.clear()
                inizio_ingresso[ip] = None
            ultimo_evento[ip] = ts
            # L'IP è solo chiave di sessione; l'unica feature è il path.
            path = str(event["path"])
            if path in interni:
                insieme.add(path)
                if len(insieme) >= min_interni:
                    # Uscita dalla fase d'ingresso: la sequenza corrente finisce.
                    inizio_ingresso[ip] = None
            elif inizio_ingresso.get(ip) is None:
                # Un nuovo tratto di path non interni apre una nuova sequenza
                # d'ingresso, anche dopo un'uscita precedente nella sessione.
                inizio_ingresso[ip] = ts
        inizio = inizio_ingresso.get(ip)
        secondi = 0.0 if inizio is None else max(0.0, (fine - inizio).total_seconds())
        punteggi[chiave] = {
            "secondi_in_ingresso": arrotonda_score(secondi, config),
            "interni_distinti": len(insieme),
        }
    return punteggi


def _soglia_progressione(
    valori_val: dict[tuple[datetime, str], dict[str, Any]],
    config: dict[str, str],
) -> float:
    """Calibra il percentile su val, unico insieme usato per la soglia."""
    punteggi_val = [
        float(dati["secondi_in_ingresso"]) for dati in valori_val.values()
    ]
    if not punteggi_val:
        raise ValueError(
            "progressione: val senza finestre, impossibile calibrare la soglia"
        )
    return arrotonda_score(
        calibra_soglia(punteggi_val, float(config["PROGRESSIONE_VAL_PERCENTILE"])), config
    )


def rileva_progressione(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Allarma se la sessione non esce dalla fase d'ingresso entro la finestra.

    Il flusso normale visita subito abbastanza path interni; restare su soli
    ingressi per tutta la finestra indica un bot o uno scanner.
    """
    ingressi, normali = apprendi_flusso(train, config)
    interni = set(normali) - set(ingressi)
    # Nessun set iterato in output: solo appartenenza e len.
    valori_val = punteggi_progressione(val, interni, config)
    valori_test = punteggi_progressione(test, interni, config)
    soglia = _soglia_progressione(valori_val, config)
    min_interni = int(config["PROGRESSIONE_MIN_INTERIOR"])
    finestra_sec = int(config["WINDOW_SIZE_SEC"])

    allarmi: list[Allarme] = []
    for chiave in sorted(valori_test):
        fine, ip = chiave
        dati = valori_test[chiave]
        score = arrotonda_score(dati["secondi_in_ingresso"], config)
        if score <= soglia:
            continue
        allarmi.append(
            Allarme(
                tentativo="progressione",
                granularita="finestra",
                timestamp_utc=fine,
                ip=ip,
                request_id="",
                score=score,
                features={
                    "secondi_in_ingresso": score,
                    "interni_distinti": dati["interni_distinti"],
                },
                valori_normali={"soglia": soglia, "min_interni": min_interni},
                finestra_start=fine - timedelta(seconds=finestra_sec),
                finestra_end=fine,
            )
        )
    return allarmi
