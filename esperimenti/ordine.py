#!/usr/bin/env python3
"""Sequenza e progressione del flusso per il Tentativo C: ordine parziale appreso, non n-grammi.

Da train apprendiamo, per IP, i path distinti in ordine di prima comparsa.
Ne deriviamo i prerequisiti di ogni path e il suo rango mediano. In rilevamento
contiamo due sole deviazioni: un path i cui prerequisiti non sono mai comparsi,
e una prima visita che torna indietro nel rango. Nessuna whitelist di path e
nessuna sequenza letterale: inserire path nuovi o ripetere richieste non
cambia il conteggio.
"""
from __future__ import annotations

import statistics
from datetime import datetime, timedelta
from typing import Any

from esperimenti import c_flusso
from src.rilevatori_comuni import (
    Allarme,
    arrotonda_score,
    calibra_soglia,
    finestre_per_ip,
    ordina_eventi,
)
from src.tentativo_c_sequenze import apprendi_flusso


def apprendi_ordine(
    train: list[dict[str, Any]], config: dict[str, str]
) -> dict[str, Any]:
    """Apprende prerequisiti e rango mediano dei path dalle sessioni di train."""
    supporto = float(config["C_ORDER_SUPPORT"])

    # Sessione = eventi di un IP ordinati; il path è l'unica feature usata.
    # ip resta solo chiave di gruppo, mai feature del modello.
    sessioni: dict[str, list[dict[str, Any]]] = {}
    for event in ordina_eventi(train):
        sessioni.setdefault(str(event["ip"]), []).append(event)

    # Path distinti in ordine di prima comparsa, come nella slide 2.4.
    sequenze: list[list[str]] = []
    for ip in sorted(sessioni):
        visti: set[str] = set()
        sequenza: list[str] = []
        for event in sessioni[ip]:
            path = str(event["path"])
            if path not in visti:
                visti.add(path)
                sequenza.append(path)
        if sequenza:
            sequenze.append(sequenza)
    if not sequenze:
        raise ValueError("ordine: train senza eventi, impossibile apprendere l'ordine")

    indici: dict[str, list[int]] = {}
    presenze: dict[str, int] = {}
    # prima[b][a] = sessioni contenenti b in cui a compare prima di b.
    prima: dict[str, dict[str, int]] = {}
    for sequenza in sequenze:
        for indice, path in enumerate(sequenza):
            indici.setdefault(path, []).append(indice)
            presenze[path] = presenze.get(path, 0) + 1
            per_path = prima.setdefault(path, {})
            for precursore in sequenza[:indice]:
                per_path[precursore] = per_path.get(precursore, 0) + 1

    prereq: dict[str, tuple[str, ...]] = {}
    rango: dict[str, float] = {}
    for path in sorted(indici):
        soglia = supporto * presenze[path]
        # sorted: nessun set iterato in output, determinismo tra host diversi.
        prereq[path] = tuple(
            sorted(
                altro
                for altro, conteggio in prima.get(path, {}).items()
                if conteggio >= soglia
            )
        )
        # Mediana dell'indice di prima comparsa invece della media: un IP con
        # molte richieste non deve spostare il rango tipico del path.
        rango[path] = float(statistics.median(indici[path]))

    return {
        "prereq": prereq,
        "rango": rango,
        "path_noti": sorted(indici),
    }


def stato_sessione() -> dict[str, Any]:
    """Stato per IP: path già visti e rango massimo raggiunto finora."""
    return {"visti": set(), "ultimo_rango": 0.0}


def osserva(
    stato: dict[str, Any],
    path: str,
    modello: dict[str, Any],
    config: dict[str, str],
) -> dict[str, int]:
    """Aggiorna lo stato dell'IP con `path` e conta le deviazioni dell'evento.

    È un ordine parziale appreso, non un n-gramma: contiamo solo la mancanza
    dei prerequisiti e il ritorno indietro nel rango di prima comparsa.
    """
    visti: set[str] = stato["visti"]
    prereq = modello["prereq"].get(path, ())
    # Basta un prerequisito già visto: vietiamo che il path arrivi prima di
    # *ogni* precursore, non che manchi un precursore specifico.
    prereq_violazione = int(bool(prereq) and not any(p in visti for p in prereq))

    regressione = 0
    if path in modello["rango"]:
        rango = modello["rango"][path]
        # Solo prima visita: ripetere un path noto non è un'inversione d'ordine.
        if path not in visti and (
            stato["ultimo_rango"] - rango > float(config["C_ORDER_TOLERANCE"])
        ):
            regressione = 1
        # max: il rango massimo non può calare; la regressione è valutata prima
        # dell'aggiornamento, così la stessa inversione conta una sola volta.
        stato["ultimo_rango"] = max(stato["ultimo_rango"], rango)
        visti.add(path)
    else:
        # Path mai visto in train: non ci sono prerequisiti nè rango noti.
        # Non allarmiamo solo perchè è nuovo (coerente con C-flusso) e non
        # aggiorniamo lo stato con informazioni che non abbiamo appreso.
        pass
    return {"prereq_violazione": prereq_violazione, "regressione": regressione}


def _finestre_eventi(
    events: list[dict[str, Any]], config: dict[str, str]
) -> dict[tuple[datetime, str], datetime]:
    """Inizio di ogni (fine, IP); finestre_per_ip non emette finestre vuote."""
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    return {
        (fine, ip): fine - timedelta(seconds=finestra_sec)
        for fine, ip, _ in finestre_per_ip(events, finestra_sec)
    }


def _finestra_di(
    event: dict[str, Any],
    ip: str,
    inizi: dict[tuple[datetime, str], datetime],
) -> tuple[datetime, str]:
    """Finestra di appartenenza dell'evento: start < timestamp <= fine."""
    timestamp = event["timestamp_utc"]
    finestre_ip = [chiave for chiave in sorted(inizi) if chiave[1] == ip]
    candidate = [
        chiave for chiave in finestre_ip if inizi[chiave] < timestamp <= chiave[0]
    ]
    if not candidate:
        # Le finestre sono ancorate al primo evento dell'IP: quel timestamp
        # non cade in (start, fine] stretto. Lo attribuiamo alla prima finestra
        # invece di perderlo silenziosamente.
        candidate = [chiave for chiave in finestre_ip if timestamp <= chiave[0]]
    if not candidate:
        raise ValueError("ordine: evento fuori da ogni finestra")
    return candidate[0]


def _conteggi_violazioni(
    events: list[dict[str, Any]],
    modello: dict[str, Any],
    config: dict[str, str],
) -> dict[tuple[datetime, str], dict[str, int]]:
    """Conteggia prerequisiti violati e regressioni per (fine finestra, IP)."""
    inizi = _finestre_eventi(events, config)
    # Una finestra senza eventi non è emessa: resta fuori dal dizionario e
    # quindi non genera allarmi (conteggi zero).
    conteggi = {
        chiave: {"prereq_violazioni": 0, "regressioni": 0}
        for chiave in sorted(inizi)
    }
    stati: dict[str, dict[str, Any]] = {}

    for event in ordina_eventi(events):
        ip = str(event["ip"])
        # Lo stato non si azzera tra sessioni: senza session id l'IP è la
        # chiave di gruppo più fine disponibile, mai usata come feature.
        stato = stati.setdefault(ip, stato_sessione())
        deviazioni = osserva(stato, str(event["path"]), modello, config)
        if not deviazioni["prereq_violazione"] and not deviazioni["regressione"]:
            continue
        chiave = _finestra_di(event, ip, inizi)
        conteggi[chiave]["prereq_violazioni"] += deviazioni["prereq_violazione"]
        conteggi[chiave]["regressioni"] += deviazioni["regressione"]
    return conteggi


def _tassi_violazioni(
    events: list[dict[str, Any]],
    modello: dict[str, Any],
    config: dict[str, str],
) -> dict[tuple[datetime, str], dict[str, Any]]:
    """Tasso massimo v/n per (finestra, IP), con contatori cumulativi per IP.

    I conteggi assoluti premiavano le sessioni lunghe: normalizzando per il
    numero di richieste, una lunga sessione pulita resta sotto la soglia mentre
    pochi errori in poche richieste restano sopra.
    """
    inizi = _finestre_eventi(events, config)
    # n=0 finestre vuote: inizializziamo a zero, nessun allarme senza eventi.
    tassi: dict[tuple[datetime, str], dict[str, Any]] = {
        chiave: {"tasso_violazioni": 0.0, "violazioni": 0, "richieste": 0}
        for chiave in sorted(inizi)
    }
    stati: dict[str, dict[str, Any]] = {}
    contatori: dict[str, dict[str, int]] = {}

    for event in ordina_eventi(events):
        ip = str(event["ip"])
        stato = stati.setdefault(ip, stato_sessione())
        contatore = contatori.setdefault(ip, {"n": 0, "v": 0})
        deviazioni = osserva(stato, str(event["path"]), modello, config)
        contatore["n"] += 1
        contatore["v"] += (
            deviazioni["prereq_violazione"] + deviazioni["regressione"]
        )
        n = contatore["n"]
        if n < 1:
            # Tasso definito solo con almeno una richiesta: non dividiamo per zero.
            raise ValueError("ordine: richieste n<1, tasso non definito")
        chiave = _finestra_di(event, ip, inizi)
        # v dopo l'evento e n corrente: il massimo nella finestra è il picco
        # di deviazione, non la media che diluirebbe un attacco breve.
        tasso = arrotonda_score(contatore["v"] / n, config)
        if tasso > tassi[chiave]["tasso_violazioni"]:
            tassi[chiave] = {
                "tasso_violazioni": tasso,
                "violazioni": contatore["v"],
                "richieste": n,
            }
    return tassi


def _tassi_devianti(
    events: list[dict[str, Any]],
    ingressi: list[str],
    mediana: float,
    mad: float,
    config: dict[str, str],
) -> dict[tuple[datetime, str], float]:
    """Riusa il solo tasso di volume di c_flusso, tenendolo separato dall'ordine."""
    return {
        (fine, ip): float(
            c_flusso.score_finestra(
                eventi_finestra, ingressi, mediana, mad, config
            )["tasso_deviante"]
        )
        for fine, ip, eventi_finestra in finestre_per_ip(
            events, int(config["WINDOW_SIZE_SEC"])
        )
    }


def _rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
    con_tasso: bool,
) -> list[Allarme]:
    """Pipeline comune: apprende su train, calibra su val, allarma su test."""
    modello = apprendi_ordine(train, config)
    conteggi_val = _conteggi_violazioni(val, modello, config)
    conteggi_test = _conteggi_violazioni(test, modello, config)

    tassi_val: dict[tuple[datetime, str], float] = {}
    tassi_test: dict[tuple[datetime, str], float] = {}
    valori_normali: dict[str, Any] = {
        "supporto": float(config["C_ORDER_SUPPORT"]),
        "tolleranza": float(config["C_ORDER_TOLERANCE"]),
    }
    if con_tasso:
        # Mediana/MAD da train, come in c_flusso: il volume normale non è
        # contaminato da val o test. Il floor anti-MAD-zero è riusato tale quale.
        ingressi, _ = c_flusso.apprendi_flusso(train)
        mediana, mad = c_flusso.mediana_mad_conteggi(
            train, int(config["WINDOW_SIZE_SEC"])
        )
        tassi_val = _tassi_devianti(val, ingressi, mediana, mad, config)
        tassi_test = _tassi_devianti(test, ingressi, mediana, mad, config)
        valori_normali.update(
            {
                "mediana_conteggi": arrotonda_score(mediana, config),
                "mad_conteggi": arrotonda_score(mad, config),
                "mad_effettiva": arrotonda_score(
                    c_flusso.mad_effettiva(mad, config), config
                ),
                "k_mad": arrotonda_score(float(config["T0_MAD_K"]), config),
            }
        )

    punteggi_val = [
        float(conteggio["prereq_violazioni"] + conteggio["regressioni"])
        + tassi_val.get(chiave, 0.0)
        for chiave, conteggio in conteggi_val.items()
    ]
    if not punteggi_val:
        raise ValueError("ordine: val senza finestre, impossibile calibrare la soglia")
    # Percentile solo su val: test resta fatto di soli score di finestra.
    valori_normali["soglia"] = arrotonda_score(
        calibra_soglia(punteggi_val, float(config["TC_VAL_PERCENTILE"])), config
    )

    allarmi: list[Allarme] = []
    for chiave in sorted(conteggi_test):
        fine, ip = chiave
        conteggio = conteggi_test[chiave]
        valore = arrotonda_score(
            conteggio["prereq_violazioni"]
            + conteggio["regressioni"]
            + tassi_test.get(chiave, 0.0),
            config,
        )
        if valore <= valori_normali["soglia"]:
            continue
        features: dict[str, Any] = {
            "prereq_violazioni": conteggio["prereq_violazioni"],
            "regressioni": conteggio["regressioni"],
        }
        if con_tasso:
            features["tasso_deviante"] = tassi_test.get(chiave, 0.0)
        allarmi.append(
            Allarme(
                tentativo="C-ordine+tasso" if con_tasso else "C-ordine",
                granularita="finestra",
                timestamp_utc=fine,
                ip=ip,
                request_id="",
                score=valore,
                features=features,
                valori_normali=valori_normali,
                finestra_start=fine - timedelta(seconds=int(config["WINDOW_SIZE_SEC"])),
                finestra_end=fine,
            )
        )
    return allarmi


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Allarme per finestra/IP quando l'ordine parziale appreso è violato."""
    return _rileva(train, val, test, config, con_tasso=False)


def rileva_con_tasso(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Come `rileva`, ma somma anche il tasso deviante di volume di c_flusso."""
    return _rileva(train, val, test, config, con_tasso=True)


def _rileva_rate(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
    con_tasso: bool,
) -> list[Allarme]:
    """Pipeline comune delle varianti normalizzate: calibra su val, allarma su test."""
    modello = apprendi_ordine(train, config)
    valori_val = _tassi_violazioni(val, modello, config)
    valori_test = _tassi_violazioni(test, modello, config)

    tassi_val: dict[tuple[datetime, str], float] = {}
    tassi_test: dict[tuple[datetime, str], float] = {}
    valori_normali: dict[str, Any] = {
        "supporto": float(config["C_ORDER_SUPPORT"]),
        "tolleranza": float(config["C_ORDER_TOLERANCE"]),
    }
    if con_tasso:
        # Stessa stima di c_flusso: mediana/MAD da train, floor anti-zero riusato.
        ingressi, _ = c_flusso.apprendi_flusso(train)
        mediana, mad = c_flusso.mediana_mad_conteggi(
            train, int(config["WINDOW_SIZE_SEC"])
        )
        tassi_val = _tassi_devianti(val, ingressi, mediana, mad, config)
        tassi_test = _tassi_devianti(test, ingressi, mediana, mad, config)
        valori_normali.update(
            {
                "mediana_conteggi": arrotonda_score(mediana, config),
                "mad_conteggi": arrotonda_score(mad, config),
                "mad_effettiva": arrotonda_score(
                    c_flusso.mad_effettiva(mad, config), config
                ),
                "k_mad": arrotonda_score(float(config["T0_MAD_K"]), config),
            }
        )

    punteggi_val = [
        float(dati["tasso_violazioni"]) + tassi_val.get(chiave, 0.0)
        for chiave, dati in valori_val.items()
    ]
    if not punteggi_val:
        raise ValueError("ordine: val senza finestre, impossibile calibrare la soglia")
    # Percentile solo su val: test resta fatto di soli punteggi di finestra.
    valori_normali["soglia"] = arrotonda_score(
        calibra_soglia(punteggi_val, float(config["TC_VAL_PERCENTILE"])), config
    )

    allarmi: list[Allarme] = []
    for chiave in sorted(valori_test):
        fine, ip = chiave
        dati = valori_test[chiave]
        punteggio = arrotonda_score(
            float(dati["tasso_violazioni"]) + tassi_test.get(chiave, 0.0),
            config,
        )
        if punteggio <= valori_normali["soglia"]:
            continue
        features: dict[str, Any] = dict(dati)
        if con_tasso:
            features["tasso_deviante"] = tassi_test.get(chiave, 0.0)
        allarmi.append(
            Allarme(
                tentativo="C-ordine-rate+tasso" if con_tasso else "C-ordine-rate",
                granularita="finestra",
                timestamp_utc=fine,
                ip=ip,
                request_id="",
                score=punteggio,
                features=features,
                valori_normali=valori_normali,
                finestra_start=fine - timedelta(seconds=int(config["WINDOW_SIZE_SEC"])),
                finestra_end=fine,
            )
        )
    return allarmi


def rileva_rate(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Allarme su tasso violazioni/richiesta: separa attacchi brevi da sessioni lunghe."""
    return _rileva_rate(train, val, test, config, con_tasso=False)


def rileva_rate_con_tasso(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Come `rileva_rate`, ma somma anche il tasso deviante di volume di c_flusso."""
    return _rileva_rate(train, val, test, config, con_tasso=True)


def _punteggi_progressione(
    events: list[dict[str, Any]],
    interni: set[str],
    config: dict[str, str],
) -> dict[tuple[datetime, str], dict[str, Any]]:
    """Secondi trascorsi in fase d'ingresso per ogni (finestra, IP)."""
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    min_interni = int(config["C_ORDER_MIN_INTERIOR"])

    # Un solo passaggio sulle finestre: raggruppiamo gli eventi per
    # (fine, IP) una volta, senza indicare ogni evento in ogni finestra.
    per_finestra: dict[tuple[datetime, str], list[dict[str, Any]]] = {}
    inizi: dict[tuple[datetime, str], datetime] = {}
    for fine, ip, eventi_finestra in finestre_per_ip(events, finestra_sec):
        chiave = (fine, ip)
        per_finestra[chiave] = eventi_finestra
        inizi[chiave] = fine - timedelta(seconds=finestra_sec)
    if sum(len(e) for e in per_finestra.values()) != len(events):
        # Ogni evento deve appartenere a una sola finestra: nessuno scarto
        # silenzioso se finestre_per_ip cambiasse semantica.
        raise ValueError("ordine: eventi non assegnati a nessuna finestra")

    # finestre_per_ip non emette finestre vuote: restano fuori e non allarmano.
    punteggi: dict[tuple[datetime, str], dict[str, Any]] = {
        chiave: {"secondi_in_ingresso": 0.0, "interni_distinti": 0}
        for chiave in sorted(inizi)
    }
    primi: dict[str, datetime] = {}
    visti: dict[str, set[str]] = {}
    # Ordine esplicito per (fine, IP): le finestre di un IP sono cronologiche.
    for chiave in sorted(per_finestra):
        fine, ip = chiave
        insieme = visti.setdefault(ip, set())
        for event in ordina_eventi(per_finestra[chiave]):
            # L'IP è solo chiave di sessione; l'unica feature è il path.
            if ip not in primi:
                primi[ip] = event["timestamp_utc"]
            path = str(event["path"])
            if path in interni:
                insieme.add(path)
        if len(insieme) >= min_interni:
            # Uscita dalla fase d'ingresso: il tempo trascorso non è anomalo.
            punteggi[chiave] = {
                "secondi_in_ingresso": 0.0,
                "interni_distinti": len(insieme),
            }
            continue
        inizio = primi.get(ip)
        # inizio è None solo per finestre vuote: score zero esplicito.
        secondi = 0.0 if inizio is None else max(0.0, (fine - inizio).total_seconds())
        punteggi[chiave] = {
            "secondi_in_ingresso": arrotonda_score(secondi, config),
            "interni_distinti": len(insieme),
        }
    return punteggi


# Alias pubblico: l'ibrido riusa C-progressione senza duplicarne la logica.
def punteggi_progressione(
    events: list[dict[str, Any]],
    interni: set[str],
    config: dict[str, str],
) -> dict[tuple[datetime, str], dict[str, Any]]:
    """Secondi in ingresso per (finestra, IP), riusati dal rilevatore ibrido."""
    return _punteggi_progressione(events, interni, config)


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
    ingressi, normali = apprendi_flusso(train)
    interni = set(normali) - set(ingressi)
    # Nessun set iterato in output: solo appartenenza e len.
    valori_val = _punteggi_progressione(val, interni, config)
    valori_test = _punteggi_progressione(test, interni, config)

    punteggi_val = [
        float(dati["secondi_in_ingresso"]) for dati in valori_val.values()
    ]
    if not punteggi_val:
        raise ValueError("ordine: val senza finestre, impossibile calibrare la soglia")
    # Calibrazione solo su val; test resta fatto di soli punteggi di finestra.
    soglia = arrotonda_score(
        calibra_soglia(punteggi_val, float(config["TC_VAL_PERCENTILE"])), config
    )
    min_interni = int(config["C_ORDER_MIN_INTERIOR"])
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
                tentativo="C-progressione",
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
