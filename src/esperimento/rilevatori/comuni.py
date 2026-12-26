#!/usr/bin/env python3
"""Helper condivisi dai rilevatori e componenti di rilevamento."""
from __future__ import annotations

import bisect
import math
import statistics
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from src.esperimento.dataset import build_windows


@dataclass
class Allarme:
    """Formato unico di allarme, così `valutazione.py` aggrega i rilevatori senza rami."""

    tentativo: str
    granularita: str  # "richiesta" o "finestra"
    timestamp_utc: datetime
    ip: str
    request_id: str  # vuoto per allarmi a finestra: non hanno una singola richiesta
    score: float  # già arrotondato a SCORE_DECIMAL_PLACES
    features: dict[str, Any]
    valori_normali: dict[str, Any]
    # Solo per allarmi a finestra: estremi usati per il matching per sovrapposizione.
    finestra_start: datetime | None = None
    finestra_end: datetime | None = None


def calibra_soglia(scores_val: list[float], percentile: float) -> float:
    """Calcola la soglia SOLO sui punteggi di val: test resta fatto solo di score.

    Interpolazione lineare come `numpy.percentile`, senza dipendenze esterne.
    """
    if not scores_val:
        raise ValueError("calibra_soglia: serve almeno un punteggio di validazione")
    ordinati = sorted(scores_val)
    if len(ordinati) == 1:
        return float(ordinati[0])
    posizione = (len(ordinati) - 1) * (percentile / 100.0)
    basso = math.floor(posizione)
    alto = math.ceil(posizione)
    if basso == alto:
        return float(ordinati[basso])
    return float(
        ordinati[basso]
        + (ordinati[alto] - ordinati[basso]) * (posizione - basso)
    )


def arrotonda_score(score: float, config: dict[str, str]) -> float:
    """Arrotonda score e soglie con la stessa precisione: confronti coerenti."""
    return round(float(score), int(config["SCORE_DECIMAL_PLACES"]))


def p_value_empirico(score: float, campione_ordinato: list[float]) -> float:
    """p-value empirico unilaterale destro su val, con +1 di smoothing.

    `p = (1 + #{val >= score}) / (N + 1)`: valori piccoli = anomalia; il +1
    evita p=0 e rende il confronto con alpha sempre definito. Il campione deve
    essere già ordinato per usare la ricerca binaria.
    """
    if not campione_ordinato:
        raise ValueError("p_value_empirico: campione di validazione vuoto")
    n = len(campione_ordinato)
    sopra = n - bisect.bisect_left(campione_ordinato, score)
    return (1 + sopra) / (n + 1)


def ordina_eventi(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ordina esplicitamente per (timestamp_utc, request_id): determinismo tra host."""
    return sorted(
        events, key=lambda event: (event["timestamp_utc"], event["request_id"])
    )


def parametri_evento(event: dict[str, Any]) -> list[tuple[str, str]]:
    """Coppie chiave-valore di query e body; `ip`/`user_agent` non sono feature."""
    coppie = list(event.get("query_pairs", [])) + list(event.get("body_pairs", []))
    return [(str(chiave), str(valore)) for chiave, valore in coppie]


def finestre_per_ip(
    events: list[dict[str, Any]], window_size_sec: int
) -> list[tuple[datetime, str, list[dict[str, Any]]]]:
    """Raggruppa per (fine finestra, IP) in ordine deterministico."""
    gruppi: dict[tuple[datetime, str], list[dict[str, Any]]] = {}
    for window in build_windows(ordina_eventi(events), window_size_sec):
        for event in window.events:
            gruppi.setdefault((window.end, str(event["ip"])), []).append(event)
    return [
        (fine, ip, gruppi[(fine, ip)])
        for fine, ip in sorted(gruppi)
    ]


def tasso_deviante(
    conteggio: int, storia: list[int], config: dict[str, str]
) -> float:
    """Scarto unilaterale del conteggio dalla sola storia precedente dell'IP.

    Mediana/MAD della storia (non media/deviazione standard) perché pochi
    picchi passati non devono spostare la baseline. Floor di scala
    sqrt(max(mediana, 1)): la varianza di un conteggio Poisson cresce con la
    media ed evita zeri di MAD su conteggi costanti. Storia vuota = warm-up
    (prima finestra dell'IP): valore 0, nessun allarme.

    È la modified z-score classica `0.6745 * scarto / scala` (il fattore
    riporta la MAD alla deviazione standard normale; 3.5 è solo il riferimento
    classico, qui la soglia operativa è il percentile di validazione).
    """
    if not storia:
        return 0.0
    mediana = float(statistics.median(storia))
    mad = float(statistics.median([abs(conto - mediana) for conto in storia]))
    scala = max(mad, math.sqrt(max(mediana, 1.0)))
    scarto = max(0.0, float(conteggio) - mediana)
    return arrotonda_score(0.6745 * scarto / scala, config)


def gruppi_per_componente(candidati: list[Allarme]) -> dict[str, list[Allarme]]:
    """Raggruppa i candidati per `componente`; vuoto per rilevatori senza componenti."""
    componenti = [allarme.features.get("componente") for allarme in candidati]
    if not any(isinstance(voce, str) and voce for voce in componenti):
        return {}
    if not all(isinstance(voce, str) and voce for voce in componenti):
        raise ValueError("gruppi_per_componente: candidati con e senza componente")
    gruppi: dict[str, list[Allarme]] = {}
    for allarme, componente in zip(candidati, componenti):
        gruppi.setdefault(str(componente), []).append(allarme)
    return gruppi


def filtra_candidati(
    candidati: list[Allarme], soglia: float | dict[str, float]
) -> list[Allarme]:
    """Applica una soglia singola o per componente (`score > soglia`).

    Con soglie per componente, progressione, rate ed enumerazione nella stessa
    finestra/IP vengono uniti in un solo allarme (D28): vince il componente col
    margine maggiore sopra la propria soglia, perché le scale dei punteggi
    differiscono.
    """
    per_componente = isinstance(soglia, dict)
    filtrati: list[Allarme] = []
    for allarme in candidati:
        if per_componente:
            componente = allarme.features.get("componente")
            if not isinstance(componente, str) or componente not in soglia:
                raise ValueError(
                    f"filtra_candidati: componente mancante o sconosciuto {componente!r}"
                )
            limite = float(soglia[componente])
        else:
            limite = float(soglia)
        if allarme.score <= limite:
            continue
        normali = {**allarme.valori_normali, "soglia": limite}
        if per_componente:
            ordinate = {c: float(soglia[c]) for c in sorted(soglia)}
            normali.update({f"soglia_{c}": valore for c, valore in ordinate.items()})
        filtrati.append(replace(allarme, valori_normali=normali))
    if not per_componente:
        return filtrati
    return _unisci_allarmi_finestra(filtrati)


def _dominanza(allarme: Allarme) -> tuple[float, str]:
    soglia = float(allarme.valori_normali.get("soglia", 0.0))
    return (allarme.score - soglia, str(allarme.features.get("componente", "")))


def _unisci_allarmi_finestra(allarmi: list[Allarme]) -> list[Allarme]:
    """Un solo allarme per (finestra, IP), mantenendo l'ordine di arrivo."""
    risultato: list[Allarme] = []
    posizioni: dict[tuple[datetime, str], int] = {}
    for allarme in allarmi:
        if allarme.granularita != "finestra":
            risultato.append(allarme)
            continue
        chiave = (allarme.timestamp_utc, allarme.ip)
        if chiave not in posizioni:
            posizioni[chiave] = len(risultato)
            risultato.append(allarme)
            continue
        indice = posizioni[chiave]
        if _dominanza(allarme) > _dominanza(risultato[indice]):
            risultato[indice] = allarme
    return risultato
