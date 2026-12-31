"""Scelta del punto operativo e curva recall–falsi incidenti/ora."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from src.esperimento.impostazioni import DEFAULTS
from src.esperimento.rilevatori.comuni import (
    Allarme,
    arrotonda_score,
    calibra_soglia,
    filtra_candidati,
    gruppi_per_componente,
)

from .caricamento import ContestoRun
from .incidenti import _chiave_allarme, raggruppa_incidenti
from .metriche import aggrega_run, valuta_run


class _Fenwick:
    """Albero di Fenwick per lo sweep delle soglie: posizioni attive e k-esimo attivo."""

    def __init__(self, n: int) -> None:
        self._n = n
        self._albero = [0] * (n + 1)

    def aggiungi(self, pos: int) -> None:
        i = pos + 1
        while i <= self._n:
            self._albero[i] += 1
            i += i & -i

    def prefisso(self, pos: int) -> int:
        """Numero di posizioni attive con indice minore di pos."""
        i = pos
        totale = 0
        while i > 0:
            totale += self._albero[i]
            i -= i & -i
        return totale

    def kth(self, k: int) -> int:
        """Posizione 0-based del k-esimo attivo (k >= 1)."""
        idx = 0
        passo = 1 << (self._n.bit_length() - 1)
        while passo:
            nxt = idx + passo
            if nxt <= self._n and self._albero[nxt] < k:
                idx = nxt
                k -= self._albero[nxt]
            passo >>= 1
        return idx


def _scegli_soglia(
    candidati_cal: list[Allarme],
    contesto_cal: ContestoRun,
    limite_falsi_ora: float,
    gap_sec: int,
) -> dict[str, Any]:
    """Sweep discendente su un solo gruppo di candidati entro il limite di falsi/ora."""
    # Un solo sweep discendente per score: per ogni soglia gli allarmi attivi sono
    # quelli con score > soglia. Un incidente è un componente connesso per IP tra
    # allarmi consecutivi con distanza <= gap_sec, quindi il numero di incidenti è
    # attivi - archi connessi. Inserendo un allarme si aggiornano solo gli archi
    # con i vicini attivi nella stessa IP. Il conteggio non è monotono nella soglia
    # (un ponte può fondere due gruppi), perciò si valutano tutte le soglie.
    ordine = sorted(
        range(len(candidati_cal)),
        key=lambda idx: (candidati_cal[idx].ip, _chiave_allarme(candidati_cal[idx]), idx),
    )
    tempi: list[datetime] = [candidati_cal[idx].timestamp_utc for idx in ordine]
    ip_per_pos = [candidati_cal[idx].ip for idx in ordine]
    pos_di = [0] * len(candidati_cal)
    limiti_ip: dict[str, tuple[int, int]] = {}
    for pos, idx in enumerate(ordine):
        pos_di[idx] = pos
        ip = ip_per_pos[pos]
        inizio = limiti_ip[ip][0] if ip in limiti_ip else pos
        limiti_ip[ip] = (inizio, pos + 1)

    per_score: dict[float, list[int]] = {}
    for idx, allarme in enumerate(candidati_cal):
        per_score.setdefault(float(allarme.score), []).append(pos_di[idx])

    albero = _Fenwick(len(ordine))
    attivi = 0
    archi = 0
    migliore: dict[str, Any] | None = None
    for soglia in sorted(per_score, reverse=True):
        falsi_ora = (attivi - archi) / contesto_cal.ore
        if falsi_ora <= limite_falsi_ora:
            migliore = {
                "tipo": "calibrato_su_cal",
                "soglia": float(soglia),
                "falsi_incidenti_ora_cal": falsi_ora,
                "allarmi_cal": attivi,
            }
        for pos in per_score[soglia]:
            ip = ip_per_pos[pos]
            lo, hi = limiti_ip[ip]
            prima_globali = albero.prefisso(pos)
            prima_ip = prima_globali - albero.prefisso(lo)
            dopo_ip = albero.prefisso(hi) - prima_globali
            pred = albero.kth(prima_globali) if prima_ip > 0 else None
            succ = albero.kth(prima_globali + 1) if dopo_ip > 0 else None
            vecchio_arco = (
                1
                if pred is not None
                and succ is not None
                and (tempi[succ] - tempi[pred]).total_seconds() <= gap_sec
                else 0
            )
            nuovi_archi = 0
            if pred is not None and (tempi[pos] - tempi[pred]).total_seconds() <= gap_sec:
                nuovi_archi += 1
            if succ is not None and (tempi[succ] - tempi[pos]).total_seconds() <= gap_sec:
                nuovi_archi += 1
            attivi += 1
            archi += nuovi_archi - vecchio_arco
            albero.aggiungi(pos)
    if migliore is not None:
        return migliore
    # La soglia massima produce zero allarmi, quindi lo sweep trova sempre un punto.
    raise ValueError(
        "scegli_punto_operativo: nessuna soglia sotto il limite di falsi incidenti/ora"
    )


def _stringi_soglie(
    gruppi: dict[str, list[Allarme]], soglie: dict[str, float]
) -> dict[str, float]:
    """Alza di un passo la soglia del componente con più allarmi attivi.

    Serve solo come garanzia deterministica se l'unione dei componenti supera il
    limite complessivo di falsi incidenti/ora: ogni passo esclude almeno un allarme,
    quindi termina.
    """
    scelto: tuple[tuple[int, str], str, float] | None = None
    for componente in sorted(gruppi):
        limite = soglie[componente]
        attivi = [a for a in gruppi[componente] if float(a.score) > limite]
        if not attivi:
            continue
        ordine = (-len(attivi), componente)
        if scelto is None or ordine < scelto[0]:
            scelto = (ordine, componente, min(float(a.score) for a in attivi))
    if scelto is None:
        raise ValueError(
            "scegli_punto_operativo: nessuna soglia sotto il limite di falsi incidenti/ora"
        )
    _, componente, prossima = scelto
    return {**soglie, componente: prossima}


def _soglia_senza_positivi(gruppo: list[Allarme], soglia: float) -> float:
    """Disabilita (soglia infinita) un componente senza punteggi positivi su cal.

    Con soli zeri `_scegli_soglia` adotterebbe 0 senza allarmi attivi su cal;
    qualunque punteggio positivo che comparisse in test supererebbe poi 0 e
    diventerebbe un falso incidente non calibrato.
    """
    if any(float(allarme.score) > 0 for allarme in gruppo):
        return float(soglia)
    return float("inf")


def scegli_punto_operativo(
    candidati_cal: list[Allarme],
    contesto_cal: ContestoRun,
    config: dict[str, str],
) -> dict[str, Any]:
    """Soglie più sensibili su cal che rispettano il limite di falsi incidenti/ora.

    Senza `componente` nei candidati (01_base/02_char_distribution) restituisce
    una soglia singola come prima. Con componenti (03_hybrid) ripartisce il
    limite in parti uguali tra i componenti e verifica che l'unione rispetti il
    limite complessivo. Un componente senza punteggi positivi su cal resta
    disabilitato (soglia `inf`) invece di adottare 0.
    """
    if not candidati_cal:
        raise ValueError("scegli_punto_operativo: cal senza candidati")
    limite = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    gap_sec = int(config["INCIDENT_GAP_SEC"])
    gruppi = gruppi_per_componente(candidati_cal)
    if not gruppi:
        scelto = _scegli_soglia(candidati_cal, contesto_cal, limite, gap_sec)
        soglia = _soglia_senza_positivi(candidati_cal, scelto["soglia"])
        if soglia == float("inf"):
            return {
                **scelto,
                "soglia": soglia,
                "falsi_incidenti_ora_cal": 0.0,
                "allarmi_cal": 0,
            }
        return scelto

    limite_componente = limite / len(gruppi)
    soglie = {
        componente: _soglia_senza_positivi(
            gruppi[componente],
            _scegli_soglia(
                gruppi[componente], contesto_cal, limite_componente, gap_sec
            )["soglia"],
        )
        for componente in sorted(gruppi)
    }
    attivi = filtra_candidati(candidati_cal, soglie)
    falsi_ora = len(raggruppa_incidenti(attivi, gap_sec)) / contesto_cal.ore
    while falsi_ora > limite:
        soglie = _stringi_soglie(gruppi, soglie)
        attivi = filtra_candidati(candidati_cal, soglie)
        falsi_ora = len(raggruppa_incidenti(attivi, gap_sec)) / contesto_cal.ore
    return {
        "tipo": "calibrato_su_cal",
        "soglie": {c: soglie[c] for c in sorted(soglie)},
        "falsi_incidenti_ora_cal": falsi_ora,
        "allarmi_cal": len(attivi),
    }


def punto_operativo_regola_fissa(
    allarmi_cal: list[Allarme],
    contesto_cal: ContestoRun,
    config: dict[str, str],
    motivo: str,
) -> dict[str, Any]:
    """Punto operativo non regolabile (es. 01_base): dichiara la regola e misura i falsi/ora."""
    gap_sec = int(config["INCIDENT_GAP_SEC"])
    incidenti = raggruppa_incidenti(allarmi_cal, gap_sec)
    falsi_ora = len(incidenti) / contesto_cal.ore
    return {
        "tipo": "regola_fissa",
        "motivo": motivo,
        "soglia": float(config["BASE_MAD_K"]),
        "falsi_incidenti_ora_cal": falsi_ora,
        "allarmi_cal": len(allarmi_cal),
    }


def _valori_percentili(config: dict[str, str]) -> list[float]:
    """Griglia percentili della curva da configurazione o default neutro."""
    grezzo = config.get("CURVA_VAL_PERCENTILE", DEFAULTS["CURVA_VAL_PERCENTILE"])
    valori = [float(voce.strip()) for voce in grezzo.split(",") if voce.strip()]
    if not valori:
        raise ValueError("valutazione: griglia percentili curva vuota")
    return sorted(set(valori))


def calcola_curva(
    candidati_cal: list[Allarme],
    candidati_test_per_run: list[list[Allarme]],
    contesti_test: list[ContestoRun],
    config: dict[str, str],
) -> list[dict[str, Any]]:
    """Curva recall–falsi incidenti/ora per tier a soglie calibrate su cal."""
    if len(candidati_test_per_run) != len(contesti_test):
        raise ValueError("calcola_curva: candidati e contesti test disallineati")
    gruppi_cal = gruppi_per_componente(candidati_cal)
    punteggi_cal = [float(allarme.score) for allarme in candidati_cal]
    punti: list[dict[str, Any]] = []
    for percentile in _valori_percentili(config):
        if gruppi_cal:
            soglie = {
                componente: arrotonda_score(
                    calibra_soglia(
                        [float(a.score) for a in gruppo], percentile
                    ),
                    config,
                )
                for componente, gruppo in sorted(gruppi_cal.items())
            }
            risultati_run = [
                valuta_run(filtra_candidati(candidati, soglie), contesto, config)
                for candidati, contesto in zip(candidati_test_per_run, contesti_test)
            ]
            voce: dict[str, Any] = {"percentile": percentile, "soglie": soglie}
        else:
            soglia = arrotonda_score(calibra_soglia(punteggi_cal, percentile), config)
            risultati_run = [
                valuta_run(filtra_candidati(candidati, soglia), contesto, config)
                for candidati, contesto in zip(candidati_test_per_run, contesti_test)
            ]
            voce = {"percentile": percentile, "soglia": soglia}
        metriche = aggrega_run(risultati_run, config)
        punti.append(
            {
                **voce,
                "falsi_incidenti_ora": metriche["falsi_incidenti_ora"],
                "recall_tier": metriche["recall_tier"],
            }
        )
    return punti
