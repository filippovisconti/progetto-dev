"""Scelta del punto operativo e curva recall–falsi incidenti/ora."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Any

from src.esperimento.impostazioni import DEFAULTS
from src.esperimento.rilevatori.comuni import Allarme, arrotonda_score, calibra_soglia

from .caricamento import ContestoRun
from .incidenti import _chiave_allarme, raggruppa_incidenti
from .metriche import aggrega_run, valuta_run


def filtra_candidati(candidati: list[Allarme], soglia: float) -> list[Allarme]:
    """Applica una soglia (score > soglia) a candidati già calcolati."""
    return [
        replace(
            allarme,
            valori_normali={**allarme.valori_normali, "soglia": soglia},
        )
        for allarme in candidati
        if allarme.score > soglia
    ]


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


def scegli_punto_operativo(
    candidati_val: list[Allarme],
    contesto_val: ContestoRun,
    config: dict[str, str],
) -> dict[str, Any]:
    """Soglia più sensibile su val normale che rispetta il budget di falsi incidenti/ora."""
    if not candidati_val:
        raise ValueError("scegli_punto_operativo: val senza candidati")
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    gap_sec = int(config["INCIDENT_GAP_SEC"])

    # Un solo sweep discendente per score: per ogni soglia gli allarmi attivi sono
    # quelli con score > soglia. Un incidente è un componente connesso per IP tra
    # allarmi consecutivi con distanza <= gap_sec, quindi il numero di incidenti è
    # attivi - archi connessi. Inserendo un allarme si aggiornano solo gli archi
    # con i vicini attivi nella stessa IP. Il conteggio non è monotono nella soglia
    # (un ponte può fondere due gruppi), perciò si valutano tutte le soglie.
    ordine = sorted(
        range(len(candidati_val)),
        key=lambda idx: (candidati_val[idx].ip, _chiave_allarme(candidati_val[idx]), idx),
    )
    tempi: list[datetime] = [candidati_val[idx].timestamp_utc for idx in ordine]
    ip_per_pos = [candidati_val[idx].ip for idx in ordine]
    pos_di = [0] * len(candidati_val)
    limiti_ip: dict[str, tuple[int, int]] = {}
    for pos, idx in enumerate(ordine):
        pos_di[idx] = pos
        ip = ip_per_pos[pos]
        inizio = limiti_ip[ip][0] if ip in limiti_ip else pos
        limiti_ip[ip] = (inizio, pos + 1)

    per_score: dict[float, list[int]] = {}
    for idx, allarme in enumerate(candidati_val):
        per_score.setdefault(float(allarme.score), []).append(pos_di[idx])

    albero = _Fenwick(len(ordine))
    attivi = 0
    archi = 0
    migliore: dict[str, Any] | None = None
    for soglia in sorted(per_score, reverse=True):
        falsi_ora = (attivi - archi) / contesto_val.ore
        if falsi_ora <= budget:
            migliore = {
                "tipo": "calibrato_su_val",
                "soglia": float(soglia),
                "falsi_incidenti_ora_val": falsi_ora,
                "allarmi_val": attivi,
                "budget": budget,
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
    raise ValueError("scegli_punto_operativo: nessuna soglia entro budget")


def punto_operativo_regola_fissa(
    allarmi_val: list[Allarme],
    contesto_val: ContestoRun,
    config: dict[str, str],
    motivo: str,
) -> dict[str, Any]:
    """Punto operativo non regolabile (es. T0): dichiara la regola e misura il budget."""
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    gap_sec = int(config["INCIDENT_GAP_SEC"])
    incidenti = raggruppa_incidenti(allarmi_val, gap_sec)
    falsi_ora = len(incidenti) / contesto_val.ore
    return {
        "tipo": "regola_fissa",
        "motivo": motivo,
        "soglia": float(config["T0_MAD_K"]),
        "falsi_incidenti_ora_val": falsi_ora,
        "allarmi_val": len(allarmi_val),
        "budget": budget,
    }


def _valori_percentili(config: dict[str, str]) -> list[float]:
    """Griglia percentili della curva da configurazione o default neutro."""
    grezzo = config.get("CURVA_VAL_PERCENTILE", DEFAULTS["CURVA_VAL_PERCENTILE"])
    valori = [float(voce.strip()) for voce in grezzo.split(",") if voce.strip()]
    if not valori:
        raise ValueError("valutazione: griglia percentili curva vuota")
    return sorted(set(valori))


def calcola_curva(
    candidati_val: list[Allarme],
    candidati_test_per_run: list[list[Allarme]],
    contesti_test: list[ContestoRun],
    config: dict[str, str],
) -> list[dict[str, Any]]:
    """Curva recall–falsi incidenti/ora per tier a soglie calibrate su val."""
    if len(candidati_test_per_run) != len(contesti_test):
        raise ValueError("calcola_curva: candidati e contesti test disallineati")
    punteggi_val = [float(allarme.score) for allarme in candidati_val]
    punti: list[dict[str, Any]] = []
    for percentile in _valori_percentili(config):
        soglia = arrotonda_score(calibra_soglia(punteggi_val, percentile), config)
        risultati_run = [
            valuta_run(filtra_candidati(candidati, soglia), contesto, config)
            for candidati, contesto in zip(candidati_test_per_run, contesti_test)
        ]
        metriche = aggrega_run(risultati_run, config)
        punti.append(
            {
                "percentile": percentile,
                "soglia": soglia,
                "falsi_incidenti_ora": metriche["falsi_incidenti_ora"],
                "recall_tier": metriche["recall_tier"],
            }
        )
    return punti
