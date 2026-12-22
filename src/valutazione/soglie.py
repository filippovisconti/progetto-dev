"""Scelta del punto operativo e curva recall–falsi incidenti/ora."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

from src.rilevatori_comuni import Allarme, arrotonda_score, calibra_soglia

from .caricamento import ContestoRun
from .incidenti import raggruppa_incidenti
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
    soglie = sorted({float(allarme.score) for allarme in candidati_val})
    for soglia in soglie:
        allarmi = [a for a in candidati_val if a.score > soglia]
        incidenti = raggruppa_incidenti(allarmi, gap_sec)
        falsi_ora = len(incidenti) / contesto_val.ore
        if falsi_ora <= budget:
            return {
                "tipo": "calibrato_su_val",
                "soglia": float(soglia),
                "falsi_incidenti_ora_val": falsi_ora,
                "allarmi_val": len(allarmi),
                "budget": budget,
            }
    # La soglia massima produce zero allarmi, quindi il ciclo trova sempre un punto.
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
    """Griglia percentili già prevista da config.env: nessun numero cablato."""
    chiave = "SWEEP_TB_VAL_PERCENTILE"
    if chiave not in config:
        raise KeyError(f"valutazione: chiave di configurazione mancante: {chiave}")
    valori = [float(voce.strip()) for voce in config[chiave].split(",") if voce.strip()]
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
