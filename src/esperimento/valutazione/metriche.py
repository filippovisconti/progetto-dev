"""Metriche D28 per singola run e aggregazione polata su più run."""
from __future__ import annotations

from typing import Any

from src.esperimento.rilevatori.comuni import Allarme

from .caricamento import (
    ContestoRun,
    _richieste_per_episodio,
    _ua_episodio,
)
from .dati import ORDINE_DIFFICOLTA
from .incidenti import (
    _allarme_e_attacco,
    _episodio_rilevato,
    _evento_e_attacco,
    raggruppa_incidenti,
)


def valuta_run(
    allarmi: list[Allarme], contesto: ContestoRun, config: dict[str, str]
) -> dict[str, Any]:
    """Metriche D28 di una singola run: incidenti, recall per episodio, ritardo."""
    gap_sec = int(config["INCIDENT_GAP_SEC"])
    richieste_per_ep = _richieste_per_episodio(contesto.richieste)
    episodi_valutati: list[dict[str, Any]] = []
    for episodio in contesto.episodi:
        id_episodio = str(episodio["id_episodio"])
        rilevato, ritardo = _episodio_rilevato(
            allarmi, episodio, richieste_per_ep.get(id_episodio)
        )
        episodi_valutati.append(
            {
                "run": contesto.run,
                "id_episodio": id_episodio,
                "difficolta": str(episodio.get("difficolta", "")),
                "famiglia": str(episodio.get("famiglia", "")),
                "categoria_owasp": str(episodio.get("categoria_owasp", "")),
                "rilevato": rilevato,
                "ritardo": ritardo,
            }
        )

    gruppi = raggruppa_incidenti(allarmi, gap_sec)
    incidenti_veri = sum(
        1
        for gruppo in gruppi
        if any(_allarme_e_attacco(a, contesto.episodi, richieste_per_ep) for a in gruppo)
    )
    falsi_allarmi = sum(
        1
        for allarme in allarmi
        if not _allarme_e_attacco(allarme, contesto.episodi, richieste_per_ep)
    )

    ua_episodi = {_ua_episodio(contesto.run, ep) for ep in contesto.episodi}
    chiavi_registro = {
        (richiesta.timestamp_utc, richiesta.ip, richiesta.path)
        for richiesta in contesto.richieste
    }
    richieste_attacco_log = sum(
        1
        for evento in contesto.eventi
        if _evento_e_attacco(evento, ua_episodi, chiavi_registro)
    )
    richieste_normali = max(0, len(contesto.eventi) - richieste_attacco_log)

    return {
        "run": contesto.run,
        "ore": contesto.ore,
        "allarmi": len(allarmi),
        "incidenti": len(gruppi),
        "incidenti_veri": incidenti_veri,
        "incidenti_falsi": len(gruppi) - incidenti_veri,
        "allarmi_falsi": falsi_allarmi,
        "richieste_normali": richieste_normali,
        "episodi_valutati": episodi_valutati,
    }


def _riepilogo_episodi(episodi: list[dict[str, Any]]) -> dict[str, Any]:
    if not episodi:
        return {
            "recall_episodio": 0.0,
            "recall_tier": {},
            "recall_famiglia": {},
            "recall_categoria": {},
            "ritardo_medio": 0.0,
            "episodi_totali": 0,
            "episodi_non_rilevati": 0,
            "episodi_totali_tier": {},
            "episodi_mancati_tier": {},
        }
    rilevati = [episodio for episodio in episodi if episodio["rilevato"]]
    ritardi = [float(episodio["ritardo"]) for episodio in rilevati]
    non_rilevati = len(episodi) - len(rilevati)
    tier: dict[str, list[bool]] = {}
    famiglia: dict[str, list[bool]] = {}
    categoria: dict[str, list[bool]] = {}
    for episodio in episodi:
        tier.setdefault(episodio["difficolta"], []).append(bool(episodio["rilevato"]))
        famiglia.setdefault(episodio["famiglia"], []).append(bool(episodio["rilevato"]))
        categoria.setdefault(episodio["categoria_owasp"], []).append(
            bool(episodio["rilevato"])
        )
    ordine_tier = sorted(
        tier,
        key=lambda nome: (
            ORDINE_DIFFICOLTA.index(nome) if nome in ORDINE_DIFFICOLTA else len(ORDINE_DIFFICOLTA),
            nome,
        ),
    )
    return {
        "recall_episodio": len(rilevati) / len(episodi),
        "recall_tier": {nome: sum(tier[nome]) / len(tier[nome]) for nome in ordine_tier},
        "recall_famiglia": {
            nome: sum(famiglia[nome]) / len(famiglia[nome]) for nome in sorted(famiglia)
        },
        "recall_categoria": {
            nome: sum(categoria[nome]) / len(categoria[nome])
            for nome in sorted(categoria)
        },
        "ritardo_medio": sum(ritardi) / len(ritardi) if ritardi else 0.0,
        "episodi_totali": len(episodi),
        "episodi_non_rilevati": non_rilevati,
        "episodi_totali_tier": {nome: len(tier[nome]) for nome in ordine_tier},
        "episodi_mancati_tier": {
            nome: len(tier[nome]) - sum(tier[nome]) for nome in ordine_tier
        },
    }


def aggrega_run(risultati_run: list[dict[str, Any]], config: dict[str, str]) -> dict[str, Any]:
    """Metriche polate su più run (es. test1..3): ore e incidenti si sommano."""
    if not risultati_run:
        raise ValueError("aggrega_run: nessuna run da aggregare")
    ore = sum(float(riga["ore"]) for riga in risultati_run)
    if ore <= 0:
        raise ValueError("aggrega_run: ore normali non positive")
    allarmi = sum(int(riga["allarmi"]) for riga in risultati_run)
    incidenti = sum(int(riga["incidenti"]) for riga in risultati_run)
    incidenti_veri = sum(int(riga["incidenti_veri"]) for riga in risultati_run)
    incidenti_falsi = sum(int(riga["incidenti_falsi"]) for riga in risultati_run)
    allarmi_falsi = sum(int(riga["allarmi_falsi"]) for riga in risultati_run)
    normali = sum(int(riga["richieste_normali"]) for riga in risultati_run)
    episodi = [
        episodio
        for riga in risultati_run
        for episodio in riga["episodi_valutati"]
    ]
    episodi.sort(key=lambda episodio: (episodio["run"], episodio["id_episodio"]))
    riepilogo = _riepilogo_episodi(episodi)
    return {
        "ore": ore,
        "allarmi": allarmi,
        "incidenti": incidenti,
        "incidenti_veri": incidenti_veri,
        "incidenti_falsi": incidenti_falsi,
        "allarmi_falsi": allarmi_falsi,
        "richieste_normali": normali,
        "falsi_incidenti_ora": incidenti_falsi / ore,
        "falsi_allarmi_ora": allarmi_falsi / ore,
        "precision_incidenti": (
            incidenti_veri / incidenti if incidenti else 1.0
        ),
        "falsi_allarmi_per_1000_richieste_normali": (
            allarmi_falsi / normali * 1000.0 if normali else 0.0
        ),
        "precision_allarmi": (
            (allarmi - allarmi_falsi) / allarmi if allarmi else 1.0
        ),
        # Intervallo medio di traffico normale tra falsi incidenti (None se assenti).
        "minuti_per_falso_incidente": (
            ore * 60.0 / incidenti_falsi if incidenti_falsi else None
        ),
        "episodi_valutati": episodi,
        **riepilogo,
    }
