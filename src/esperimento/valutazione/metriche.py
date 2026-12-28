"""Metriche D28 per singola run e aggregazione su più run."""
from __future__ import annotations

from typing import Any

from src.esperimento.rilevatori.comuni import Allarme, calibra_soglia

from .caricamento import (
    ContestoRun,
    _richieste_per_episodio,
    _ua_episodio,
)
from .dati import ORDINE_DIFFICOLTA, tipo_episodio
from .incidenti import (
    _allarme_e_attacco,
    _episodio_rilevato,
    _evento_e_attacco,
    raggruppa_incidenti,
)
from .intervalli import intervallo_binomiale, intervallo_poisson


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
                "tipo": tipo_episodio(episodio),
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


def _ic_da_flag(flag: list[bool], alpha: float) -> dict[str, float | None]:
    """IC esatto di Clopper-Pearson su una lista di esiti booleani."""
    if not flag:
        return {"inf": None, "sup": None}
    inf, sup = intervallo_binomiale(
        sum(1 for valore in flag if valore), len(flag), alpha
    )
    return {"inf": inf, "sup": sup}


def _riepilogo_episodi(
    episodi: list[dict[str, Any]], alpha: float
) -> dict[str, Any]:
    if not episodi:
        return {
            "recall_episodio": 0.0,
            "recall_episodio_ic_inf": None,
            "recall_episodio_ic_sup": None,
            "recall_tier": {},
            "recall_tier_ic": {},
            "recall_famiglia": {},
            "recall_famiglia_ic": {},
            "recall_categoria": {},
            "recall_categoria_ic": {},
            "ritardo_medio": 0.0,
            "ritardo_mediano": 0.0,
            "ritardo_p95": 0.0,
            "episodi_totali": 0,
            "episodi_rilevati": 0,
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
            ORDINE_DIFFICOLTA.index(nome)
            if nome in ORDINE_DIFFICOLTA
            else len(ORDINE_DIFFICOLTA),
            nome,
        ),
    )
    ic_episodio = intervallo_binomiale(len(rilevati), len(episodi), alpha)
    # Mediana e p95 usano la stessa interpolazione lineare di calibra_soglia
    # (come numpy.percentile): un'unica definizione di quantile, nessuna dipendenza.
    return {
        "recall_episodio": len(rilevati) / len(episodi),
        "recall_episodio_ic_inf": ic_episodio[0],
        "recall_episodio_ic_sup": ic_episodio[1],
        "recall_tier": {nome: sum(tier[nome]) / len(tier[nome]) for nome in ordine_tier},
        "recall_tier_ic": {
            nome: _ic_da_flag(tier[nome], alpha) for nome in ordine_tier
        },
        "recall_famiglia": {
            nome: sum(famiglia[nome]) / len(famiglia[nome]) for nome in sorted(famiglia)
        },
        "recall_famiglia_ic": {
            nome: _ic_da_flag(famiglia[nome], alpha) for nome in sorted(famiglia)
        },
        "recall_categoria": {
            nome: sum(categoria[nome]) / len(categoria[nome])
            for nome in sorted(categoria)
        },
        "recall_categoria_ic": {
            nome: _ic_da_flag(categoria[nome], alpha) for nome in sorted(categoria)
        },
        "ritardo_medio": sum(ritardi) / len(ritardi) if ritardi else 0.0,
        "ritardo_mediano": calibra_soglia(ritardi, 50.0) if ritardi else 0.0,
        "ritardo_p95": calibra_soglia(ritardi, 95.0) if ritardi else 0.0,
        "episodi_totali": len(episodi),
        "episodi_rilevati": len(rilevati),
        "episodi_non_rilevati": non_rilevati,
        "episodi_totali_tier": {nome: len(tier[nome]) for nome in ordine_tier},
        "episodi_mancati_tier": {
            nome: len(tier[nome]) - sum(tier[nome]) for nome in ordine_tier
        },
    }


def metriche_per_tipo(
    metriche: dict[str, Any], tipo: str, config: dict[str, str]
) -> dict[str, Any]:
    """Ricalcola solo il riepilogo episodi sul tipo dato, tenendo gli eventi sull'intera run.

    Incidenti, falsi incidenti e allarmi restano quelli dell'intera run di test, così
    nessuna richiesta d'attacco esce dal conteggio dei falsi.
    """
    episodi = [
        episodio
        for episodio in metriche.get("episodi_valutati", [])
        if episodio.get("tipo") == tipo
    ]
    alpha = float(config["BOOTSTRAP_ALPHA"])
    return {
        **metriche,
        **_riepilogo_episodi(episodi, alpha),
        "episodi_valutati": episodi,
    }


def aggrega_run(risultati_run: list[dict[str, Any]], config: dict[str, str]) -> dict[str, Any]:
    """Metriche aggregate su una o più run: ore e incidenti si sommano."""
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
    # Stesso livello di confidenza del bootstrap: nessun parametro nuovo in config.
    alpha = float(config["BOOTSTRAP_ALPHA"])
    riepilogo = _riepilogo_episodi(episodi, alpha)
    ic_falsi_incidenti = intervallo_poisson(incidenti_falsi, ore, alpha)
    ic_falsi_allarmi = intervallo_poisson(allarmi_falsi, ore, alpha)
    ic_precision_incidenti = (
        intervallo_binomiale(incidenti_veri, incidenti, alpha)
        if incidenti
        else (None, None)
    )
    return {
        "ore": ore,
        "allarmi": allarmi,
        "incidenti": incidenti,
        "incidenti_veri": incidenti_veri,
        "incidenti_falsi": incidenti_falsi,
        "allarmi_falsi": allarmi_falsi,
        "richieste_normali": normali,
        "falsi_incidenti_ora": incidenti_falsi / ore,
        "falsi_incidenti_ora_ic_inf": ic_falsi_incidenti[0],
        "falsi_incidenti_ora_ic_sup": ic_falsi_incidenti[1],
        "falsi_allarmi_ora": allarmi_falsi / ore,
        "falsi_allarmi_ora_ic_inf": ic_falsi_allarmi[0],
        "falsi_allarmi_ora_ic_sup": ic_falsi_allarmi[1],
        "precision_incidenti": (
            incidenti_veri / incidenti if incidenti else 1.0
        ),
        "precision_incidenti_ic_inf": ic_precision_incidenti[0],
        "precision_incidenti_ic_sup": ic_precision_incidenti[1],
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
