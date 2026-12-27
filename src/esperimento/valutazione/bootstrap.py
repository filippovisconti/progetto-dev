"""Bootstrap appaiato sugli episodi e verifica dei criteri D28."""
from __future__ import annotations

import random
from typing import Any

from src.esperimento.rilevatori.comuni import calibra_soglia

from .dati import ORDINE_DIFFICOLTA


def _chiave_cluster(episodio: dict[str, Any]) -> str:
    """La run è il cluster: le varianti al suo interno sono correlate."""
    run = str(episodio.get("run", ""))
    if not run:
        raise ValueError("bootstrap_appaiato: episodio senza run")
    return run


def _raggruppa_cluster(
    episodi: list[dict[str, Any]],
) -> list[list[dict[str, Any]]]:
    """Gruppi ordinati in modo deterministico, uno per run."""
    gruppi: dict[str, list[dict[str, Any]]] = {}
    ordinati = sorted(
        episodi,
        key=lambda ep: (str(ep.get("run", "")), str(ep.get("id_episodio", ""))),
    )
    for episodio in ordinati:
        gruppi.setdefault(_chiave_cluster(episodio), []).append(episodio)
    return [gruppi[chiave] for chiave in sorted(gruppi)]


def bootstrap_appaiato(
    episodi: list[dict[str, Any]],
    config: dict[str, str],
    modalita: str,
) -> dict[str, Any]:
    """Bootstrap appaiato a cluster per run sugli episodi per hard o macro (seed e B da config.env).

    Dalla Fase 1 le varianti sono indipendenti tra run, quindi il cluster è la
    run: gli episodi della stessa run condividono traffico e condizioni e vengono
    ricampionati insieme. Con meno di due run il bootstrap non stima incertezza.
    """
    if modalita not in ("hard", "macro"):
        raise ValueError(f"bootstrap_appaiato: modalita non valida {modalita!r}")
    if not episodi:
        raise ValueError("bootstrap_appaiato: nessun episodio")
    if modalita == "hard":
        unita = [episodio for episodio in episodi if episodio["difficolta"] == "difficile"]
    else:
        unita = [episodio for episodio in episodi if episodio["difficolta"] in ORDINE_DIFFICOLTA]
    if not unita:
        raise ValueError(f"bootstrap_appaiato: nessun episodio per {modalita}")
    cluster = _raggruppa_cluster(unita)
    if len(cluster) < 2:
        raise ValueError(
            "bootstrap_appaiato: servono almeno 2 run per stimare l'incertezza"
        )

    def statistica(campione: list[dict[str, Any]]) -> float:
        def recall(nome: str, filtro: list[dict[str, Any]]) -> float:
            if not filtro:
                return 0.0
            return sum(1.0 for ep in filtro if ep[nome]) / len(filtro)

        if modalita == "hard":
            hybrid = recall("03_hybrid", campione)
            baseline = max(
                recall("01_base", campione),
                recall("02_char_distribution", campione),
            )
            return hybrid - baseline
        # Macro: media delle recall per difficoltà; unica definizione usata anche
        # nel criterio, così test e bootstrap misurano la stessa cosa.
        tier_presenti = [
            nome
            for nome in ORDINE_DIFFICOLTA
            if any(ep["difficolta"] == nome for ep in campione)
        ]

        def macro(nome: str) -> float:
            valori = [
                recall(nome, [ep for ep in campione if ep["difficolta"] == nome_tier])
                for nome_tier in tier_presenti
            ]
            return sum(valori) / len(valori) if valori else 0.0

        return macro("03_hybrid") - max(
            macro("01_base"), macro("02_char_distribution")
        )

    seed = int(config["SEED_BOOTSTRAP"])
    resamples = int(config["BOOTSTRAP_RESAMPLES"])
    alpha = float(config["BOOTSTRAP_ALPHA"])
    if resamples <= 0:
        raise ValueError("bootstrap_appaiato: BOOTSTRAP_RESAMPLES non positivo")
    rng = random.Random(seed)
    delta_osservato = statistica(unita)
    deltas: list[float] = []
    n_cluster = len(cluster)
    for _ in range(resamples):
        campione: list[dict[str, Any]] = []
        for _ in range(n_cluster):
            campione.extend(cluster[rng.randrange(n_cluster)])
        deltas.append(statistica(campione))
    deltas_ordinati = sorted(deltas)
    ic_inf = calibra_soglia(deltas_ordinati, alpha / 2.0 * 100.0)
    ic_sup = calibra_soglia(deltas_ordinati, (1.0 - alpha / 2.0) * 100.0)
    p_value = sum(1 for delta in deltas if delta <= 0.0) / len(deltas)
    return {
        "modalita": modalita,
        "delta": delta_osservato,
        "ic_inf": ic_inf,
        "ic_sup": ic_sup,
        "p_value": p_value,
        "n_episodi": len(unita),
        "cluster": "run",
        "n_cluster": n_cluster,
        "resamples": resamples,
        "seed": seed,
    }


def _recall_tier(metriche: dict[str, Any], tier: str) -> float:
    return float(metriche.get("recall_tier", {}).get(tier, 0.0))


def verifica_criteri(
    metriche: dict[str, dict[str, Any]],
    bootstrap_hard: dict[str, Any],
    bootstrap_macro: dict[str, Any],
    config: dict[str, str],
) -> dict[str, Any]:
    """Verifica e restituisce i criteri D28 sui rilevatori 01_base, 02_char_distribution, 03_hybrid."""
    hybrid = metriche["03_hybrid"]
    max_hard = max(
        _recall_tier(metriche["01_base"], "difficile"),
        _recall_tier(metriche["02_char_distribution"], "difficile"),
    )
    delta_hard = _recall_tier(hybrid, "difficile") - max_hard
    margine_hard = float(config["MARGINE_HARD_MIN"])

    def macro(nome: str) -> float:
        valori = [
            _recall_tier(metriche[nome], tier)
            for tier in ORDINE_DIFFICOLTA
            if tier in metriche[nome].get("recall_tier", {})
        ]
        return sum(valori) / len(valori) if valori else 0.0

    delta_macro = macro("03_hybrid") - max(
        macro("01_base"), macro("02_char_distribution")
    )
    margine_macro = float(config["MARGINE_MACRO_MIN"])
    degrado_max = float(config["DEGRADO_MAX"])
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])

    criteri: dict[str, Any] = {
        "hard": {
            "delta": delta_hard,
            "soglia": margine_hard,
            "esito": delta_hard >= margine_hard,
            "bootstrap": bootstrap_hard,
        },
        "macro": {
            "delta": delta_macro,
            "soglia": margine_macro,
            "esito": delta_macro >= margine_macro,
            "bootstrap": bootstrap_macro,
        },
        "easy": {
            "delta": _recall_tier(hybrid, "facile")
            - _recall_tier(metriche["02_char_distribution"], "facile"),
            "soglia": -degrado_max,
            "esito": _recall_tier(hybrid, "facile")
            >= _recall_tier(metriche["02_char_distribution"], "facile") - degrado_max,
        },
        "medium": {
            "delta": _recall_tier(hybrid, "media")
            - _recall_tier(metriche["02_char_distribution"], "media"),
            "soglia": -degrado_max,
            "esito": _recall_tier(hybrid, "media")
            >= _recall_tier(metriche["02_char_distribution"], "media") - degrado_max,
        },
        "budget": {
            "soglia": budget,
            "per_rilevatore": {
                nome: float(metriche[nome]["falsi_incidenti_ora"]) <= budget
                for nome in metriche
            },
            # D28: il budget vincola il rilevatore proposto 03_hybrid (01_base ha regola fissa).
            "esito": float(hybrid["falsi_incidenti_ora"]) <= budget,
        },
    }
    return criteri


def _episodi_appaiati(
    metriche_per_rilevatore: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    base: dict[tuple[str, str], dict[str, Any]] = {}
    for nome, metriche in metriche_per_rilevatore.items():
        for episodio in metriche.get("episodi_valutati", []):
            chiave = (episodio["run"], episodio["id_episodio"])
            voce = base.setdefault(
                chiave,
                {
                    "run": episodio["run"],
                    "id_episodio": episodio["id_episodio"],
                    "difficolta": episodio["difficolta"],
                    "famiglia": episodio["famiglia"],
                    "categoria_owasp": episodio["categoria_owasp"],
                },
            )
            voce[nome] = bool(episodio["rilevato"])
    episodi = [base[chiave] for chiave in sorted(base)]
    for nome in metriche_per_rilevatore:
        for episodio in episodi:
            episodio.setdefault(nome, False)
    return episodi
