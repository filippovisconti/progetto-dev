"""Bootstrap appaiato sugli episodi e verifica dei criteri D28."""
from __future__ import annotations

import random
import re
from typing import Any

from src.esperimento.rilevatori.comuni import calibra_soglia

_ALTRI_RILEVATORI = ("01_base", "02_char_distribution", "04_isolation_forest")
_CICLO_RE = re.compile(r"-c(\d+)$")


def _chiave_cluster(episodio: dict[str, Any]) -> int:
    """Il ciclo della matrice è il cluster: `-cN` nell'id per N>1, primo ciclo senza suffisso."""
    id_episodio = str(episodio.get("id_episodio", ""))
    if not id_episodio:
        raise ValueError("bootstrap_appaiato: episodio senza id_episodio")
    match = _CICLO_RE.search(id_episodio)
    return int(match.group(1)) if match else 1


def _raggruppa_cluster(
    episodi: list[dict[str, Any]],
) -> list[list[dict[str, Any]]]:
    """Gruppi ordinati in modo deterministico, uno per ciclo della matrice."""
    gruppi: dict[int, list[dict[str, Any]]] = {}
    ordinati = sorted(
        episodi,
        key=lambda ep: (_chiave_cluster(ep), str(ep.get("id_episodio", ""))),
    )
    for episodio in ordinati:
        gruppi.setdefault(_chiave_cluster(episodio), []).append(episodio)
    return [gruppi[chiave] for chiave in sorted(gruppi)]


def bootstrap_appaiato(
    episodi: list[dict[str, Any]],
    config: dict[str, str],
    modalita: str,
) -> dict[str, Any]:
    """Bootstrap appaiato a cluster per ciclo della matrice sugli episodi difficili.

    Gli episodi dello stesso ciclo condividono seed e condizioni della run e vengono
    ricampionati insieme. Con meno di due cicli il bootstrap non stima incertezza.
    """
    if modalita != "hard":
        raise ValueError(f"bootstrap_appaiato: modalita non valida {modalita!r}")
    if not episodi:
        raise ValueError("bootstrap_appaiato: nessun episodio")
    unita = [episodio for episodio in episodi if episodio["difficolta"] == "difficile"]
    if not unita:
        raise ValueError(f"bootstrap_appaiato: nessun episodio per {modalita}")
    cluster = _raggruppa_cluster(unita)
    if len(cluster) < 2:
        raise ValueError(
            "bootstrap_appaiato: servono almeno 2 cicli per stimare l'incertezza"
        )

    def statistica(campione: list[dict[str, Any]]) -> float:
        def recall(nome: str, filtro: list[dict[str, Any]]) -> float:
            if not filtro:
                return 0.0
            return sum(1.0 for ep in filtro if ep.get(nome, False)) / len(filtro)

        hybrid = recall("03_hybrid", campione)
        migliore = max(recall(nome, campione) for nome in _ALTRI_RILEVATORI)
        return hybrid - migliore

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
        "cluster": "ciclo",
        "n_cluster": n_cluster,
        "resamples": resamples,
        "seed": seed,
    }


def _recall_tier(metriche: dict[str, Any], tier: str) -> float:
    return float(metriche.get("recall_tier", {}).get(tier, 0.0))


def verifica_criteri(
    metriche: dict[str, dict[str, Any]],
    bootstrap_hard: dict[str, Any],
    config: dict[str, str],
) -> dict[str, Any]:
    """Verifica e restituisce i criteri D28 sui quattro rilevatori della matrice."""
    hybrid = metriche["03_hybrid"]

    def recall_tier_altro(nome: str, tier: str) -> float:
        return _recall_tier(metriche.get(nome, {}), tier)

    max_hard = max(
        recall_tier_altro(nome, "difficile") for nome in _ALTRI_RILEVATORI
    )
    delta_hard = _recall_tier(hybrid, "difficile") - max_hard
    margine_hard = float(config["MARGINE_HARD_MIN"])
    degrado_max = float(config["DEGRADO_MAX"])

    def confronto_livello(tier: str) -> dict[str, Any]:
        migliore = max(recall_tier_altro(nome, tier) for nome in _ALTRI_RILEVATORI)
        recall_hybrid = _recall_tier(hybrid, tier)
        return {
            "delta": recall_hybrid - migliore,
            "soglia": -degrado_max,
            "esito": recall_hybrid >= migliore - degrado_max,
        }

    criteri: dict[str, Any] = {
        "hard": {
            "delta": delta_hard,
            "soglia": margine_hard,
            "esito": delta_hard >= margine_hard,
            "bootstrap": bootstrap_hard,
        },
        "easy": confronto_livello("facile"),
        "medium": confronto_livello("media"),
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
