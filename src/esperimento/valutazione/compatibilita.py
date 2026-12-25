"""Metriche storiche D22 senza prefissi IP, usate da sweep e tabelle.

Il contratto D28 resta nelle altre funzioni del package."""
from __future__ import annotations

from pathlib import Path

from src.esperimento.dataset import load_manifest, ore_normali
from src.esperimento.rilevatori.comuni import Allarme

from .caricamento import (
    RichiestaAttacco,
    _base,
    _richieste_per_episodio,
    carica_registro_attacchi,
)
from .dati import _SPIEGABILITA
from .incidenti import (
    _allarme_copre_episodio,
    _episodio_rilevato,
)


def carica_registro(
    root: Path | None = None,
    config: dict[str, str] | None = None,
    run: str = "test",
) -> list[dict[str, str]]:
    """Compatibilità: legge il registro attacchi della run indicata (default test)."""
    return carica_registro_attacchi(run, root, config)


def falsi_allarmi_per_ora(
    allarmi: list[Allarme],
    config: dict[str, str],
    root: Path | None = None,
    run: str = "test",
) -> float:
    """Compatibilità D22: allarmi che non coprono alcun episodio / ore normali."""
    base = _base(root)
    manifest = load_manifest(run, base, config)
    try:
        ore = ore_normali(manifest, config)
    except ValueError as exc:
        raise ValueError("falsi_allarmi_per_ora: manifest con durata non positiva") from exc
    episodi = carica_registro_attacchi(run, base, config)
    falsi = sum(
        1
        for allarme in allarmi
        if not any(_allarme_copre_episodio(allarme, episodio) for episodio in episodi)
    )
    return falsi / ore


def recall_per_episodio(
    allarmi: list[Allarme],
    episodi: list[dict[str, str]],
    config: dict[str, str],
    richieste: list[RichiestaAttacco] | None = None,
) -> float:
    """Quota di episodi coperti da almeno un allarme (matching per singolo episodio)."""
    if not episodi:
        raise ValueError("recall_per_episodio: registro attacchi vuoto")
    richieste_per_ep = _richieste_per_episodio(richieste or [])
    rilevati = 0
    for episodio in episodi:
        id_episodio = str(episodio.get("id_episodio", ""))
        if any(
            _allarme_copre_episodio(
                allarme, episodio, richieste_per_ep.get(id_episodio)
            )
            for allarme in allarmi
        ):
            rilevati += 1
    return rilevati / len(episodi)


def ritardo_medio(
    allarmi: list[Allarme],
    episodi: list[dict[str, str]],
    config: dict[str, str],
    richieste: list[RichiestaAttacco] | None = None,
) -> float:
    """Ritardo medio sui soli episodi rilevati (per finestra vale w_end)."""
    del config  # la firma storica lo riceve ma il ritardo non usa soglie
    if not episodi:
        return 0.0
    richieste_per_ep = _richieste_per_episodio(richieste or [])
    ritardi: list[float] = []
    for episodio in episodi:
        id_episodio = str(episodio.get("id_episodio", ""))
        rilevato, ritardo = _episodio_rilevato(
            allarmi, episodio, richieste_per_ep.get(id_episodio)
        )
        if rilevato and ritardo is not None:
            ritardi.append(ritardo)
    return sum(ritardi) / len(ritardi) if ritardi else 0.0


def spiegabilita(tentativo: str) -> tuple[bool, str]:
    """Restituisce (spiegabile, motivo) per il nome modulo/tentativo."""
    if tentativo not in _SPIEGABILITA:
        raise ValueError(f"spiegabilita: tentativo sconosciuto {tentativo!r}")
    return _SPIEGABILITA[tentativo]


def valuta(
    allarmi: list[Allarme],
    config: dict[str, str],
    root: Path | None = None,
    ritardo: float | None = None,
    spiegabile: bool | None = None,
    run: str = "test",
) -> dict[str, float | bool]:
    """Compatibilità D22: riepilogo per sweep."""
    episodi = carica_registro_attacchi(run, root, config)
    falsi = falsi_allarmi_per_ora(allarmi, config, root, run)
    risultato: dict[str, float | bool] = {
        "falsi_allarmi_ora": falsi,
        "recall_episodio": recall_per_episodio(allarmi, episodi, config),
        "entro_budget": falsi <= float(config["MAX_FA_PER_HOUR"]),
    }
    if spiegabile is not None:
        risultato["ritardo"] = (
            ritardo
            if ritardo is not None
            else ritardo_medio(allarmi, episodi, config)
        )
        risultato["spiegabilita"] = bool(spiegabile)
    return risultato


def scegli_vincitore(
    risultati: dict[str, dict[str, float]], config: dict[str, str]
) -> str | None:
    """D22: recall massimo tra chi è entro budget, altrimenti FA/ora minimo."""
    if not risultati:
        return None
    chiavi = sorted(risultati)
    budget = float(config["MAX_FA_PER_HOUR"])

    def entro(chiave: str) -> bool:
        riga = risultati[chiave]
        if "entro_budget" in riga:
            return bool(riga["entro_budget"])
        return riga["falsi_allarmi_ora"] <= budget

    idonei = [chiave for chiave in chiavi if entro(chiave)]
    if not idonei:
        return min(chiavi, key=lambda chiave: risultati[chiave]["falsi_allarmi_ora"])
    completo = all(
        "ritardo" in risultati[chiave] and "spiegabilita" in risultati[chiave]
        for chiave in idonei
    )

    def priorita(chiave: str) -> tuple[float, float, float]:
        riga = risultati[chiave]
        recall = -float(riga["recall_episodio"])
        if not completo:
            return (recall, 0.0, 0.0)
        spiegabile = 0.0 if riga["spiegabilita"] else 1.0
        return (recall, float(riga["ritardo"]), spiegabile)

    return min(idonei, key=priorita)
