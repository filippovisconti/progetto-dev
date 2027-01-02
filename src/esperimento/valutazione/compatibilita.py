"""Metriche storiche D22 senza prefissi IP, usate da spiegabilità e tabelle.

Il contratto D28 resta nelle altre funzioni del package."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from src.esperimento.dataset import lista_run, load_manifest, ore_normali
from src.esperimento.rilevatori.comuni import Allarme

from .caricamento import (
    RichiestaAttacco,
    _base,
    _config,
    _richieste_per_episodio,
    carica_registro_attacchi,
)
from .dati import _SPIEGABILITA, ORDINE_DIFFICOLTA, tipo_episodio
from .incidenti import (
    _allarme_copre_episodio,
    _episodio_rilevato,
    raggruppa_incidenti,
)


def _run_predefinita(config: dict[str, str], run: str | None) -> str:
    """Senza run esplicita usa la prima di RUNS_TEST: niente più run 'test' hard-coded."""
    if run is not None:
        return run
    return lista_run(config, "RUNS_TEST")[0]


def carica_registro(
    root: Path | None = None,
    config: dict[str, str] | None = None,
    run: str | None = None,
) -> list[dict[str, str]]:
    """Compatibilità: legge il registro attacchi della run indicata (default RUNS_TEST)."""
    cfg = _config(config, _base(root))
    return carica_registro_attacchi(_run_predefinita(cfg, run), root, cfg)


def falsi_allarmi_per_ora(
    allarmi: list[Allarme],
    config: dict[str, str],
    root: Path | None = None,
    run: str | None = None,
) -> float:
    """Compatibilità D22: allarmi che non coprono alcun episodio / ore normali."""
    run = _run_predefinita(config, run)
    base = _base(root)
    manifest = load_manifest(run, base, config)
    try:
        ore = ore_normali(manifest, config)
    except ValueError as exc:
        raise ValueError("falsi_allarmi_per_ora: manifest con durata non positiva") from exc
    episodi = carica_registro_attacchi(run, base, config)
    return _conta_falsi(allarmi, episodi) / ore


def _episodi_matrice(episodi: list[dict[str, str]]) -> list[dict[str, str]]:
    """Solo gli episodi della matrice: challenge e gobuster restano fuori dal recall."""
    return [e for e in episodi if tipo_episodio(e) == "matrice"]


def _conta_falsi(
    allarmi: list[Allarme], episodi: list[dict[str, str]]
) -> int:
    return sum(
        1
        for allarme in allarmi
        if not any(_allarme_copre_episodio(allarme, episodio) for episodio in episodi)
    )


def _matrice_episodi(
    episodi: list[dict[str, str]],
) -> list[dict[str, str]]:
    if not episodi:
        raise ValueError("recall_per_episodio: registro attacchi vuoto")
    matrice = _episodi_matrice(episodi)
    if not matrice:
        raise ValueError("recall_per_episodio: nessun episodio matrice")
    return matrice


def _conta_rilevati(
    allarmi: list[Allarme],
    matrice: list[dict[str, str]],
    richieste: list[RichiestaAttacco] | None = None,
) -> int:
    richieste_per_ep = _richieste_per_episodio(richieste or [])
    rilevati = 0
    for episodio in matrice:
        id_episodio = str(episodio.get("id_episodio", ""))
        if any(
            _allarme_copre_episodio(
                allarme, episodio, richieste_per_ep.get(id_episodio)
            )
            for allarme in allarmi
        ):
            rilevati += 1
    return rilevati


def recall_per_episodio(
    allarmi: list[Allarme],
    episodi: list[dict[str, str]],
    config: dict[str, str],
    richieste: list[RichiestaAttacco] | None = None,
) -> float:
    """Quota di episodi matrice coperti da almeno un allarme."""
    matrice = _matrice_episodi(episodi)
    return _conta_rilevati(allarmi, matrice, richieste) / len(matrice)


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


def _conteggi_valuta(
    allarmi: list[Allarme],
    config: dict[str, str],
    root: Path | None,
    run: str,
) -> tuple[list[dict[str, str]], int, float, int]:
    """Carica una run e conta falsi allarmi, ore normali ed episodi rilevati."""
    base = _base(root)
    episodi = carica_registro_attacchi(run, base, config)
    manifest = load_manifest(run, base, config)
    try:
        ore = ore_normali(manifest, config)
    except ValueError as exc:
        raise ValueError("falsi_allarmi_per_ora: manifest con durata non positiva") from exc
    falsi = _conta_falsi(allarmi, episodi)
    matrice = _matrice_episodi(episodi)
    rilevati = _conta_rilevati(allarmi, matrice)
    return matrice, falsi, ore, rilevati


def _dettagli_sweep(
    allarmi: list[Allarme],
    episodi: list[dict[str, str]],
    ore: float,
    config: dict[str, str],
) -> dict[str, Any]:
    """Falsi incidenti/ora e recall per difficoltà con la copertura D22."""
    gap = int(config["INCIDENT_GAP_SEC"])
    incidenti = raggruppa_incidenti(allarmi, gap)
    falsi_incidenti = sum(
        1
        for gruppo in incidenti
        if not any(
            _allarme_copre_episodio(allarme, episodio)
            for allarme in gruppo
            for episodio in episodi
        )
    )
    tier: dict[str, dict[str, int]] = {
        nome: {"rilevati": 0, "totali": 0} for nome in ORDINE_DIFFICOLTA
    }
    for episodio in episodi:
        nome = str(episodio.get("difficolta", ""))
        if nome not in tier:
            continue
        tier[nome]["totali"] += 1
        if any(_allarme_copre_episodio(allarme, episodio) for allarme in allarmi):
            tier[nome]["rilevati"] += 1
    return {
        "falsi_incidenti": falsi_incidenti,
        "falsi_incidenti_ora": falsi_incidenti / ore,
        "rilevati_tier": {nome: voce["rilevati"] for nome, voce in tier.items()},
        "totali_tier": {nome: voce["totali"] for nome, voce in tier.items()},
        "recall_tier": {
            nome: (
                voce["rilevati"] / voce["totali"] if voce["totali"] else None
            )
            for nome, voce in tier.items()
        },
    }


def valuta(
    allarmi: list[Allarme],
    config: dict[str, str],
    root: Path | None = None,
    ritardo: float | None = None,
    spiegabile: bool | None = None,
    run: str | None = None,
    *,
    dettagli: bool = False,
) -> dict[str, Any]:
    """Compatibilità D22: riepilogo per sweep."""
    run = _run_predefinita(config, run)
    episodi, falsi_conteggio, ore, episodi_rilevati = _conteggi_valuta(
        allarmi, config, root, run
    )
    falsi = falsi_conteggio / ore
    risultato: dict[str, Any] = {
        "falsi_allarmi_ora": falsi,
        "recall_episodio": episodi_rilevati / len(episodi),
    }
    if dettagli:
        risultato.update(
            {
                "falsi_allarmi": falsi_conteggio,
                "ore_normali": ore,
                "episodi_rilevati": episodi_rilevati,
                "episodi_totali": len(episodi),
            }
        )
        risultato.update(_dettagli_sweep(allarmi, episodi, ore, config))
    if spiegabile is not None:
        risultato["ritardo"] = (
            ritardo
            if ritardo is not None
            else ritardo_medio(allarmi, episodi, config)
        )
        risultato["spiegabilita"] = bool(spiegabile)
    return risultato


def scegli_vincitore(
    risultati: dict[str, dict[str, Any]], config: dict[str, str]
) -> str | None:
    """D22: recall per episodio massimo; spareggio su ritardo minore, poi spiegabilità."""
    del config  # nessun parametro di configurazione entra nella scelta
    if not risultati:
        return None
    chiavi = sorted(risultati)
    completo = all(
        "ritardo" in risultati[chiave] and "spiegabilita" in risultati[chiave]
        for chiave in chiavi
    )

    def priorita(chiave: str) -> tuple[float, float, float]:
        riga = risultati[chiave]
        recall = -float(riga["recall_episodio"])
        if not completo:
            return (recall, 0.0, 0.0)
        spiegabile = 0.0 if riga["spiegabilita"] else 1.0
        return (recall, float(riga["ritardo"]), spiegabile)

    return min(chiavi, key=priorita)
