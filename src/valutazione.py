#!/usr/bin/env python3
"""Metriche condivise: unico modulo autorizzato a leggere il registro attacchi."""
from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta
from pathlib import Path

from src.dataset import load_config, parse_duration, parse_utc
from src.rilevatori_comuni import Allarme


def carica_registro(root: Path | None = None) -> list[dict[str, str]]:
    """Legge il registro degli episodi; solo questo modulo può accedervi."""
    base = root if root is not None else Path(__file__).resolve().parent.parent
    config = load_config(base / "config.env")
    percorso = base / config["DATA_DIR"] / config["ATTACK_LOG_FILE"]
    with percorso.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _e_ip_attaccante(ip: str, config: dict[str, str]) -> bool:
    """Riconosce l'IP d'attacco dal prefisso: copre il pool senza elencarne gli IP."""
    return ip.startswith(config["ATTACKER_IP_PREFIX"])


def falsi_allarmi_per_ora(
    allarmi: list[Allarme], config: dict[str, str], root: Path | None = None
) -> float:
    """Conta gli allarmi fuori dal pool d'attacco per ora di durata della run test."""
    base = root if root is not None else Path(__file__).resolve().parent.parent
    manifest = json.loads(
        (base / config["RESULTS_DIR"] / "run_test.json").read_text(encoding="utf-8")
    )
    # Il denominatore è il traffico normale; dataset.load_events scarta già
    # il warmup dagli eventi, quindi va scartato anche dalle ore della run.
    inizio = parse_utc(manifest["start_run_utc"]) + timedelta(
        seconds=parse_duration(config[f"WARMUP_DURATION_{manifest['profile'].upper()}"])
    )
    fine = parse_utc(manifest["end_run_utc"])
    ore = (fine - inizio) / timedelta(hours=1)
    if ore <= 0:
        raise ValueError("falsi_allarmi_per_ora: manifest con durata non positiva")
    falsi = sum(1 for allarme in allarmi if not _e_ip_attaccante(allarme.ip, config))
    return falsi / ore


def _allarme_copre_episodio(
    allarme: Allarme,
    inizio: datetime,
    fine: datetime,
    ip_attaccante: str,
    config: dict[str, str],
) -> bool:
    """Vero se l'allarme è d'attacco e copre l'episodio (finestra o richiesta puntuale)."""
    return (allarme.ip == ip_attaccante or _e_ip_attaccante(allarme.ip, config)) and (
        (
            allarme.finestra_start is not None
            and allarme.finestra_end is not None
            and allarme.finestra_start <= fine
            and allarme.finestra_end >= inizio
        )
        or (
            allarme.finestra_start is None
            and allarme.finestra_end is None
            and inizio <= allarme.timestamp_utc <= fine
        )
    )


def recall_per_episodio(
    allarmi: list[Allarme], episodi: list[dict[str, str]], config: dict[str, str]
) -> float:
    """Frazione di episodi con un allarme d'attacco dentro il loro intervallo."""
    if not episodi:
        raise ValueError("recall_per_episodio: registro attacchi vuoto")
    rilevati = 0
    for episodio in episodi:
        inizio = parse_utc(episodio["inizio_utc"])
        fine = parse_utc(episodio["fine_utc"])
        ip_attaccante = episodio["ip_attaccante"]
        # B/C: la finestra semichiusa [start, end) si sovrappone all'episodio,
        # T0/A restano puntuali su timestamp_utc; il ritardo per B/C usa
        # comunque timestamp_utc = w_end.
        if any(
            _allarme_copre_episodio(allarme, inizio, fine, ip_attaccante, config)
            for allarme in allarmi
        ):
            rilevati += 1
    return rilevati / len(episodi)


def valuta(
    allarmi: list[Allarme], config: dict[str, str], root: Path | None = None
) -> dict[str, float | bool]:
    """Raggruppa le metriche e il flag di budget usati dall'aggregazione dei tentativi."""
    episodi = carica_registro(root)
    falsi = falsi_allarmi_per_ora(allarmi, config, root)
    return {
        "falsi_allarmi_ora": falsi,
        "recall_episodio": recall_per_episodio(allarmi, episodi, config),
        "entro_budget": falsi <= float(config["MAX_FA_PER_HOUR"]),
    }


def scegli_vincitore(
    risultati: dict[str, dict[str, float]], config: dict[str, str]
) -> str | None:
    """Recall massimo tra chi è entro budget, altrimenti FA/ora minimo."""
    if not risultati:
        return None
    # Ordinamento esplicito: a parità di metriche il risultato non dipende
    # dall'ordine di inserimento del dizionario.
    chiavi = sorted(risultati)
    budget = float(config["MAX_FA_PER_HOUR"])

    def entro(chiave: str) -> bool:
        # Le voci di valuta() portano già il flag; config copre il caso di una
        # tabella esterna che fornisca solo le due metriche grezze.
        riga = risultati[chiave]
        if "entro_budget" in riga:
            return bool(riga["entro_budget"])
        return riga["falsi_allarmi_ora"] <= budget

    idonei = [chiave for chiave in chiavi if entro(chiave)]
    if not idonei:
        return min(chiavi, key=lambda chiave: risultati[chiave]["falsi_allarmi_ora"])

    # Lo spareggio vale solo se tutti gli idonei espongono ritardo e spiegabilità:
    # un default per chi li omette falserebbe la regola di scelta.
    completo = all(
        "ritardo" in risultati[chiave] and "spiegabilita" in risultati[chiave]
        for chiave in idonei
    )

    def priorita(chiave: str) -> tuple[float, float, float]:
        riga = risultati[chiave]
        recall = -float(riga["recall_episodio"])
        if not completo:
            return (recall, 0.0, 0.0)
        # Spiegabilità è sì/no: 0 se presente, 1 altrimenti (minore vince).
        spiegabile = 0.0 if riga["spiegabilita"] else 1.0
        return (recall, float(riga["ritardo"]), spiegabile)

    return min(idonei, key=priorita)
