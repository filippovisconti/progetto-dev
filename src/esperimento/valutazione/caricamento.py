"""Caricamento dei registri attacchi/richieste e costruzione del contesto di una run.

Usa la stessa pipeline di `src.esperimento.dataset` per eventi e manifest e riconosce le
richieste d'attacco tramite User-Agent, con IP come conferma."""
from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from src.esperimento.dataset import load_config, load_events, load_manifest, ore_normali

from .dati import (
    COLONNE_ATTACCO,
    COLONNE_RICHIESTE,
    ROOT,
    ContestoRun,
    RichiestaAttacco,
)


def _base(root: Path | None) -> Path:
    return root if root is not None else ROOT


def _config(config: dict[str, str] | None, base: Path) -> dict[str, str]:
    return config if config is not None else load_config(base / "config" / "config.env")


def _percorso_pattern(
    config: dict[str, str], chiave: str, run: str, base: Path
) -> Path:
    if chiave not in config:
        raise KeyError(f"valutazione: chiave di configurazione mancante: {chiave}")
    filename = config[chiave].replace("<run>", run)
    return base / config["DATA_DIR"] / filename


def _leggi_csv(
    percorso: Path, colonne_attese: tuple[str, ...], descrizione: str
) -> list[dict[str, str]]:
    if not percorso.exists():
        raise FileNotFoundError(f"valutazione: {descrizione} mancante: {percorso}")
    with percorso.open("r", encoding="utf-8", newline="") as handle:
        lettore = csv.DictReader(handle)
        if lettore.fieldnames is None:
            raise ValueError(f"valutazione: {descrizione} senza intestazione: {percorso}")
        mancanti = [colonna for colonna in colonne_attese if colonna not in lettore.fieldnames]
        if mancanti:
            raise ValueError(
                f"valutazione: {descrizione} priva delle colonne {mancanti}: {percorso}"
            )
        return [dict(riga) for riga in lettore]


def carica_registro_attacchi(
    run: str,
    root: Path | None = None,
    config: dict[str, str] | None = None,
) -> list[dict[str, str]]:
    """Legge `registro_attacchi_<run>.csv` risolvendo ATTACK_LOG_PATTERN."""
    base = _base(root)
    cfg = _config(config, base)
    percorso = _percorso_pattern(cfg, "ATTACK_LOG_PATTERN", run, base)
    return _leggi_csv(percorso, COLONNE_ATTACCO, "registro attacchi")


def carica_registro_richieste(
    run: str,
    root: Path | None = None,
    config: dict[str, str] | None = None,
) -> list[dict[str, str]]:
    """Legge `registro_richieste_<run>.csv` risolvendo REQUEST_LOG_PATTERN."""
    base = _base(root)
    cfg = _config(config, base)
    percorso = _percorso_pattern(cfg, "REQUEST_LOG_PATTERN", run, base)
    return _leggi_csv(percorso, COLONNE_RICHIESTE, "registro richieste")


def _ua_episodio(run: str, episodio: dict[str, str]) -> str:
    """UA univoco dell'episodio; fallback al formato D27 se la colonna è vuota."""
    user_agent = str(episodio.get("user_agent", "")).strip()
    if user_agent:
        return user_agent
    return f"cyberai-attack/{run}/{episodio['id_episodio']}"


def _costruisci_richieste_attacco(
    run: str,
    eventi: list[dict[str, Any]],
    episodi: list[dict[str, str]],
    righe_richieste: list[dict[str, str]],
) -> list[RichiestaAttacco]:
    """Costruisce le richieste d'attacco dal log e verifica il registro richieste."""
    per_ua: dict[str, dict[str, str]] = {}
    for episodio in episodi:
        user_agent = _ua_episodio(run, episodio)
        if user_agent in per_ua:
            raise ValueError(f"valutazione: UA duplicato {user_agent!r} nella run {run}")
        per_ua[user_agent] = episodio

    # Il registro è solo verifica di coerenza del log: si confrontano le
    # molteplicità per (ip, metodo, path, user_agent), senza timestamp, perché
    # l'orologio di client/proxy e il log Nginx possono differire di secondi.
    chiavi_registro: Counter[tuple[str, str, str, str]] = Counter()
    for riga in righe_richieste:
        user_agent = str(riga["user_agent"])
        if user_agent not in per_ua:
            raise ValueError(
                f"valutazione: UA {user_agent!r} assente dal registro attacchi della run {run}"
            )
        episodio = per_ua[user_agent]
        ip = str(riga["ip"])
        if ip != str(episodio["ip_attaccante"]):
            raise ValueError(
                f"valutazione: IP {ip!r} diverso da {episodio['ip_attaccante']!r} "
                f"per l'episodio {episodio['id_episodio']!r}"
            )
        chiave = (
            ip,
            str(riga.get("metodo", "")),
            str(riga.get("path", "")),
            user_agent,
        )
        chiavi_registro[chiave] += 1

    richieste: list[RichiestaAttacco] = []
    chiavi_log: Counter[tuple[str, str, str, str]] = Counter()
    for evento in sorted(
        eventi, key=lambda item: (item["timestamp_utc"], item["request_id"])
    ):
        user_agent = str(evento.get("user_agent", ""))
        episodio = per_ua.get(user_agent)
        if episodio is None:
            continue
        timestamp = evento["timestamp_utc"]
        ip = str(evento["ip"])
        # Il registro salva uri completa (path+query): stessa chiave del log.
        path = str(evento.get("raw_uri") or evento.get("path", ""))
        if ip != str(episodio["ip_attaccante"]):
            raise ValueError(
                f"valutazione: richiesta d'attacco con IP {ip!r} diverso da "
                f"{episodio['ip_attaccante']!r} per {episodio['id_episodio']!r}"
            )
        chiave = (
            ip,
            str(evento.get("method", "")),
            path,
            user_agent,
        )
        chiavi_log[chiave] += 1
        richieste.append(
            RichiestaAttacco(
                id_episodio=str(episodio["id_episodio"]),
                timestamp_utc=timestamp,
                ip=ip,
                path=path,
                request_id=str(evento["request_id"]),
            )
        )

    mancanti = sum((chiavi_log - chiavi_registro).values())
    extra = sum((chiavi_registro - chiavi_log).values())
    if mancanti or extra:
        print(
            f"avviso: registro richieste incoerente con il log per la run {run}: "
            f"{mancanti} richieste mancanti, {extra} extra",
            file=sys.stderr,
        )

    richieste.sort(
        key=lambda richiesta: (
            richiesta.id_episodio,
            richiesta.timestamp_utc,
            richiesta.ip,
            richiesta.request_id or "",
            richiesta.path,
        )
    )
    return richieste


def carica_contesto(
    run: str,
    root: Path | None = None,
    config: dict[str, str] | None = None,
    *,
    con_attacchi: bool = True,
) -> ContestoRun:
    """Carica eventi (stessa pipeline di dataset.py), manifest e verità della run."""
    base = _base(root)
    cfg = _config(config, base)
    risultato = load_events(run, base, cfg)
    manifest = load_manifest(run, base, cfg)
    if not con_attacchi:
        return ContestoRun(
            run=run,
            eventi=risultato.events,
            manifest=manifest,
            ore=ore_normali(manifest, cfg),
            episodi=[],
            richieste=[],
        )
    episodi = carica_registro_attacchi(run, base, cfg)
    righe_richieste = carica_registro_richieste(run, base, cfg)
    richieste = _costruisci_richieste_attacco(
        run, risultato.events, episodi, righe_richieste
    )
    return ContestoRun(
        run=run,
        eventi=risultato.events,
        manifest=manifest,
        ore=ore_normali(manifest, cfg),
        episodi=episodi,
        richieste=richieste,
    )


def _richieste_per_episodio(
    richieste: list[RichiestaAttacco],
) -> dict[str, list[RichiestaAttacco]]:
    per_episodio: dict[str, list[RichiestaAttacco]] = {}
    for richiesta in richieste:
        per_episodio.setdefault(richiesta.id_episodio, []).append(richiesta)
    return per_episodio
