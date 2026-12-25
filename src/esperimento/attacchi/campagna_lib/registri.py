"""Formato e scrittura dei registri attacchi/richieste della campagna."""

from __future__ import annotations

import csv
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from . import varianti
from .impostazioni import _pattern_name, _stamp

CSV_COLUMNS = (
    "id_episodio",
    "inizio_utc",
    "fine_utc",
    "ip_attaccante",
    "strumento",
    "tipo_attacco",
    "categoria_owasp",
    "bersaglio",
    "famiglia",
    "difficolta",
    "user_agent",
)
REQUEST_COLUMNS = (
    "timestamp_utc",
    "ip",
    "metodo",
    "path",
    "user_agent",
)


def _open_logs(out_dir: Path, run: str) -> tuple[Path, Path]:
    """Percorsi dei due registri nel volume out dell'attacker."""
    attack_name = _pattern_name("ATTACK_LOG_PATTERN", "ATTACK_LOG_FILE", run)
    request_name = _pattern_name("REQUEST_LOG_PATTERN", "REQUEST_LOG_FILE", run)
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir / attack_name, out_dir / request_name


@contextmanager
def _write_attack_log(path: Path) -> Iterator[tuple[Any, Any]]:
    """Apre il registro attacchi, scrive l'intestazione e lo tiene aggiornato."""
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(CSV_COLUMNS)
        handle.flush()
        yield writer, handle


def _attack_row(
    episode: varianti.Episodio,
    ip: str,
    start: datetime,
    end: datetime,
    url: str,
    user_agent: str,
    category: str,
) -> tuple[Any, ...]:
    """Riga del registro attacchi con colonne protocollo e timestamp UTC."""
    return (
        episode.id_episodio,
        _stamp(start),
        _stamp(end),
        ip,
        episode.strumento,
        episode.tipo_attacco,
        category,
        url,
        episode.famiglia,
        episode.difficolta,
        user_agent,
    )


def _write_request_log(
    path: Path,
    rows: Sequence[tuple[str, str, str, str, str]],
) -> None:
    """Scrive il registro richieste con colonne esatte e ordine temporale."""
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(REQUEST_COLUMNS)
        for row in rows:
            writer.writerow(row)
