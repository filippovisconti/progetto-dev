"""Costanti condivise, dataclass e registri statici della valutazione D28.

Nessun dato reale: solo tipi, colonne attese, ordine dei rilevatori e
motivazioni di spiegabilità."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from src.esperimento.rilevatori import (
    rilevatore_01_base,
    rilevatore_02_char_distribution,
    rilevatore_03_hybrid,
)

ROOT = Path(__file__).resolve().parents[3]

COLONNE_ATTACCO = (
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
COLONNE_RICHIESTE = ("timestamp_utc", "ip", "metodo", "path", "user_agent")
ORDINE_DIFFICOLTA = ("facile", "media", "difficile")

# Motivazioni di spiegabilità: costanti testuali, nessun parametro di config.env.
_SPIEGABILITA: dict[str, tuple[bool, str]] = {
    "rilevatore_01_base": (True, "soglia MAD sulla lunghezza URI"),
    "rilevatore_02_char_distribution": (
        True,
        "contributo dei caratteri per parametro",
    ),
    "rilevatore_03_hybrid": (
        True,
        (
            "soglie per componente su validazione di payload (02_char_distribution), "
            "progressione, rate ed enumerazione"
        ),
    ),
}

# Ordine fisso dei tre rilevatori della matrice D25 (niente set iterati).
RILEVATORI_MATRICE: tuple[tuple[str, str, Any], ...] = (
    ("01_base", "rilevatore_01_base", rilevatore_01_base),
    (
        "02_char_distribution",
        "rilevatore_02_char_distribution",
        rilevatore_02_char_distribution,
    ),
    ("03_hybrid", "rilevatore_03_hybrid", rilevatore_03_hybrid),
)


@dataclass(frozen=True)
class RichiestaAttacco:
    """Una richiesta attribuita a un episodio (dal log o dal registro richieste)."""

    id_episodio: str
    timestamp_utc: datetime
    ip: str
    path: str
    request_id: str | None = None


@dataclass
class ContestoRun:
    """Eventi, manifest e verità di una singola run."""

    run: str
    eventi: list[dict[str, Any]]
    manifest: dict[str, Any]
    ore: float
    episodi: list[dict[str, str]]
    richieste: list[RichiestaAttacco]
