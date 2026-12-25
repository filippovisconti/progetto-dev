"""Costanti condivise, dataclass e registri statici della valutazione D28.

Nessun dato reale: solo tipi, colonne attese, ordine dei rilevatori e
motivazioni di spiegabilità."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from src.esperimento.rilevatori import caratteri, ibrido, lunghezza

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
    "lunghezza": (True, "soglia MAD sulla lunghezza URI"),
    "caratteri": (True, "contributo dei caratteri per parametro"),
    "ibrido": (
        True,
        "min-p con correzione Bonferroni di payload (A), progressione e rate",
    ),
}

# Ordine fisso dei tre rilevatori della matrice D25 (niente set iterati).
RILEVATORI_MATRICE: tuple[tuple[str, str, Any], ...] = (
    ("T0", "lunghezza", lunghezza),
    ("A", "caratteri", caratteri),
    ("ibrido", "ibrido", ibrido),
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
