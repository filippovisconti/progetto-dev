"""Costanti condivise, dataclass e registri statici della valutazione D28.

Nessun dato reale: solo tipi, colonne attese, ordine dei rilevatori e
motivazioni di spiegabilità."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from src import tentativo0_soglia, tentativo_a_caratteri, tentativo_ibrido

ROOT = Path(__file__).resolve().parents[2]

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
    "tentativo0_soglia": (True, "soglia MAD sulla lunghezza URI"),
    "tentativo_a_caratteri": (True, "contributo dei caratteri per parametro"),
    "tentativo_b_iforest": (
        False,
        "score di Isolation Forest senza contributo per feature",
    ),
    "tentativo_c_sequenze": (True, "conteggio endpoint interni e path mai visti"),
    "tentativo_ibrido": (
        True,
        "min-p di payload (A), C-progressione e tasso deviante",
    ),
}

# Ordine fisso dei tre rilevatori della matrice D25 (niente set iterati).
RILEVATORI_MATRICE: tuple[tuple[str, str, Any], ...] = (
    ("T0", "tentativo0_soglia", tentativo0_soglia),
    ("A", "tentativo_a_caratteri", tentativo_a_caratteri),
    ("ibrido", "tentativo_ibrido", tentativo_ibrido),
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
