"""Modello dell'episodio di attacco D25/D30."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Episodio:
    """Unità di attacco: episode id, strumento, bersaglio e leve D25."""

    id_episodio: str
    famiglia: str
    difficolta: str
    tipo_attacco: str
    strumento: str
    runner: str  # "http", wrapper .sh oppure "challenges.py"
    path: str
    method: str = "GET"
    payload: str = ""
    richieste: int = 1
    slow: bool = False
    known_path: bool = True
    encoded: bool = False
    history: bool = True
    shared_ip: bool = False
    challenge_group: str = ""
    challenge_slug: str = ""
    # Coppie (path, payload) per richiesta degli episodi HTTP; vuoto = comportamento attuale.
    variazioni: tuple[tuple[str, str], ...] = ()
