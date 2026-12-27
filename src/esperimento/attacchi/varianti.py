"""Episodi deterministici della matrice D25 e delle 24 challenge Juice Shop.

La matrice copre 4 famiglie (injection, accesso/IDOR, autenticazione,
scanning/rate) × 3 difficoltà (facile, media, difficile) con un numero
configurabile di episodi per cella (EPISODI_PER_CELLA). Le difficoltà
applicano le leve D25: path noto/nuovo, payload evidente
o codificato, ritmo burst/moderato/low-and-slow e storia benigna o IP Locust
condiviso. Le challenge sono l'appendice hard fuori matrice (D25).
"""

from __future__ import annotations

import os
import random
from collections.abc import Sequence

if __package__:  # package su host (`src.esperimento.attacchi.varianti`)
    from . import challenges
    from .varianti_lib.dati import (
        DEFAULT_KNOWN_PATHS,
        DEFAULT_SCAN_PATHS,
        DIFFICOLTA,
        DIFFICOLTA_CHALLENGE,
        FAMIGLIE,
    )
    from .varianti_lib.generalizzazione import _generalization_episodes
    from .varianti_lib.matrice import _matrix_episode
    from .varianti_lib.modello import Episodio
else:  # pragma: no cover - modulo piatto nel container attacker
    import challenges  # type: ignore[no-redef]
    from varianti_lib.dati import (  # type: ignore[no-redef]
        DEFAULT_KNOWN_PATHS,
        DEFAULT_SCAN_PATHS,
        DIFFICOLTA,
        DIFFICOLTA_CHALLENGE,
        FAMIGLIE,
    )
    from varianti_lib.generalizzazione import _generalization_episodes  # type: ignore[no-redef]
    from varianti_lib.matrice import _matrix_episode  # type: ignore[no-redef]
    from varianti_lib.modello import Episodio  # type: ignore[no-redef]


def _env_positive_int(name: str, explicit: int | None = None, *, minimum: int = 1) -> int:
    """Legge un intero positivo da argomento o ambiente, senza default cablato."""
    if explicit is None:
        raw = os.environ.get(name, "").strip()
        if not raw:
            raise RuntimeError(f"variabile d'ambiente mancante o vuota: {name}")
        try:
            explicit = int(raw)
        except ValueError as exc:
            raise RuntimeError(f"{name} non intero: {raw!r}") from exc
    if explicit < minimum:
        raise RuntimeError(f"{name} deve essere >= {minimum}: {explicit}")
    return explicit


def episodi_matriz(
    run: str,
    seed: int,
    known_paths: Sequence[str] = (),
    scan_paths: Sequence[str] = (),
    episodi_per_cella: int | None = None,
    cycle: int = 1,
) -> list[Episodio]:
    """Genera gli episodi deterministici (4 famiglie × 3 difficoltà × episodi).

    Ogni ciclo ripete la matrice con un namespace di seed dedicato e ID episodio
    distinti, così D15 non riusa mai lo stesso episodio nella stessa run.
    """
    if cycle < 1:
        raise RuntimeError(f"ciclo non valido: {cycle} (serve >= 1)")
    known = tuple(known_paths) or DEFAULT_KNOWN_PATHS
    scan = tuple(scan_paths) or DEFAULT_SCAN_PATHS
    count = _env_positive_int("EPISODI_PER_CELLA", episodi_per_cella)
    # Primo ciclo col seed storico; i successivi con namespace esplicito per ciclo.
    seed_ciclo: int | str = seed if cycle == 1 else f"{seed}:ciclo:{cycle}"
    richieste = {
        "facile": _env_positive_int("ATTACK_EASY_REQUESTS"),
        "media": _env_positive_int("ATTACK_MEDIA_REQUESTS"),
        "difficile": _env_positive_int("ATTACK_SLOW_REQUESTS", minimum=2),
    }
    return [
        _matrix_episode(
            run,
            famiglia,
            difficolta,
            occurrence,
            seed_ciclo,
            known,
            scan,
            richieste[difficolta],
            cycle=cycle,
        )
        for famiglia in FAMIGLIE
        for difficolta in DIFFICOLTA
        for occurrence in range(1, count + 1)
    ]


def episodi_challenge(run: str, seed: int) -> list[Episodio]:
    """Genera le 24 challenge Juice Shop, ciascuna esattamente una volta."""
    episodes: list[Episodio] = []
    for group in challenges.GROUPS:
        for slug, _ in challenges.GROUPS[group]:
            episodes.append(
                Episodio(
                    id_episodio=f"challenge-{group}-{slug}",
                    famiglia=group,
                    difficolta=DIFFICOLTA_CHALLENGE,
                    tipo_attacco=f"juice-challenges-{group}-{slug}",
                    strumento="challenges",
                    runner="challenges.py",
                    path="/",
                    richieste=1,
                    slow=False,
                    known_path=False,
                    encoded=False,
                    history=False,
                    # Appendice hard: condivide gli IP attivi di Locust.
                    shared_ip=True,
                    challenge_group=group,
                    challenge_slug=slug,
                )
            )
    # L'ordine resta deterministico e stabile per run/seed.
    random.Random(f"{seed}:challenge-order").shuffle(episodes)
    return episodes


def episodi_generalizzazione(
    run: str,
    seed: int,
    episodi: int | None = None,
) -> list[Episodio]:
    """Genera gli episodi gobuster della run di conferma, tutti una volta."""
    count = _env_positive_int("GENERALIZZAZIONE_EPISODI", episodi)
    episodes = _generalization_episodes(run, count)
    # L'ordine resta deterministico e stabile per run/seed.
    random.Random(f"{seed}:generalizzazione-order").shuffle(episodes)
    return episodes
