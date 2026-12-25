"""Helper deterministici per RNG, path noti e payload delle varianti."""

from __future__ import annotations

import random
from collections.abc import Sequence

from .dati import (
    _AUTH_EMAILS,
    _AUTH_PASSWORDS,
    _RESET_ANSWERS,
    _RESET_EMAILS,
)


def _pick_path(known_paths: Sequence[str], needle: str, fallback: str) -> str:
    """Sceglie un path noto coerente con la famiglia, senza inventarne di nuovi."""
    for path in known_paths:
        if needle in path:
            return path
    return fallback


def _nonce(rng: random.Random) -> int:
    """Valore deterministico grande: differenzia path/payload tra semi e occorrenze."""
    return rng.randrange(100000, 1000000)


def _auth_payload(rng: random.Random) -> str:
    fields = [
        ("email", rng.choice(_AUTH_EMAILS)),
        ("password", f"{rng.choice(_AUTH_PASSWORDS)}{_nonce(rng)}"),
    ]
    rng.shuffle(fields)
    return "{" + ",".join(f'"{key}":"{value}"' for key, value in fields) + "}"


def _reset_payload(rng: random.Random, nonce: int | None = None) -> str:
    if nonce is None:
        nonce = _nonce(rng)
    new = f"New-{nonce}!"
    fields = [
        ("email", rng.choice(_RESET_EMAILS)),
        ("answer", rng.choice(_RESET_ANSWERS)),
        ("new", new),
        ("repeat", new),
    ]
    rng.shuffle(fields)
    return "{" + ",".join(f'"{key}":"{value}"' for key, value in fields) + "}"
