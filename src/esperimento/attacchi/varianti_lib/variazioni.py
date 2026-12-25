"""Variazioni deterministiche (path, payload) per richiesta degli episodi HTTP."""

from __future__ import annotations

import random
from collections.abc import Sequence

from .dati import _FEEDBACK_COMMENTS, _INJECTION_PAYLOADS
from .generatori import _auth_payload, _nonce, _pick_path, _reset_payload

Variazioni = tuple[tuple[str, str], ...]


def _injection_variazioni(
    rng: random.Random,
    known_paths: Sequence[str],
    facade: bool,
    richieste: int,
) -> Variazioni:
    search = _pick_path(known_paths, "/rest/products/search", "/rest/products/search")
    base = _nonce(rng)
    if facade:
        return tuple(
            (
                f"{search}?q={rng.choice(_INJECTION_PAYLOADS)}&id={base + index}",
                "",
            )
            for index in range(richieste)
        )
    return tuple(
        (
            "/api/Feedbacks",
            '{"comment":"'
            + rng.choice(_FEEDBACK_COMMENTS)
            + f"-{base + index}"
            + '","rating":'
            + str(rng.randint(1, 5))
            + "}",
        )
        for index in range(richieste)
    )


def _access_variazioni(
    rng: random.Random,
    known_paths: Sequence[str],
    media: bool,
    richieste: int,
) -> Variazioni:
    base = _nonce(rng)
    if media:
        prefix = _pick_path(known_paths, "/BasketItems", "/api/BasketItems")
    else:
        basket = _pick_path(known_paths, "/basket", "/rest/basket/8")
        prefix, _ = basket.rsplit("/", 1)
    return tuple((f"{prefix}/{base + index}", "") for index in range(richieste))


def _auth_login_variazioni(rng: random.Random, richieste: int) -> Variazioni:
    base = _nonce(rng)
    return tuple(
        (f"/rest/user/login?probe={base + index}", _auth_payload(rng))
        for index in range(richieste)
    )


def _auth_reset_variazioni(rng: random.Random, richieste: int) -> Variazioni:
    base = _nonce(rng)
    return tuple(
        ("/rest/user/reset-password", _reset_payload(rng, base + index))
        for index in range(richieste)
    )


def _scanning_variazioni(
    rng: random.Random,
    scan_paths: Sequence[str],
    richieste: int,
) -> Variazioni:
    base = _nonce(rng)
    return tuple(
        (f"{rng.choice(scan_paths)}?probe={base + index}", "")
        for index in range(richieste)
    )


def _variazioni(
    famiglia: str,
    difficolta: str,
    occurrence: int,
    seed: int | str,
    known_paths: Sequence[str],
    scan_paths: Sequence[str],
    richieste: int,
    *,
    facade: bool,
    media: bool,
) -> Variazioni:
    """Genera coppie (path, payload) deterministiche per le richieste HTTP."""
    rng = random.Random(f"{seed}:richieste:{famiglia}:{difficolta}:{occurrence}")
    if famiglia == "injection":
        if media:
            return ()
        return _injection_variazioni(rng, known_paths, facade, richieste)
    if famiglia == "accesso-idor":
        return _access_variazioni(rng, known_paths, media, richieste)
    if famiglia == "autenticazione":
        if facade or media:
            return _auth_login_variazioni(rng, richieste)
        return _auth_reset_variazioni(rng, richieste)
    if facade or media:
        return ()
    return _scanning_variazioni(rng, scan_paths, richieste)
