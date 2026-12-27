"""Generazione delle varianti deterministiche di un episodio della matrice."""

from __future__ import annotations

import random
from collections.abc import Sequence
from dataclasses import dataclass

from .dati import (
    _FEEDBACK_COMMENTS,
    _INJECTION_PAYLOADS,
    DEFAULT_KNOWN_PATHS,
    DEFAULT_SCAN_PATHS,
)
from .generatori import _auth_payload, _nonce, _pick_path, _reset_payload
from .modello import Episodio
from .variazioni import _variazioni


@dataclass(frozen=True)
class _Dettagli:
    """Campi mutati dalla famiglia/difficoltà, con i default della matrice."""

    path: str
    tipo: str
    tool: str = "requests"
    runner: str = "http"
    method: str = "GET"
    payload: str = ""


def _injection_details(
    rng: random.Random,
    known_paths: Sequence[str],
    facade: bool,
    media: bool,
) -> _Dettagli:
    search = _pick_path(known_paths, "/rest/products/search", "/rest/products/search")
    if facade:
        path = f"{search}?q={rng.choice(_INJECTION_PAYLOADS)}&id={_nonce(rng)}"
        return _Dettagli(path=path, tipo="injection-facile")
    if media:
        return _Dettagli(
            path=f"{search}?q=item-{_nonce(rng)}",
            tipo="sql-injection-params-media",
            tool="sqlmap",
            runner="sqlmap.sh",
        )
    encoded_comment = rng.choice(_FEEDBACK_COMMENTS)
    payload = (
        '{"comment":"'
        + encoded_comment
        + f"-{_nonce(rng)}"
        + '","rating":'
        + str(rng.randint(1, 5))
        + "}"
    )
    return _Dettagli(
        path="/api/Feedbacks",
        tipo="sqli-xss-feedback-difficile",
        method="POST",
        payload=payload,
    )


def _access_details(
    rng: random.Random,
    known_paths: Sequence[str],
    facade: bool,
    media: bool,
) -> _Dettagli:
    basket = _pick_path(known_paths, "/basket", "/rest/basket/8")
    if facade:
        basket_head, _ = basket.rsplit("/", 1)
        return _Dettagli(
            path=f"{basket_head}/{_nonce(rng)}",
            tipo="idor-carrello-facile",
        )
    if media:
        items = _pick_path(known_paths, "/BasketItems", "/api/BasketItems")
        return _Dettagli(
            path=f"{items}/{_nonce(rng)}",
            tipo="verb-tampering-media",
            method="DELETE",
        )
    return _Dettagli(
        path=f"/rest/basket/{_nonce(rng)}",
        tipo="idor-carrello-difficile",
    )


def _auth_details(rng: random.Random, facade: bool, media: bool) -> _Dettagli:
    if facade:
        return _Dettagli(
            path="/rest/user/login",
            tipo="credential-failure-facile",
            method="POST",
            payload=_auth_payload(rng),
        )
    if media:
        return _Dettagli(
            path="/rest/user/login",
            tipo="auth-failure-media",
            method="POST",
            payload=_auth_payload(rng),
        )
    return _Dettagli(
        path="/rest/user/reset-password",
        tipo="auth-reset-difficile",
        method="POST",
        payload=_reset_payload(rng),
    )


def _scanning_details(
    rng: random.Random,
    known_paths: Sequence[str],
    scan_paths: Sequence[str],
    facade: bool,
    media: bool,
) -> _Dettagli:
    search = _pick_path(known_paths, "/rest/products/search", "/rest/products/search")
    if facade:
        return _Dettagli(
            path=f"{search}?q=FUZZ&probe={_nonce(rng)}",
            tipo="scanning-ffuf-facile",
            tool="ffuf",
            runner="ffuf.sh",
        )
    if media:
        return _Dettagli(
            path=f"{search}?probe={_nonce(rng)}",
            tipo="scanning-nikto-media",
            tool="nikto",
            runner="nikto.sh",
        )
    return _Dettagli(
        path=f"{rng.choice(scan_paths)}?probe={_nonce(rng)}",
        tipo="scanning-rate-difficile",
    )


def _matrix_episode(
    run: str,
    famiglia: str,
    difficolta: str,
    occurrence: int,
    seed: int | str,
    known_paths: tuple[str, ...],
    scan_paths: tuple[str, ...],
    richieste: int,
    cycle: int = 1,
) -> Episodio:
    """Costruisce un episodio della matrice applicando le leve della difficoltà."""
    rng = random.Random(f"{seed}:matrice:{famiglia}:{difficolta}:{occurrence}")
    # Il nome run rende gli ID disgiunti tra run anche a parità di famiglia/difficoltà.
    fascicolo = f"{run}-{famiglia}-{difficolta}-{occurrence:02d}"
    if cycle > 1:
        fascicolo = f"{fascicolo}-c{cycle}"
    known_selection = known_paths or DEFAULT_KNOWN_PATHS
    scan_selection = scan_paths or DEFAULT_SCAN_PATHS
    known_slow = difficolta == "difficile"
    facade = difficolta == "facile"
    media = difficolta == "media"
    encoded = not facade
    history = not known_slow

    if famiglia == "injection":
        details = _injection_details(rng, known_selection, facade, media)
    elif famiglia == "accesso-idor":
        details = _access_details(rng, known_selection, facade, media)
    elif famiglia == "autenticazione":
        details = _auth_details(rng, facade, media)
    else:  # scanning-rate
        details = _scanning_details(
            rng, known_selection, scan_selection, facade, media
        )

    variazioni = (
        _variazioni(
            famiglia,
            difficolta,
            occurrence,
            seed,
            known_selection,
            scan_selection,
            richieste,
            facade=facade,
            media=media,
        )
        if details.runner == "http"
        else ()
    )
    path = variazioni[0][0] if variazioni else details.path
    payload = variazioni[0][1] if variazioni else details.payload

    return Episodio(
        id_episodio=fascicolo,
        famiglia=famiglia,
        difficolta=difficolta,
        tipo_attacco=details.tipo,
        strumento=details.tool,
        runner=details.runner,
        path=path,
        method=details.method,
        payload=payload,
        richieste=richieste,
        slow=known_slow,
        known_path=not known_slow,
        encoded=encoded,
        history=history,
        shared_ip=known_slow,
        variazioni=variazioni,
    )
