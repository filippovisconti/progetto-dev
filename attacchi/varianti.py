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
from dataclasses import dataclass
from typing import Sequence

try:  # package su host (`attacchi.varianti`) e modulo piatto nel container attacker
    from . import challenges
except ImportError:  # pragma: no cover - dipende da come viene lanciato lo script
    import challenges  # type: ignore[no-redef]

FAMIGLIE = ("injection", "accesso-idor", "autenticazione", "scanning-rate")
DIFFICOLTA = ("facile", "media", "difficile")
DIFFICOLTA_CHALLENGE = "challenge"

# Fallback usato solo fuori dal container se config.env non fornisce la lista.
DEFAULT_KNOWN_PATHS = (
    "/api/BasketItems",
    "/api/Products",
    "/rest/basket/8",
    "/rest/products/search",
)
# Percorsi nuovi per la difficoltà alta dello scanning (presenti nella wordlist).
DEFAULT_SCAN_PATHS = ("/admin", "/ftp", "/backup")

# Query/payload distinti per episodio: restano malevoli ma cambiano forma.
_INJECTION_PAYLOADS = (
    "%27%20OR%201%3D1--",
    "%27%20UNION%20SELECT%20null--",
    "%27%20AND%201%3D1--",
)
_AUTH_PAYLOADS = (
    '{"email":"admin@juice-sh.op","password":"wrong"}',
    '{"email":"nonexistent@example.com","password":"wrongpass"}',
    '{"email":"jim@juice-sh.op","password":"admin123"}',
)
_RESET_PAYLOADS = (
    '{"email":"admin@juice-sh.op","answer":"wrong","new":"X","repeat":"X"}',
    '{"email":"jim@juice-sh.op","answer":"wrong","new":"X","repeat":"X"}',
    '{"email":"bender@juice-sh.op","answer":"wrong","new":"X","repeat":"X"}',
)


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


def _pick_path(known_paths: Sequence[str], needle: str, fallback: str) -> str:
    """Sceglie un path noto coerente con la famiglia, senza inventarne di nuovi."""
    for path in known_paths:
        if needle in path:
            return path
    return fallback


def _matrix_episode(
    famiglia: str,
    difficolta: str,
    occurrence: int,
    seed: int,
    known_paths: tuple[str, ...],
    scan_paths: tuple[str, ...],
    richieste: int,
) -> Episodio:
    """Costruisce un episodio della matrice applicando le leve della difficoltà."""
    rng = random.Random(f"{seed}:matrice:{famiglia}:{difficolta}:{occurrence}")
    fascicolo = f"{famiglia}-{difficolta}-{occurrence:02d}"
    known_selection = known_paths or DEFAULT_KNOWN_PATHS
    scan_selection = scan_paths or DEFAULT_SCAN_PATHS
    known_slow = difficolta == "difficile"
    facade = difficolta == "facile"
    media = difficolta == "media"
    encoded = not facade
    history = not known_slow
    shared_ip = known_slow
    slow = known_slow
    # Richieste per difficoltà lette da config.env: burst facile, moderato
    # media, low-and-slow difficile con pause brevi configurate a parte.
    tool = "requests"
    runner = "http"
    method = "GET"
    payload = ""
    tipo = f"{famiglia}-{difficolta}"
    path = ""

    if famiglia == "injection":
        search = _pick_path(known_selection, "/rest/products/search", "/rest/products/search")
        if facade:
            # Facile: path noto e payload SQLi immediatamente visibile.
            path = f"{search}?q={_INJECTION_PAYLOADS[occurrence % len(_INJECTION_PAYLOADS)]}"
        elif media:
            # Media: sqlmap sullo stesso endpoint noto, volume moderato.
            tool = "sqlmap"
            runner = "sqlmap.sh"
            path = f"{search}?q=test"
            tipo = "sql-injection-params-media"
        else:
            # Difficile: path nuovo, payload codificato e richieste lente.
            tool = "requests"
            runner = "http"
            method = "POST"
            path = "/api/Feedbacks"
            encoded_comment = rng.choice(
                ("%3Cscript%3Ealert(1)%3C%2Fscript%3E", "%27%20OR%201%3D1--")
            )
            payload = '{"comment":"' + encoded_comment + '","rating":5}'
            tipo = "sqli-xss-feedback-difficile"
    elif famiglia == "accesso-idor":
        basket = _pick_path(known_selection, "/basket", "/rest/basket/8")
        if facade:
            path = basket
            tipo = "idor-carrello-facile"
        elif media:
            # Media: endpoint noto del carrello con metodo diverso e meno richieste.
            items = _pick_path(known_selection, "/BasketItems", "/api/BasketItems")
            path = items
            method = "DELETE"
            encoded = True
            tipo = "verb-tampering-media"
        else:
            # Difficile: ID nuovo (non presente nella lista dei path noti).
            path = f"/rest/basket/{900 + occurrence}"
            tipo = "idor-carrello-difficile"
    elif famiglia == "autenticazione":
        if facade:
            path = "/rest/user/login"
            method = "POST"
            payload = _AUTH_PAYLOADS[occurrence % len(_AUTH_PAYLOADS)]
            tipo = "credential-failure-facile"
        elif media:
            path = "/rest/user/login"
            method = "POST"
            payload = _AUTH_PAYLOADS[(occurrence + 1) % len(_AUTH_PAYLOADS)]
            tipo = "auth-failure-media"
        else:
            # Difficile: endpoint alternativo nuovo e tentativi lenti.
            path = "/rest/user/reset-password"
            method = "POST"
            payload = _RESET_PAYLOADS[occurrence % len(_RESET_PAYLOADS)]
            tipo = "auth-reset-difficile"
    else:  # scanning-rate
        search = _pick_path(known_selection, "/rest/products/search", "/rest/products/search")
        if facade:
            tool = "ffuf"
            runner = "ffuf.sh"
            path = f"{search}?q=FUZZ"
            tipo = "scanning-ffuf-facile"
        elif media:
            tool = "nikto"
            runner = "nikto.sh"
            path = search
            tipo = "scanning-nikto-media"
        else:
            # Difficile: path nuovi e richieste intervallate (low-and-slow).
            path = scan_selection[occurrence % len(scan_selection)]
            tipo = "scanning-rate-difficile"

    return Episodio(
        id_episodio=fascicolo,
        famiglia=famiglia,
        difficolta=difficolta,
        tipo_attacco=tipo,
        strumento=tool,
        runner=runner,
        path=path,
        method=method,
        payload=payload,
        richieste=richieste,
        slow=slow,
        known_path=not known_slow,
        encoded=encoded,
        history=history,
        shared_ip=shared_ip,
    )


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
) -> list[Episodio]:
    """Genera gli episodi deterministici (4 famiglie × 3 difficoltà × episodi)."""
    known = tuple(known_paths) or DEFAULT_KNOWN_PATHS
    scan = tuple(scan_paths) or DEFAULT_SCAN_PATHS
    count = _env_positive_int("EPISODI_PER_CELLA", episodi_per_cella)
    richieste = {
        "facile": _env_positive_int("ATTACK_EASY_REQUESTS"),
        "media": _env_positive_int("ATTACK_MEDIA_REQUESTS"),
        "difficile": _env_positive_int("ATTACK_SLOW_REQUESTS", minimum=2),
    }
    return [
        _matrix_episode(
            famiglia, difficolta, occurrence, seed, known, scan, richieste[difficolta]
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
