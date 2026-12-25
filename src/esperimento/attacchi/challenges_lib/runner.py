"""Runner CLI delle challenge: timeout, ripetizioni e stampa degli esiti."""

from __future__ import annotations

import math
import os
import sys

import requests

from .gruppi import GROUPS, _group_entries
from .trasporto import ChallengeError, _origin


def _timeout() -> float:
    """Legge il timeout obbligatorio da config.env/ambiente."""
    raw = os.environ.get("CHALLENGE_TIMEOUT_SEC", "").strip()
    if not raw:
        raise RuntimeError("variabile d'ambiente mancante o vuota: CHALLENGE_TIMEOUT_SEC")
    try:
        value = float(raw)
    except ValueError as exc:
        raise RuntimeError(f"CHALLENGE_TIMEOUT_SEC non è un numero: {exc}") from exc
    if not math.isfinite(value) or value <= 0:
        raise RuntimeError(f"CHALLENGE_TIMEOUT_SEC deve essere > 0: {raw}")
    return value


def _repeats() -> int:
    """Legge da config.env quante volte ripetere ogni challenge (più richieste)."""
    raw = os.environ.get("CHALLENGE_REPEATS", "").strip()
    if not raw:
        raise RuntimeError("variabile d'ambiente mancante o vuota: CHALLENGE_REPEATS")
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"CHALLENGE_REPEATS non è un intero: {exc}") from exc
    if value < 1:
        raise RuntimeError(f"CHALLENGE_REPEATS deve essere >= 1: {raw}")
    return value


def _run_group(
    group: str, origin: str, ip: str, timeout: float, slug: str | None, repeats: int
) -> None:
    """Esegue il gruppo (o una challenge) ripetuto; una fallita non interrompe le altre."""
    for name, fn in _group_entries(group, slug):
        for _ in range(repeats):
            try:
                outcome = fn(origin, ip, timeout)
            except requests.RequestException as exc:
                print(f"[challenges] {group}/{name} errore={exc}", file=sys.stderr)
                continue
            except ChallengeError as exc:
                print(f"[challenges] {group}/{name} errore={exc}", file=sys.stderr)
                continue
            print(f"[challenges] {group}/{name} {outcome}", file=sys.stderr)


def main(argv: list[str]) -> int:
    if len(argv) not in (3, 4):
        print("Uso: challenges.py <url> <ip> <gruppo> [challenge]", file=sys.stderr)
        return 2
    url, ip, group = argv[:3]
    slug = argv[3] if len(argv) == 4 else None
    if group not in GROUPS:
        allowed = ", ".join(GROUPS)
        print(
            f"[challenges] ERRORE: gruppo sconosciuto {group!r} (ammessi: {allowed})",
            file=sys.stderr,
        )
        return 2
    if slug is not None:
        try:
            _group_entries(group, slug)
        except ChallengeError as exc:
            print(f"[challenges] ERRORE: {exc}", file=sys.stderr)
            return 2
    if not ip.strip():
        print("[challenges] ERRORE: IP attaccante mancante", file=sys.stderr)
        return 2
    try:
        origin = _origin(url)
    except ValueError as exc:
        print(f"[challenges] ERRORE: {exc}", file=sys.stderr)
        return 2
    try:
        timeout = _timeout()
    except RuntimeError as exc:
        print(f"[challenges] ERRORE: {exc}", file=sys.stderr)
        return 2
    try:
        repeats = _repeats()
    except RuntimeError as exc:
        print(f"[challenges] ERRORE: {exc}", file=sys.stderr)
        return 2
    _run_group(group, origin, ip, timeout, slug, repeats)
    return 0
