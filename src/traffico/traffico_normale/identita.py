"""Allocazione deterministica degli IP simulati e scrittura del pool attivo della run."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from .impostazioni import (
    IP_NETWORK,
    IP_POOL,
    IP_POOL_FILE_PATTERN,
    RESULTS_DIR,
    RUN_NAME,
    SEED,
)

_IP_LOCK = threading.Lock()
_NEXT_USER_SLOT = 0
_ACTIVE_IPS: set[str] = set()


def _ip_pool_file() -> Path:
    """Percorso del pool attivo della run nel volume /results."""
    return RESULTS_DIR / IP_POOL_FILE_PATTERN.replace("<run>", RUN_NAME)


def _write_ip_pool_file() -> None:
    """Scrive atomicamente il pool attivo (formato JSON stabile e ordinato)."""
    target = _ip_pool_file()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "run": RUN_NAME,
        "seed": SEED,
        "pool_cidr": str(IP_NETWORK),
        "ips": sorted(_ACTIVE_IPS),
    }
    temporary = target.with_name(f"{target.name}.tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, target)


def allocate_user_slot() -> tuple[int, str]:
    """Assegna in modo deterministico indice utente e IP fisso della sessione."""
    global _NEXT_USER_SLOT
    # Lock perche on_start gira in greenlet distinti; l'ordine di spawn e deterministico
    # (Locust assegna le classi con il generatore weighted senza casualita).
    with _IP_LOCK:
        slot = _NEXT_USER_SLOT
        _NEXT_USER_SLOT += 1
        ip = IP_POOL[slot % len(IP_POOL)]
        _ACTIVE_IPS.add(ip)
        # Il file va aggiornato prima che l'utente invii la prima richiesta: la campagna
        # legge il pool attivo per gli episodi difficili su IP Locust condiviso.
        _write_ip_pool_file()
    return slot, ip
