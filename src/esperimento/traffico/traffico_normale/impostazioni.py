"""Lettura e validazione di config.env per i profili Locust del traffico normale.

Tutti i parametri (seed, pesi, pool IP, durate warmup, pause, TARGET_URL) arrivano
dalle variabili d'ambiente caricate da config.env nel container Locust.
"""

from __future__ import annotations

import ipaddress
import os
import random
import time
from pathlib import Path

from locust.util.timespan import parse_timespan

# --- Lettura della configurazione (unica sorgente: config.env) ---------------


def _env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(
            f"parametro {name} mancante o vuoto nell'ambiente (config.env non caricato?)"
        )
    return value


def _env_int(name: str) -> int:
    raw = _env(name)
    try:
        return int(raw)
    except ValueError as exc:
        raise RuntimeError(f"parametro {name} non intero: {raw!r}") from exc


def _env_float(name: str) -> float:
    raw = _env(name)
    try:
        return float(raw)
    except ValueError as exc:
        raise RuntimeError(f"parametro {name} non numerico: {raw!r}") from exc


# Parametri del generatore di traffico, non del protocollo.
PACE_MIN = 0.6
PACE_MAX = 1.8
IDLE_PROB = 0.08
IDLE_MIN_SEC = 6.0
IDLE_MAX_SEC = 20.0
NOISE_WEIGHT = 1
# Pesi relativi dei tre profili Locust.
WEIGHT_NAVIGATORE = 5
WEIGHT_ACQUIRENTE = 3
WEIGHT_DISTRATTO = 2

# RUN_NAME sceglie il seed della run (D29): seed separati per train, val, test1..3, challenge.
RUN_NAME = _env("RUN_NAME")
_RUN_SEED_VARS = {
    "train": "SEED_TRAIN",
    "val": "SEED_VAL",
    "test1": "SEED_TEST1",
    "test2": "SEED_TEST2",
    "test3": "SEED_TEST3",
    "challenge": "SEED_CHALLENGE",
    "lunga": "SEED_LUNGA",
}
if RUN_NAME not in _RUN_SEED_VARS:
    raise RuntimeError(
        f"RUN_NAME non valido {RUN_NAME!r} (ammessi: {', '.join(_RUN_SEED_VARS)})"
    )
SEED = _env_int(_RUN_SEED_VARS[RUN_NAME])
# Seed globale per le scelte interne di Locust (es. task random degli utenti).
random.seed(SEED)

RUN_PROFILE = _env("RUN_PROFILE")
if RUN_PROFILE not in ("prod", "dev"):
    raise RuntimeError(f"RUN_PROFILE non valido {RUN_PROFILE!r} (ammessi: prod, dev)")
# Stesso formato di --run-time (es. 60s, 2m); parsa con l'helper di Locust per evitare duplicati.
WARMUP_SECONDS = parse_timespan(_env(f"WARMUP_DURATION_{RUN_PROFILE.upper()}"))
# Istante di fine warmup misurato dall'avvio del processo Locust: le registrazioni
# avvengono qui dentro, quindi finiscono nel prefisso che dataset.py scarta.
WARMUP_END_MONOTONIC = time.monotonic() + WARMUP_SECONDS

# --host di Locust sovrascrive class.host; se assente si usa TARGET_URL da config.env.
TARGET_URL = _env("TARGET_URL")

# --- Pool di IP simulati -----------------------------------------------------

# Pool unico (D26): normali e attaccanti scelgono dallo stesso CIDR.
IP_POOL_CIDR = _env("IP_POOL_CIDR")
try:
    IP_NETWORK = ipaddress.ip_network(IP_POOL_CIDR, strict=False)
except ValueError as exc:
    raise RuntimeError(f"IP_POOL_CIDR non valido: {IP_POOL_CIDR!r} ({exc})") from exc
if not isinstance(IP_NETWORK, ipaddress.IPv4Network):
    raise TypeError(f"IP_POOL_CIDR deve essere IPv4: {IP_POOL_CIDR!r}")

# Mescolamento deterministico del pool con il seed della run: utenti concorrenti
# ricevono IP diversi finche il numero di utenti non supera la capienza del pool.
IP_POOL = [str(address) for address in IP_NETWORK.hosts()]
random.Random(SEED).shuffle(IP_POOL)

# Volume locust_results montato su /results da docker-compose: ci scrive il pool attivo.
RESULTS_DIR = Path("/results")
IP_POOL_FILE_PATTERN = _env("IP_POOL_FILE_PATTERN")

# Pausa fra richieste successive di ogni utente virtuale, da config.env:
# minore = piu richieste/s, maggiore = traffico piu realistico e meno denso.
WAIT_MIN_SEC = _env_float("LOCUST_WAIT_MIN_SEC")
WAIT_MAX_SEC = _env_float("LOCUST_WAIT_MAX_SEC")
if WAIT_MIN_SEC <= 0 or WAIT_MAX_SEC < WAIT_MIN_SEC:
    raise RuntimeError(
        f"pause non valide: LOCUST_WAIT_MIN_SEC={WAIT_MIN_SEC}, "
        f"LOCUST_WAIT_MAX_SEC={WAIT_MAX_SEC} (richiesti 0 < min <= max)"
    )

# Intervallo di refresh login/sessione per utente Locust, da config.env:
# periodicamente ogni utente rifa il login per rinnovare token e carrello.
SESSION_REFRESH_MIN_SEC = _env_int("LOCUST_SESSION_REFRESH_MIN_SEC")
SESSION_REFRESH_MAX_SEC = _env_int("LOCUST_SESSION_REFRESH_MAX_SEC")
if SESSION_REFRESH_MIN_SEC <= 0 or SESSION_REFRESH_MAX_SEC < SESSION_REFRESH_MIN_SEC:
    raise RuntimeError(
        f"intervallo refresh sessione non valido: LOCUST_SESSION_REFRESH_MIN_SEC="
        f"{SESSION_REFRESH_MIN_SEC}, LOCUST_SESSION_REFRESH_MAX_SEC="
        f"{SESSION_REFRESH_MAX_SEC} (richiesti 0 < min <= max)"
    )

# Generatore di attese: lognormale clippata nei limiti config.env, con burst brevi.
WAIT_SIGMA = 0.55
IDLE_SIGMA = 0.40
BURST_PROB = 0.12
BURST_MIN_SEC = 0.15
BURST_MAX_SEC = 0.50
# User-Agent browser realistici, scelti deterministicamente per utente; mai
# il prefisso cyberai-attack/ riservato agli episodi d'attacco (D27).
USER_AGENTS = (
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Version/17.5 Safari/605.1.15"
    ),
    "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) "
        "Gecko/20100101 Firefox/126.0"
    ),
    (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
    ),
    (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    (
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 "
        "Safari/604.1"
    ),
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0"
    ),
)
