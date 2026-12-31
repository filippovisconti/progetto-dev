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

# RUN_NAME sceglie il seed della run (D29): seed separati per train, cal, test.
RUN_NAME = _env("RUN_NAME")
_RUN_SEED_VARS = {
    "train": "SEED_TRAIN",
    "cal": "SEED_CAL",
    "test": "SEED_TEST",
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

# Soglia di progressione (PROGRESSIONE_SESSION_GAP_SEC): una pausa tra
# sessioni deve superarla per aprire una nuova sessione nel rilevatore. Se
# esportato dall'ambiente si usa il valore reale; il default 300 resta allineato
# a PROGRESSIONE_SESSION_GAP_SEC in src/esperimento/impostazioni.py.
SESSION_GAP_SEC = 300
_gap_raw = os.environ.get("PROGRESSIONE_SESSION_GAP_SEC", "").strip()
if _gap_raw:
    try:
        SESSION_GAP_SEC = int(_gap_raw)
    except ValueError as exc:
        raise RuntimeError(
            f"PROGRESSIONE_SESSION_GAP_SEC non intero: {_gap_raw!r}"
        ) from exc
    if SESSION_GAP_SEC <= 0:
        raise RuntimeError(
            f"PROGRESSIONE_SESSION_GAP_SEC deve essere > 0: {SESSION_GAP_SEC}"
        )

# Ciclo di sessione esplicito: l'utente resta attivo 8-20 minuti, poi dorme
# 6-15 minuti (sempre > SESSION_GAP_SEC) senza generare richieste. Il carico
# medio resta realistico (~57% di duty cycle) e riproducibile.
SESSION_ACTIVE_MIN_SEC = 480.0
SESSION_ACTIVE_MAX_SEC = 1200.0
SESSION_PAUSE_MIN_SEC = 360.0
SESSION_PAUSE_MAX_SEC = 900.0
# Variazione leggera del ritmo per sessione, oltre al ritmo fisso per utente.
SESSION_PACE_MIN = 0.85
SESSION_PACE_MAX = 1.15

# Il duty cycle delle sessioni e le richieste extra delle raffiche abbassano il
# rate medio complessivo: il fattore accorcia le attese attive (rate attivo più
# alto) per compensare pause + raffiche e mantenere stimato circa invariato il
# rate medio complessivo. Stima: le raffiche aggiungono in media (medie
# richieste - 1) richieste con probabilita REQUEST_BURST_PROB; e'
# un'approssimazione per eccesso perche solo i GET di pagina/API passano da
# _page_get (non tutti i task). L'attesa viene moltiplicata per questo fattore,
# quindi va aumentato per annullare l'extra.
_SESSION_ACTIVE_MEAN = 0.5 * (SESSION_ACTIVE_MIN_SEC + SESSION_ACTIVE_MAX_SEC)
_SESSION_PAUSE_MEAN = 0.5 * (SESSION_PAUSE_MIN_SEC + SESSION_PAUSE_MAX_SEC)
_SESSION_DUTY_FACTOR = _SESSION_ACTIVE_MEAN / (_SESSION_ACTIVE_MEAN + _SESSION_PAUSE_MEAN)

# Eterogeneita per utente (code piu realistiche del solo ritmo uniforme).
USER_SPEED_SIGMA = 0.22
USER_SPEED_MIN = 0.70
USER_SPEED_MAX = 1.50

# Onde di carico globali: periodi di 7 e 23 minuti, transizioni sinusoidali
# dolci con ampiezze sommate < 1 (fattore sempre positivo, medio ~1).
LOAD_WAVE_PRIMARY_PERIOD_SEC = 420.0
LOAD_WAVE_PRIMARY_AMP = 0.15
LOAD_WAVE_SECONDARY_PERIOD_SEC = 1380.0
LOAD_WAVE_SECONDARY_AMP = 0.10

# Raffiche di caricamento pagina/API: 2-4 richieste con pausa breve di
# 0,05-0,25 s tra una e l'altra.
REQUEST_BURST_PROB = 0.18
REQUEST_BURST_MIN_REQUESTS = 2
REQUEST_BURST_MAX_REQUESTS = 4
REQUEST_BURST_GAP_MIN_SEC = 0.05
REQUEST_BURST_GAP_MAX_SEC = 0.25
_BURST_RATE_MULTIPLIER = 1.0 + REQUEST_BURST_PROB * (
    0.5 * (REQUEST_BURST_MIN_REQUESTS + REQUEST_BURST_MAX_REQUESTS) - 1.0
)
LOAD_BALANCE_FACTOR = _SESSION_DUTY_FACTOR * _BURST_RATE_MULTIPLIER

# Tetto ai termini derivati dal catalogo reale: evita query troppo varie
# che sembrino enumerazione.
MAX_DERIVED_SEARCH_TERMS = 6


def _validate_timing_params() -> None:
    """Valida i parametri interni di sessione e raffica (min <= max, soglie)."""
    if not (0 < SESSION_ACTIVE_MIN_SEC <= SESSION_ACTIVE_MAX_SEC):
        raise RuntimeError(
            f"durata sessione non valida: {SESSION_ACTIVE_MIN_SEC}..{SESSION_ACTIVE_MAX_SEC}"
        )
    if SESSION_PAUSE_MIN_SEC <= SESSION_GAP_SEC:
        raise RuntimeError(
            f"pausa sessione minima {SESSION_PAUSE_MIN_SEC}s non supera "
            f"SESSION_GAP_SEC={SESSION_GAP_SEC}s"
        )
    if not (SESSION_PAUSE_MIN_SEC <= SESSION_PAUSE_MAX_SEC):
        raise RuntimeError(
            f"pausa sessione non valida: {SESSION_PAUSE_MIN_SEC}..{SESSION_PAUSE_MAX_SEC}"
        )
    if not (0 < SESSION_PACE_MIN <= SESSION_PACE_MAX):
        raise RuntimeError(
            f"ritmo sessione non valido: {SESSION_PACE_MIN}..{SESSION_PACE_MAX}"
        )
    if not (0.0 <= REQUEST_BURST_PROB <= 1.0):
        raise RuntimeError(f"probabilita raffica non valida: {REQUEST_BURST_PROB}")
    if not (2 <= REQUEST_BURST_MIN_REQUESTS <= REQUEST_BURST_MAX_REQUESTS):
        raise RuntimeError(
            "numero richieste raffica non valido: "
            f"{REQUEST_BURST_MIN_REQUESTS}..{REQUEST_BURST_MAX_REQUESTS}"
        )
    if not (
        0 <= REQUEST_BURST_GAP_MIN_SEC <= REQUEST_BURST_GAP_MAX_SEC
    ):
        raise RuntimeError(
            "pausa raffica non valida: "
            f"{REQUEST_BURST_GAP_MIN_SEC}..{REQUEST_BURST_GAP_MAX_SEC}"
        )
    if not (0.0 < LOAD_BALANCE_FACTOR <= 1.0):
        raise RuntimeError(f"fattore di bilanciamento non valido: {LOAD_BALANCE_FACTOR}")
    if not (0.0 < USER_SPEED_MIN <= USER_SPEED_MAX) or USER_SPEED_SIGMA < 0:
        raise RuntimeError(
            "eterogeneita utente non valida: "
            f"{USER_SPEED_MIN}..{USER_SPEED_MAX}, sigma={USER_SPEED_SIGMA}"
        )
    if LOAD_WAVE_PRIMARY_PERIOD_SEC <= 0 or LOAD_WAVE_SECONDARY_PERIOD_SEC <= 0:
        raise RuntimeError("periodi delle onde di carico non validi")
    if (
        LOAD_WAVE_PRIMARY_AMP < 0
        or LOAD_WAVE_SECONDARY_AMP < 0
        or LOAD_WAVE_PRIMARY_AMP + LOAD_WAVE_SECONDARY_AMP >= 1.0
    ):
        raise RuntimeError(
            "ampiezze delle onde di carico non valide: "
            f"{LOAD_WAVE_PRIMARY_AMP}+{LOAD_WAVE_SECONDARY_AMP}"
        )
    if not (1 <= MAX_DERIVED_SEARCH_TERMS <= 10):
        raise RuntimeError(
            f"tetto termini derivati non valido: {MAX_DERIVED_SEARCH_TERMS}"
        )


_validate_timing_params()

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
