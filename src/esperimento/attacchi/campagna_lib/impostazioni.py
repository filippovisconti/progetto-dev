"""Lettura di config.env, tempo UTC, deadline, pattern e parametri della campagna."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import varianti

# Directory del package con campagna.py, challenges.py, wordlist.txt.
# Directory degli script .sh: nel repo è scripts/attacco/, nel container
# attacker /opt/campagna/ (Dockerfile.attacker vi copia anche gli script).
PACKAGE_DIR = Path(__file__).resolve().parent.parent
SCRIPT_DIR = (
    PACKAGE_DIR
    if (PACKAGE_DIR / "ffuf.sh").is_file()
    else PACKAGE_DIR.parents[2] / "scripts" / "attacco"
)

OWASP_EDITION = "2025"

# Mapping OWASP Top 10:2025 coerente con il protocollo: le famiglie della
# matrice e le vecchie chiavi restano tutte documentate.
CATEGORY = {
    "sqlmap": f"A05:{OWASP_EDITION} Injection",
    "xss": f"A05:{OWASP_EDITION} Injection",
    "probe": f"A05:{OWASP_EDITION} Injection",
    "sqli_union": f"A05:{OWASP_EDITION} Injection",
    "command_injection": f"A05:{OWASP_EDITION} Injection",
    "injection": f"A05:{OWASP_EDITION} Injection",
    "idor": f"A01:{OWASP_EDITION} Broken Access Control",
    "broken_access": f"A01:{OWASP_EDITION} Broken Access Control",
    "path_traversal": f"A01:{OWASP_EDITION} Broken Access Control",
    "accesso-idor": f"A01:{OWASP_EDITION} Broken Access Control",
    "ffuf": f"A02:{OWASP_EDITION} Security Misconfiguration",
    "nikto": f"A02:{OWASP_EDITION} Security Misconfiguration",
    "info_disclosure": f"A02:{OWASP_EDITION} Security Misconfiguration",
    "scanning-rate": f"A02:{OWASP_EDITION} Security Misconfiguration",
    "auth_failure": f"A07:{OWASP_EDITION} Authentication Failures",
    "autenticazione": f"A07:{OWASP_EDITION} Authentication Failures",
}
# Le challenge usano il gruppo come famiglia; la categoria segue il gruppo.
CHALLENGE_CATEGORY = {
    "config": "info_disclosure",
    "access": "broken_access",
    "auth": "auth_failure",
    "injection": "sqli_union",
}


def _env(name: str) -> str:
    """Legge una variabile obbligatoria da config.env/ambiente."""
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"variabile d'ambiente mancante o vuota: {name}")
    return value


def _env_int(name: str) -> int:
    """Legge un intero, segnalando il valore non valido."""
    try:
        return int(_env(name))
    except ValueError as exc:
        raise RuntimeError(f"{name} non è un intero: {exc}") from exc


def _env_int_default(name: str, default: int) -> int:
    """Legge un intero configurabile, con default quando la variabile è assente."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} non è un intero: {exc}") from exc


def _env_float(name: str) -> float:
    """Legge un numero decimale, segnalando il valore non valido."""
    try:
        return float(_env(name))
    except ValueError as exc:
        raise RuntimeError(f"{name} non è un numero: {exc}") from exc


def _utc_now() -> datetime:
    """Istante corrente in UTC."""
    return datetime.now(UTC)


def _stamp(value: datetime) -> str:
    """ISO8601 UTC con suffisso Z per i registri."""
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_deadline(raw: str) -> datetime:
    """Converte la deadline ISO8601 UTC (con Z) in datetime timezone-aware."""
    value = datetime.fromisoformat(raw.strip())
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise RuntimeError(f"ATTACK_DEADLINE_UTC non UTC: {raw!r}")
    return value


def _pattern_name(key: str, fallback_key: str | None, run: str) -> str:
    """Risolve un pattern di config.env sostituendo <run>."""
    raw = os.environ.get(key, "").strip()
    if not raw and fallback_key is not None:
        raw = os.environ.get(fallback_key, "").strip()
    if not raw:
        raise RuntimeError(f"variabile d'ambiente mancante o vuota: {key}")
    return raw.replace("<run>", run)


def _read_list(value: str) -> tuple[str, ...]:
    """Lista ordinata da config.env (es. ATTACK_REALISTIC_PATHS)."""
    return tuple(item.strip() for item in value.split(",") if item.strip())


@dataclass(frozen=True)
class ConfigurazioneCampagna:
    """Parametri validati della campagna letti da config.env/ambiente."""

    run: str
    mode: str
    profile: str
    seed: int
    deadline: datetime
    base_url: str
    history_requests: int
    min_pause: float
    max_pause: float
    slow_min: float
    slow_max: float
    challenge_timeout: float
    locust_wait_max: float
    known_paths: tuple[str, ...]
    fasi_campagna: int


def carica_configurazione() -> ConfigurazioneCampagna:
    """Legge e valida i parametri della campagna nell'ordine storico di config.env."""
    run = _env("RUN_NAME")
    mode = _env("ATTACK_MODE")
    if mode not in ("matrice", "challenge", "generalizzazione", "completa"):
        raise RuntimeError(
            f"ATTACK_MODE non valido {mode!r} "
            "(ammessi: matrice, challenge, generalizzazione, completa)"
        )
    profile = _env("RUN_PROFILE")
    if profile not in ("prod", "dev"):
        raise RuntimeError(f"RUN_PROFILE non valido {profile!r} (ammessi: prod, dev)")
    seed = _env_int("SEED_ATTACK")
    deadline = _parse_deadline(_env("ATTACK_DEADLINE_UTC"))
    base_url = _env("TARGET_URL").rstrip("/")
    history_requests = _env_int("ATTACK_HISTORY_REQUESTS")
    if history_requests < 1:
        raise RuntimeError(f"ATTACK_HISTORY_REQUESTS deve essere >= 1: {history_requests}")
    min_pause = _env_float("ATTACK_MIN_PAUSE_SEC")
    max_pause = _env_float("ATTACK_MAX_PAUSE_SEC")
    slow_min = _env_float("ATTACK_SLOW_MIN_PAUSE_SEC")
    slow_max = _env_float("ATTACK_SLOW_MAX_PAUSE_SEC")
    if min_pause < 0 or max_pause < min_pause:
        raise RuntimeError(f"pause non valide: MIN={min_pause}, MAX={max_pause}")
    if slow_min < 0 or slow_max < slow_min:
        raise RuntimeError(f"pause slow non valide: MIN={slow_min}, MAX={slow_max}")
    challenge_timeout = _env_float("CHALLENGE_TIMEOUT_SEC")
    locust_wait_max = _env_float("LOCUST_WAIT_MAX_SEC")
    known_paths = (
        _read_list(os.environ.get("ATTACK_REALISTIC_PATHS", ""))
        or varianti.DEFAULT_KNOWN_PATHS
    )
    # La run finale completa divide la finestra in fasi consecutive (default 4).
    fasi_campagna = _env_int_default("FASI_CAMPAGNA", 4)
    if fasi_campagna < 1:
        raise RuntimeError(f"FASI_CAMPAGNA deve essere >= 1: {fasi_campagna}")
    return ConfigurazioneCampagna(
        run=run,
        mode=mode,
        profile=profile,
        seed=seed,
        deadline=deadline,
        base_url=base_url,
        history_requests=history_requests,
        min_pause=min_pause,
        max_pause=max_pause,
        slow_min=slow_min,
        slow_max=slow_max,
        challenge_timeout=challenge_timeout,
        locust_wait_max=locust_wait_max,
        known_paths=known_paths,
        fasi_campagna=fasi_campagna,
    )
