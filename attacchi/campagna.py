#!/usr/bin/env python3
"""Campagna di attacco D25–D30 dal container `attacker`.

Due modalità, scelte da `ATTACK_MODE`:
- `matrice` (test1..3): 4 famiglie × 3 difficoltà × 3 episodi = 36 episodi,
  con leve D25 (path noto/nuovo, payload evidente/codificato, burst/moderato/
  low-and-slow, storia benigna o IP Locust condiviso).
- `challenge` (run challenge): le 24 challenge Juice Shop una sola volta.

Ogni richiesta punta esclusivamente a `TARGET_URL` sulla rete interna e invia
`X-Forwarded-For` e l'UA univoco dell'episodio `cyberai-attack/<run>/<id>`.
`registro_attacchi_<run>.csv` e `registro_richieste_<run>.csv` sono scritti
in UTC con le colonne esatte del protocollo; la storia benigna non entra nel
registro richieste.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import random
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

import requests

SCRIPT_DIR = Path(__file__).resolve().parent

try:  # package su host e moduli piatti nel container attacker
    from . import challenges, varianti
except ImportError:  # pragma: no cover
    import challenges  # type: ignore[no-redef]
    import varianti  # type: ignore[no-redef]

OWASP_EDITION = "2025"

CSV_COLUMNS = (
    "id_episodio",
    "inizio_utc",
    "fine_utc",
    "ip_attaccante",
    "strumento",
    "tipo_attacco",
    "categoria_owasp",
    "bersaglio",
    "famiglia",
    "difficolta",
    "user_agent",
)
REQUEST_COLUMNS = (
    "timestamp_utc",
    "ip",
    "metodo",
    "path",
    "user_agent",
)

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


def _env_float(name: str) -> float:
    """Legge un numero decimale, segnalando il valore non valido."""
    try:
        return float(_env(name))
    except ValueError as exc:
        raise RuntimeError(f"{name} non è un numero: {exc}") from exc


def _utc_now() -> datetime:
    """Istante corrente in UTC."""
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    """ISO8601 UTC con suffisso Z per i registri."""
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_deadline(raw: str) -> datetime:
    """Converte la deadline ISO8601 UTC (con Z) in datetime timezone-aware."""
    value = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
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


def _ip_pool_cidr() -> tuple[ipaddress.IPv4Network, list[str]]:
    """Legge il pool unico D26 e restituisce rete e indirizzi utilizzabili."""
    raw = _env("IP_POOL_CIDR")
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise RuntimeError(f"IP_POOL_CIDR non valido: {raw!r} ({exc})") from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise RuntimeError(f"IP_POOL_CIDR deve essere IPv4: {raw!r}")
    return network, [str(address) for address in network.hosts()]


def _results_pool_path(run: str) -> Path:
    """Percorso del pool Locust in results/ usando IP_POOL_FILE_PATTERN."""
    results_dir = os.environ.get("RESULTS_DIR", "results").strip() or "results"
    return Path(results_dir) / _pattern_name("IP_POOL_FILE_PATTERN", None, run)


def _locust_pool_path(run: str) -> Path:
    """Percorso del pool Locust: IP_POOL_PATH oppure results/ da config.env."""
    env_path = os.environ.get("IP_POOL_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return _results_pool_path(run)


def _load_locust_ips(run: str, network: ipaddress.IPv4Network) -> list[str]:
    """Legge gli IP Locust attivi dal pool condiviso, validandoli nel CIDR."""
    candidate = _locust_pool_path(run)
    fallback = None
    if not candidate.is_file() and os.environ.get("IP_POOL_PATH", "").strip():
        # Fallback solo per test locali: senza IP_POOL_PATH il file sta in results/.
        fallback = _results_pool_path(run)
    path = candidate if candidate.is_file() else fallback
    if path is None or not path.is_file():
        raise RuntimeError(
            f"pool IP Locust non trovato per la run {run!r}: {candidate} "
            f"(IP_POOL_PATH={os.environ.get('IP_POOL_PATH', '<vuoto>')})"
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"pool IP Locust non leggibile ({path}): {exc}") from exc
    raw_ips = payload.get("ips") if isinstance(payload, dict) else None
    if not isinstance(raw_ips, list) or not raw_ips:
        raise RuntimeError(f"pool IP Locust senza elenco ips valido: {path}")
    valid: list[str] = []
    for raw in raw_ips:
        try:
            address = ipaddress.ip_address(str(raw))
        except ValueError as exc:
            raise RuntimeError(f"IP non valido nel pool {path}: {raw!r}") from exc
        if address not in network:
            raise RuntimeError(f"IP {raw!r} fuori da IP_POOL_CIDR {network} ({path})")
        valid.append(str(address))
    return sorted(set(valid))


def _assign_ips(
    episodes: Sequence[varianti.Episodio],
    seed: int,
    network: ipaddress.IPv4Network,
    hosts: list[str],
    active_locust_ips: Sequence[str],
) -> list[tuple[varianti.Episodio, str]]:
    """Assegna IP deterministici: propri con storia per facili/medi, Locust per difficili."""
    active = set(active_locust_ips)
    own_candidates = [ip for ip in hosts if ip not in active]
    if not own_candidates:
        raise RuntimeError(f"nessun IP libero in IP_POOL_CIDR {network} per facili/medi")
    shuffled_own = list(own_candidates)
    random.Random(f"{seed}:own-ip").shuffle(shuffled_own)
    shared = list(active_locust_ips)
    random.Random(f"{seed}:shared-ip").shuffle(shared)
    own_index = 0
    shared_index = 0
    assigned: list[tuple[varianti.Episodio, str]] = []
    for episode in episodes:
        if episode.shared_ip:
            if not shared:
                raise RuntimeError(
                    f"episodio {episode.id_episodio} difficile/challenge senza IP Locust disponibili"
                )
            ip = shared[shared_index % len(shared)]
            shared_index += 1
        else:
            ip = shuffled_own[own_index % len(shuffled_own)]
            own_index += 1
        assigned.append((episode, ip))
    return assigned


def _category_for(episode: varianti.Episodio) -> str:
    """Categoria OWASP Top 10:2025 dell'episodio."""
    key = (
        CHALLENGE_CATEGORY[episode.challenge_group]
        if episode.challenge_group
        else episode.famiglia
    )
    return CATEGORY[key]


def _episode_ua(run: str, episode: varianti.Episodio) -> str:
    """UA univoco per attribuzione per-richiesta (D27)."""
    return f"cyberai-attack/{run}/{episode.id_episodio}"


def _url_path(url: str) -> str:
    """Path+query registrato in registro_richieste (coerente con uri Nginx)."""
    parts = urlsplit(url)
    return parts.path + (f"?{parts.query}" if parts.query else "")


def _pause(rng: random.Random, minimum: float, maximum: float, deadline: datetime | None = None) -> None:
    """Pausa riproducibile; senza deadline non tronca mai un episodio."""
    if maximum < minimum:
        raise RuntimeError(f"pausa non valida: min={minimum} > max={maximum}")
    delay = rng.uniform(minimum, maximum)
    if deadline is not None:
        remaining = (deadline - _utc_now()).total_seconds()
        if remaining <= 0:
            return
        delay = min(delay, remaining)
    time.sleep(delay)


def _send_http(
    method: str,
    url: str,
    ip: str,
    timeout: float,
    user_agent: str = "",
    payload: str = "",
) -> None:
    """Una richiesta HTTP interna, con XFF e UA opzionale; 4xx/5xx sono esiti attesi."""
    upper = method.upper()
    headers = {"X-Forwarded-For": ip}
    if user_agent:
        headers["User-Agent"] = user_agent
    try:
        if upper == "POST":
            headers["Content-Type"] = "application/json"
            requests.post(url, data=payload, headers=headers, timeout=timeout, allow_redirects=False)
        elif upper == "DELETE":
            requests.delete(url, headers=headers, timeout=timeout, allow_redirects=False)
        elif upper == "PUT":
            if payload:
                headers["Content-Type"] = "application/json"
            requests.put(url, data=payload or None, headers=headers, timeout=timeout, allow_redirects=False)
        else:
            requests.get(url, headers=headers, timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        print(f"[campagna] richiesta {upper} {url} non completata: {exc}", file=sys.stderr)


def _request_sink_add(
    sink: list[tuple[str, str, str, str, str]] | None,
    ip: str,
    method: str,
    url: str,
    user_agent: str,
) -> None:
    """Aggiunge una riga al registro richieste d'attacco (non alla storia benigna)."""
    if sink is None:
        return
    sink.append((_stamp(_utc_now()), ip, method.upper(), _url_path(url), user_agent))


def _http_episode(
    episode: varianti.Episodio,
    url: str,
    ip: str,
    user_agent: str,
    rng: random.Random,
    request_sink: list[tuple[str, str, str, str, str]] | None,
    remaining_timeout: float,
) -> None:
    """Esegue le richieste dell'episodio con ritmo burst/moderato/low-and-slow."""
    count = max(1, episode.richieste)
    min_pause = _env_float("ATTACK_MIN_PAUSE_SEC")
    max_pause = _env_float("ATTACK_MAX_PAUSE_SEC")
    slow_min = _env_float("ATTACK_SLOW_MIN_PAUSE_SEC")
    slow_max = _env_float("ATTACK_SLOW_MAX_PAUSE_SEC")
    if min_pause < 0 or max_pause < min_pause:
        raise RuntimeError(f"pause non valide: MIN={min_pause}, MAX={max_pause}")
    if slow_min < 0 or slow_max < slow_min:
        raise RuntimeError(f"pause slow non valide: MIN={slow_min}, MAX={slow_max}")
    http_timeout = _env_float("CHALLENGE_TIMEOUT_SEC")
    base_path = episode.path
    base_prefix = url[: -len(base_path)] if url.endswith(base_path) else url
    for index in range(count):
        request_url = url
        if episode.slow and episode.famiglia == "accesso-idor" and base_path.rsplit("/", 1)[-1].isdigit():
            head, tail = base_path.rsplit("/", 1)
            request_url = f"{base_prefix}{head}/{int(tail) + index}"
        _send_http(
            episode.method, request_url, ip, min(remaining_timeout, http_timeout),
            user_agent, episode.payload,
        )
        _request_sink_add(request_sink, ip, episode.method, request_url, user_agent)
        if index < count - 1:
            if episode.slow:
                _pause(rng, slow_min, slow_max)
            elif episode.difficolta == "media":
                _pause(rng, min_pause, max_pause)
            # facile/burst: richieste ravvicinate senza attesa.


def _wrapper(
    episode: varianti.Episodio,
    url: str,
    ip: str,
    timeout: float,
    user_agent: str = "",
    request_sink: list[tuple[str, str, str, str, str]] | None = None,
) -> None:
    """Lancia lo scanner o la challenge tramite wrapper, forzando UA e XFF."""
    env = os.environ.copy()
    if user_agent:
        env["ATTACK_USER_AGENT"] = user_agent
    tmp_log: str | None = None
    if episode.runner.endswith(".py"):
        command = [
            sys.executable,
            str(SCRIPT_DIR / episode.runner),
            url,
            ip,
            episode.challenge_group,
            episode.challenge_slug,
        ]
        fd, tmp_log = tempfile.mkstemp(prefix="richieste-challenge-", suffix=".csv")
        os.close(fd)
        env["CHALLENGE_REQUEST_LOG_FILE"] = tmp_log
    else:
        command = [str(SCRIPT_DIR / episode.runner), url, ip]
        if episode.runner == "ffuf.sh":
            command.append(_env("WORDLIST_PATH"))
        elif episode.runner == "sqlmap.sh" and episode.payload:
            command.append(episode.payload)
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout,
            check=False, env=env,
        )
        if result.returncode != 0:
            print(
                f"[campagna] {episode.runner} exit={result.returncode}: "
                f"{result.stderr.strip()[:300]}",
                file=sys.stderr,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[campagna] {episode.runner} non completato: {exc}", file=sys.stderr)
    finally:
        if tmp_log is not None:
            rows_read = 0
            try:
                with open(tmp_log, newline="", encoding="utf-8") as handle:
                    reader = csv.reader(handle)
                    for row in reader:
                        if not row or row == list(REQUEST_COLUMNS):
                            continue
                        if len(row) == len(REQUEST_COLUMNS) and request_sink is not None:
                            request_sink.append(tuple(row))  # type: ignore[arg-type]
                            rows_read += 1
            except OSError:
                pass
            try:
                os.unlink(tmp_log)
            except OSError:
                pass
            if rows_read == 0 and request_sink is not None:
                # Fallback: la challenge è stata invocata ma non ha lasciato righe.
                _request_sink_add(request_sink, ip, episode.method, url, user_agent)
        elif request_sink is not None:
            # Per gli scanner .sh la singola invocazione è la richiesta registrata;
            # l'attribuzione puntuale resta comunque possibile via UA in Nginx.
            _request_sink_add(request_sink, ip, episode.method, url, user_agent)


def _execute(
    episode: varianti.Episodio,
    url: str,
    ip: str,
    timeout: float,
    user_agent: str = "",
    request_sink: list[tuple[str, str, str, str, str]] | None = None,
    rng: random.Random | None = None,
) -> None:
    """Dispatch dell'episodio: sequenza HTTP oppure wrapper/strumento."""
    if rng is None:
        rng = random.Random(f"{_env_int('SEED_ATTACK')}:{episode.id_episodio}")
    if episode.runner == "http":
        _http_episode(episode, url, ip, user_agent, rng, request_sink, timeout)
    else:
        _wrapper(episode, url, ip, timeout, user_agent, request_sink)


def _benign_history(
    known_paths: Sequence[str],
    base_url: str,
    ip: str,
    count: int,
    rng: random.Random,
) -> None:
    """Storia normale dello stesso IP prima dell'episodio: nessun UA d'attacco."""
    if count <= 0 or not known_paths:
        return
    waits_min = _env_float("LOCUST_WAIT_MIN_SEC")
    waits_max = _env_float("LOCUST_WAIT_MAX_SEC")
    if waits_min < 0 or waits_max < waits_min:
        raise RuntimeError(f"pause Locust non valide: MIN={waits_min}, MAX={waits_max}")
    timeout = _env_float("CHALLENGE_TIMEOUT_SEC")
    for index in range(count):
        path = rng.choice(tuple(known_paths))
        _send_http("GET", f"{base_url}{path}", ip, timeout, user_agent="")
        if index < count - 1:
            _pause(rng, waits_min, waits_max)


def _episode_tool_budget(episode: varianti.Episodio, challenge_timeout: float) -> float:
    """Tetto wall-clock del singolo strumento, da config.env."""
    if episode.runner == "sqlmap.sh":
        return _env_float("SQLMAP_MAX_DURATION_SEC")
    if episode.runner == "nikto.sh":
        return _env_float("NIKTO_MAX_DURATION_SEC")
    if episode.runner in ("ffuf.sh", "challenges.py"):
        return challenge_timeout
    return 0.0


def _required_for_episode(
    episode: varianti.Episodio,
    *,
    slow_requests: int,
    max_pause: float,
    slow_max: float,
    locust_wait_max: float,
    challenge_timeout: float,
) -> float:
    """Tetto deterministico di un singolo episodio (pause + limite strumento)."""
    total = 0.0
    if episode.history:
        total += max(0, slow_requests - 1) * locust_wait_max
    if episode.runner == "http":
        count = max(1, episode.richieste)
        if episode.slow:
            total += (count - 1) * slow_max
        elif episode.difficolta == "media":
            total += (count - 1) * max_pause
    else:
        total += _episode_tool_budget(episode, challenge_timeout)
    return total


def _required_seconds(
    episodes: Sequence[varianti.Episodio],
    *,
    slow_requests: int,
    max_pause: float,
    slow_max: float,
    locust_wait_max: float,
    challenge_timeout: float,
) -> float:
    """Tempo massimo deterministico richiesto dal piano (pause + limiti strumenti)."""
    return sum(
        _required_for_episode(
            episode,
            slow_requests=slow_requests,
            max_pause=max_pause,
            slow_max=slow_max,
            locust_wait_max=locust_wait_max,
            challenge_timeout=challenge_timeout,
        )
        for episode in episodes
    )


def _dev_subset(
    episodes: Sequence[varianti.Episodio],
    available: float,
    required_by_episode: Sequence[float],
) -> list[varianti.Episodio]:
    """Riduzione esplicita per run brevi dev: privilegia copertura dei tier facili."""
    rank = {"facile": 0, "media": 1, "difficile": 2, "challenge": 3}
    indexed = sorted(
        range(len(episodes)),
        key=lambda i: (
            rank.get(episodes[i].difficolta, 9),
            required_by_episode[i],
            i,
        ),
    )
    chosen: set[int] = set()
    used = 0.0
    for index in indexed:
        cost = required_by_episode[index]
        if used + cost <= available:
            chosen.add(index)
            used += cost
    selected = [episodes[i] for i in sorted(chosen)]
    if not selected:
        raise RuntimeError(
            f"finestra insufficiente anche per un episodio dev: "
            f"minimo {min(required_by_episode):.0f}s, disponibili {available:.0f}s"
        )
    print(
        f"[campagna] DEVIZIONE dev: finestra breve, selezionati "
        f"{len(selected)}/{len(episodes)} episodi (richiesti {used:.0f}s, "
        f"disponibili {available:.0f}s)",
        file=sys.stderr,
    )
    return selected


def _open_logs(out_dir: Path, run: str) -> tuple[Path, Path]:
    """Percorsi dei due registri nel volume out dell'attacker."""
    attack_name = _pattern_name("ATTACK_LOG_PATTERN", "ATTACK_LOG_FILE", run)
    request_name = _pattern_name("REQUEST_LOG_PATTERN", "REQUEST_LOG_FILE", run)
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir / attack_name, out_dir / request_name


def _read_list(value: str) -> tuple[str, ...]:
    """Lista ordinata da config.env (es. ATTACK_REALISTIC_PATHS)."""
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _scan_paths() -> tuple[str, ...]:
    """Percorsi nuovi per lo scanning difficile dalla wordlist versionata."""
    candidates = []
    wordlist_env = os.environ.get("WORDLIST_PATH", "").strip()
    if wordlist_env:
        candidates.append(Path(wordlist_env))
    candidates.append(SCRIPT_DIR / "wordlist.txt")
    for path in candidates:
        if path.is_file():
            words = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            if words:
                return tuple(f"/{word}" for word in words)
    return varianti.DEFAULT_SCAN_PATHS


def _write_request_log(path: Path, rows: Sequence[tuple[str, str, str, str, str]]) -> None:
    """Scrive il registro richieste con colonne esatte e ordine temporale."""
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(REQUEST_COLUMNS)
        for row in rows:
            writer.writerow(row)


def main() -> None:
    """Esegue il piano deterministico completo entro la deadline e scrive i registri."""
    run = _env("RUN_NAME")
    mode = _env("ATTACK_MODE")
    if mode not in ("matrice", "challenge"):
        raise RuntimeError(f"ATTACK_MODE non valido {mode!r} (ammessi: matrice, challenge)")
    profile = _env("RUN_PROFILE")
    if profile not in ("prod", "dev"):
        raise RuntimeError(f"RUN_PROFILE non valido {profile!r} (ammessi: prod, dev)")
    seed = _env_int("SEED_ATTACK")
    deadline = _parse_deadline(_env("ATTACK_DEADLINE_UTC"))
    base_url = _env("TARGET_URL").rstrip("/")
    slow_requests = _env_int("ATTACK_SLOW_REQUESTS")
    if slow_requests < 2:
        raise RuntimeError(f"ATTACK_SLOW_REQUESTS deve essere >= 2: {slow_requests}")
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
    known_paths = _read_list(os.environ.get("ATTACK_REALISTIC_PATHS", "")) or varianti.DEFAULT_KNOWN_PATHS

    if mode == "matrice":
        episodes = varianti.episodi_matriz(
            run,
            seed,
            known_paths,
            _scan_paths(),
            episodi_per_cella=_env_int("EPISODI_PER_CELLA"),
        )
        # Il ritmo low-and-slow usa il numero di richieste da config.env.
        episodes = [
            replace(ep, richieste=slow_requests) if ep.slow else ep for ep in episodes
        ]
    else:
        episodes = varianti.episodi_challenge(run, seed)

    available = (deadline - _utc_now()).total_seconds()
    planned = list(episodes)
    costs = [
        _required_for_episode(
            episode,
            slow_requests=slow_requests,
            max_pause=max_pause,
            slow_max=slow_max,
            locust_wait_max=locust_wait_max,
            challenge_timeout=challenge_timeout,
        )
        for episode in planned
    ]
    required = sum(costs)
    if available < required:
        if profile == "dev":
            planned = _dev_subset(planned, available, costs)
            costs = [
                _required_for_episode(
                    episode,
                    slow_requests=slow_requests,
                    max_pause=max_pause,
                    slow_max=slow_max,
                    locust_wait_max=locust_wait_max,
                    challenge_timeout=challenge_timeout,
                )
                for episode in planned
            ]
            required = sum(costs)
        else:
            raise RuntimeError(
                f"finestra insufficiente per {len(planned)} episodi ({mode}): "
                f"richiesti {required:.0f}s, disponibili {available:.0f}s "
                f"(ATTACK_DEADLINE_UTC={_stamp(deadline)})"
            )

    network, hosts = _ip_pool_cidr()
    needs_locust = any(episode.shared_ip for episode in planned)
    active_locust_ips = _load_locust_ips(run, network) if needs_locust else []
    plan = _assign_ips(planned, seed, network, hosts, active_locust_ips)

    out_dir = Path(os.environ.get("ATTACK_OUT_DIR", "/work/out"))
    attack_log, request_log = _open_logs(out_dir, run)
    request_rows: list[tuple[str, str, str, str, str]] = []

    with attack_log.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(CSV_COLUMNS)
        handle.flush()
        for episode, ip in plan:
            remaining = (deadline - _utc_now()).total_seconds()
            episode_need = _required_for_episode(
                episode,
                slow_requests=slow_requests,
                max_pause=max_pause,
                slow_max=slow_max,
                locust_wait_max=locust_wait_max,
                challenge_timeout=challenge_timeout,
            )
            if remaining < episode_need:
                raise RuntimeError(
                    f"finestra esaurita prima di {episode.id_episodio}: "
                    f"richiesti {episode_need:.0f}s, disponibili {remaining:.0f}s"
                )
            rng = random.Random(f"{seed}:pause:{episode.id_episodio}")
            if episode.history:
                _benign_history(known_paths, base_url, ip, slow_requests, rng)
            start = _utc_now()
            url = f"{base_url}{episode.path}"
            user_agent = _episode_ua(run, episode)
            before = len(request_rows)
            tool_budget = _episode_tool_budget(episode, challenge_timeout)
            timeout_arg = (
                remaining
                if episode.runner == "http"
                else max(0.1, min(remaining, tool_budget))
            )
            _execute(
                episode, url, ip, timeout_arg, user_agent, request_rows, rng,
            )
            if len(request_rows) == before:
                _request_sink_add(request_rows, ip, episode.method, url, user_agent)
            end = _utc_now()
            writer.writerow((
                episode.id_episodio,
                _stamp(start),
                _stamp(end),
                ip,
                episode.strumento,
                episode.tipo_attacco,
                _category_for(episode),
                url,
                episode.famiglia,
                episode.difficolta,
                user_agent,
            ))
            handle.flush()

    _write_request_log(request_log, request_rows)
    print(f"[campagna] registro scritto: {attack_log}", file=sys.stderr)
    print(f"[campagna] registro richieste scritto: {request_log}", file=sys.stderr)


if __name__ == "__main__":
    main()
