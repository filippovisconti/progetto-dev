"""Esecuzione HTTP degli episodi, storia benigna e risposte del registro richieste."""

from __future__ import annotations

import random
import sys
import time
from collections.abc import Callable, Sequence
from datetime import datetime
from urllib.parse import urlsplit

import requests

from . import varianti
from .impostazioni import (
    CATEGORY,
    CHALLENGE_CATEGORY,
    _env_float,
    _env_int,
    _stamp,
    _utc_now,
)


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


def _pause(
    rng: random.Random,
    minimum: float,
    maximum: float,
    deadline: datetime | None = None,
) -> None:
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
            requests.post(
                url,
                data=payload,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
            )
        elif upper == "DELETE":
            requests.delete(url, headers=headers, timeout=timeout, allow_redirects=False)
        elif upper == "PUT":
            if payload:
                headers["Content-Type"] = "application/json"
            requests.put(
                url,
                data=payload or None,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
            )
        else:
            requests.get(url, headers=headers, timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        print(
            f"[campagna] richiesta {upper} {url} non completata: {exc}",
            file=sys.stderr,
        )


def _request_sink_add(
    sink: list[tuple[str, str, str, str, str]] | None,
    ip: str,
    method: str,
    url: str,
    user_agent: str,
    timestamp: str | None = None,
) -> None:
    """Aggiunge una riga al registro richieste d'attacco (non alla storia benigna)."""
    if sink is None:
        return
    if timestamp is None:
        timestamp = _stamp(_utc_now())
    sink.append((timestamp, ip, method.upper(), _url_path(url), user_agent))


def _request_for_index(
    episode: varianti.Episodio,
    url: str,
    base_prefix: str,
    base_path: str,
    index: int,
) -> tuple[str, str]:
    """URL e payload della richiesta index: variazioni o fallback storico."""
    if episode.variazioni:
        variation_path, payload = episode.variazioni[index]
        return f"{base_prefix}{variation_path}", payload
    if (
        episode.slow
        and episode.famiglia == "accesso-idor"
        and base_path.rsplit("/", 1)[-1].isdigit()
    ):
        head, tail = base_path.rsplit("/", 1)
        return f"{base_prefix}{head}/{int(tail) + index}", episode.payload
    return url, episode.payload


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
    base_prefix = url.removesuffix(base_path)
    for index in range(count):
        request_url, request_payload = _request_for_index(
            episode, url, base_prefix, base_path, index
        )
        _send_http(
            episode.method,
            request_url,
            ip,
            min(remaining_timeout, http_timeout),
            user_agent,
            request_payload,
        )
        _request_sink_add(request_sink, ip, episode.method, request_url, user_agent)
        if index < count - 1:
            if episode.slow:
                _pause(rng, slow_min, slow_max)
            elif episode.difficolta == "media":
                _pause(rng, min_pause, max_pause)
            # facile/burst: richieste ravvicinate senza attesa.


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
        from .strumenti import _wrapper

        _wrapper(episode, url, ip, timeout, user_agent, request_sink)


def _benign_history(
    known_paths: Sequence[str],
    base_url: str,
    ip: str,
    count: int,
    rng: random.Random,
    *,
    pause: Callable[[random.Random, float, float], None] | None = None,
) -> None:
    """Storia normale dello stesso IP prima dell'episodio: nessun UA d'attacco."""
    if count <= 0 or not known_paths:
        return
    waits_min = _env_float("LOCUST_WAIT_MIN_SEC")
    waits_max = _env_float("LOCUST_WAIT_MAX_SEC")
    if waits_min < 0 or waits_max < waits_min:
        raise RuntimeError(f"pause Locust non valide: MIN={waits_min}, MAX={waits_max}")
    if pause is None:
        pause = _pause
    timeout = _env_float("CHALLENGE_TIMEOUT_SEC")
    for index in range(count):
        path = rng.choice(tuple(known_paths))
        _send_http("GET", f"{base_url}{path}", ip, timeout, user_agent="")
        if index < count - 1:
            pause(rng, waits_min, waits_max)
