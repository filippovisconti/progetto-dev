"""Piano deterministico della campagna, ciclo per-episodio e CLI."""

from __future__ import annotations

import os
import random
import sys
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path

from . import varianti
from .episodi import (
    _benign_history,
    _category_for,
    _episode_ua,
    _execute,
    _request_sink_add,
)
from .identita import _assign_ips, _ip_pool_cidr, _load_locust_ips
from .impostazioni import (
    SCRIPT_DIR,
    ConfigurazioneCampagna,
    _env_int,
    _stamp,
    _utc_now,
    carica_configurazione,
)
from .registri import (
    _attack_row,
    _open_logs,
    _write_attack_log,
    _write_request_log,
)
from .strumenti import (
    _dev_subset,
    _episode_tool_budget,
    _required_for_episode,
)


def _scan_paths() -> tuple[str, ...]:
    """Percorsi nuovi per lo scanning difficile dalla wordlist versionata."""
    candidates = []
    wordlist_env = os.environ.get("WORDLIST_PATH", "").strip()
    if wordlist_env:
        candidates.append(Path(wordlist_env))
    candidates.append(SCRIPT_DIR / "wordlist.txt")
    for path in candidates:
        if path.is_file():
            words = [
                line.strip()
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            if words:
                return tuple(f"/{word}" for word in words)
    return varianti.DEFAULT_SCAN_PATHS


def _build_episodes(config: ConfigurazioneCampagna) -> list[varianti.Episodio]:
    """Costruisce gli episodi matrice o challenge secondo ATTACK_MODE."""
    if config.mode == "matrice":
        return varianti.episodi_matriz(
            config.run,
            config.seed,
            config.known_paths,
            _scan_paths(),
            episodi_per_cella=_env_int("EPISODI_PER_CELLA"),
        )
    return varianti.episodi_challenge(config.run, config.seed)


def _episode_cost(episode: varianti.Episodio, config: ConfigurazioneCampagna) -> float:
    """Tetto temporale deterministico del singolo episodio."""
    return _required_for_episode(
        episode,
        history_requests=config.history_requests,
        max_pause=config.max_pause,
        slow_max=config.slow_max,
        locust_wait_max=config.locust_wait_max,
        challenge_timeout=config.challenge_timeout,
    )


def _plan_episodes(
    episodes: Sequence[varianti.Episodio],
    available: float,
    config: ConfigurazioneCampagna,
) -> list[varianti.Episodio]:
    """Verifica la finestra e applica la riduzione esplicita del profilo dev."""
    planned = list(episodes)
    costs = [_episode_cost(episode, config) for episode in planned]
    required = sum(costs)
    if available >= required:
        return planned
    if config.profile != "dev":
        raise RuntimeError(
            f"finestra insufficiente per {len(planned)} episodi ({config.mode}): "
            f"richiesti {required:.0f}s, disponibili {available:.0f}s "
            f"(ATTACK_DEADLINE_UTC={_stamp(config.deadline)})"
        )
    return _dev_subset(planned, available, costs)


def _timeout_arg(
    episode: varianti.Episodio,
    remaining: float,
    config: ConfigurazioneCampagna,
) -> float:
    """Timeout effettivo dello strumento entro la finestra residua."""
    if episode.runner == "http":
        return remaining
    tool_budget = _episode_tool_budget(episode, config.challenge_timeout)
    return max(0.1, min(remaining, tool_budget))


def _assert_episode_fits(
    episode: varianti.Episodio,
    remaining: float,
    config: ConfigurazioneCampagna,
) -> None:
    """Evita di iniziare un episodio che non entra nella finestra residua."""
    episode_need = _episode_cost(episode, config)
    if remaining < episode_need:
        raise RuntimeError(
            f"finestra esaurita prima di {episode.id_episodio}: "
            f"richiesti {episode_need:.0f}s, disponibili {remaining:.0f}s"
        )


def _add_fallback_request(
    episode: varianti.Episodio,
    ip: str,
    url: str,
    user_agent: str,
    request_rows: list[tuple[str, str, str, str, str]],
    before: int,
    utc_now: Callable[[], datetime],
) -> None:
    """Registra la richiesta dell'episodio se lo strumento non ha prodotto righe."""
    if len(request_rows) != before:
        return
    _request_sink_add(
        request_rows,
        ip,
        episode.method,
        url,
        user_agent,
        timestamp=_stamp(utc_now()),
    )


def _run_episode(
    episode: varianti.Episodio,
    ip: str,
    config: ConfigurazioneCampagna,
    request_rows: list[tuple[str, str, str, str, str]],
    *,
    utc_now: Callable[[], datetime],
    benign_history: Callable[..., None],
    execute: Callable[..., None],
) -> tuple[datetime, datetime, str, str]:
    """Esegue un episodio del piano con storia benigna e ne restituisce gli estremi."""
    remaining = (config.deadline - utc_now()).total_seconds()
    _assert_episode_fits(episode, remaining, config)
    rng = random.Random(f"{config.seed}:pause:{episode.id_episodio}")
    if episode.history:
        benign_history(
            config.known_paths,
            config.base_url,
            ip,
            config.history_requests,
            rng,
        )
    start = utc_now()
    url = f"{config.base_url}{episode.path}"
    user_agent = _episode_ua(config.run, episode)
    before = len(request_rows)
    timeout_arg = _timeout_arg(episode, remaining, config)
    execute(episode, url, ip, timeout_arg, user_agent, request_rows, rng)
    _add_fallback_request(
        episode,
        ip,
        url,
        user_agent,
        request_rows,
        before,
        utc_now,
    )
    return start, utc_now(), url, user_agent


def main(
    *,
    utc_now: Callable[[], datetime] | None = None,
    benign_history: Callable[..., None] | None = None,
    execute: Callable[..., None] | None = None,
) -> None:
    """Esegue il piano deterministico completo entro la deadline e scrive i registri."""
    if utc_now is None:
        utc_now = _utc_now
    if benign_history is None:
        benign_history = _benign_history
    if execute is None:
        execute = _execute
    config = carica_configurazione()
    episodes = _build_episodes(config)
    available = (config.deadline - utc_now()).total_seconds()
    planned = _plan_episodes(episodes, available, config)
    network, hosts = _ip_pool_cidr()
    needs_locust = any(episode.shared_ip for episode in planned)
    active_locust_ips = _load_locust_ips(config.run, network) if needs_locust else []
    plan = _assign_ips(planned, config.seed, network, hosts, active_locust_ips)
    out_dir = Path(os.environ.get("ATTACK_OUT_DIR", "/work/out"))
    attack_log, request_log = _open_logs(out_dir, config.run)
    request_rows: list[tuple[str, str, str, str, str]] = []
    with _write_attack_log(attack_log) as (writer, handle):
        for episode, ip in plan:
            start, end, url, user_agent = _run_episode(
                episode,
                ip,
                config,
                request_rows,
                utc_now=utc_now,
                benign_history=benign_history,
                execute=execute,
            )
            writer.writerow(
                _attack_row(
                    episode,
                    ip,
                    start,
                    end,
                    url,
                    user_agent,
                    _category_for(episode),
                )
            )
            handle.flush()
    _write_request_log(request_log, request_rows)
    print(f"[campagna] registro scritto: {attack_log}", file=sys.stderr)
    print(
        f"[campagna] registro richieste scritto: {request_log}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
