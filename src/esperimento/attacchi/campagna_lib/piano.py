"""Piano deterministico della campagna, ciclo per-episodio e CLI."""

from __future__ import annotations

import os
import random
import sys
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from pathlib import Path

from . import varianti
from .episodi import (
    _benign_history,
    _category_for,
    _episode_ua,
    _execute,
)
from .identita import _assign_ips, _ip_pool_cidr, _load_locust_ips
from .impostazioni import (
    PACKAGE_DIR,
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
    candidates.append(PACKAGE_DIR / "wordlist.txt")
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


def _build_episodes(
    config: ConfigurazioneCampagna,
    cycle: int = 1,
) -> list[varianti.Episodio]:
    """Costruisce gli episodi matrice, challenge o generalizzazione."""

    if config.mode == "matrice":
        return varianti.episodi_matriz(
            config.run,
            config.seed,
            config.known_paths,
            _scan_paths(),
            episodi_per_cella=_env_int("EPISODI_PER_CELLA"),
            cycle=cycle,
        )
    if config.mode == "generalizzazione":
        return varianti.episodi_generalizzazione(config.run, config.seed)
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
) -> bool:
    """True se l'episodio entra nella finestra residua (stop pulito altrimenti)."""
    return remaining >= _episode_cost(episode, config)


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
    timeout_arg = _timeout_arg(episode, remaining, config)
    execute(episode, url, ip, timeout_arg, user_agent, request_rows, rng)
    return start, utc_now(), url, user_agent


def _challenge_schedule(
    episodes: Sequence[varianti.Episodio],
    start: datetime,
    config: ConfigurazioneCampagna,
) -> list[datetime]:
    """Distribuisce gli episodi challenge/generalizzazione nella finestra con pause seedate."""
    if not episodes:
        return []
    max_cost = max(_episode_cost(episode, config) for episode in episodes)
    usable = (config.deadline - start).total_seconds() - max_cost
    if usable <= 0:
        return [start for _ in episodes]
    # Lasciamo ~12% della finestra come margine per jitter e tempi reali,
    # cosi l'ultimo episodio resta prima di planned_end_utc - margine.
    span = usable * 0.88
    slot = span / len(episodes)
    rng = random.Random(f"{config.seed}:challenge-schedule")
    targets: list[datetime] = []
    for index in range(len(episodes)):
        offset = index * slot + rng.uniform(0.0, slot * 0.55)
        targets.append(start + timedelta(seconds=offset))
    return targets


def _wait_until(
    target: datetime,
    utc_now: Callable[[], datetime],
    sleep: Callable[[float], None],
) -> None:
    """Attende la pausa deterministica pianificata prima dell'episodio."""
    delay = (target - utc_now()).total_seconds()
    if delay > 0:
        sleep(delay)


def main(
    *,
    utc_now: Callable[[], datetime] | None = None,
    benign_history: Callable[..., None] | None = None,
    execute: Callable[..., None] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> None:
    """Esegue il piano deterministico completo entro la deadline e scrive i registri."""
    if utc_now is None:
        utc_now = _utc_now
    if benign_history is None:
        benign_history = _benign_history
    if execute is None:
        execute = _execute
    if sleep is None:
        sleep = time.sleep
    config = carica_configurazione()
    episodes = _build_episodes(config, 1)
    available = (config.deadline - utc_now()).total_seconds()
    planned = _plan_episodes(episodes, available, config)
    # In challenge e generalizzazione le prove vanno distribuite nella finestra
    # utile, non concentrate in pochi secondi; la matrice mantiene i suoi cicli pieni.
    scheduled_targets: list[datetime] = []
    if config.mode in ("challenge", "generalizzazione"):
        scheduled_targets = _challenge_schedule(planned, utc_now(), config)
    # D15: in matrice si ripetono cicli pieni fino ad ATTACK_DEADLINE_UTC (già
    # planned_end_utc - ATTACK_END_MARGIN_*), con nuovi ID e seed per ciclo.
    # Una riduzione esplicita dev resta un subset singolo, non un ciclo pieno.
    repeat_cycles = config.mode == "matrice" and len(planned) == len(episodes)
    network, hosts = _ip_pool_cidr()
    needs_locust = any(episode.shared_ip for episode in planned)
    active_locust_ips = _load_locust_ips(config.run, network) if needs_locust else []
    out_dir = Path(os.environ.get("ATTACK_OUT_DIR", "/work/out"))
    attack_log, request_log = _open_logs(out_dir, config.run)
    request_rows: list[tuple[str, str, str, str, str]] = []
    cycle_episodes = planned
    cycle = 1
    with _write_attack_log(attack_log) as (writer, handle):
        while True:
            plan = _assign_ips(
                cycle_episodes, config.seed, network, hosts, active_locust_ips
            )
            stopped = False
            for index, (episode, ip) in enumerate(plan):
                if scheduled_targets:
                    _wait_until(scheduled_targets[index], utc_now, sleep)
                remaining = (config.deadline - utc_now()).total_seconds()
                if not _assert_episode_fits(episode, remaining, config):
                    stopped = True
                    break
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
            if stopped or not repeat_cycles:
                break
            cycle += 1
            cycle_episodes = _build_episodes(config, cycle)
    _write_request_log(request_log, request_rows)
    print(f"[campagna] registro scritto: {attack_log}", file=sys.stderr)
    print(
        f"[campagna] registro richieste scritto: {request_log}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
