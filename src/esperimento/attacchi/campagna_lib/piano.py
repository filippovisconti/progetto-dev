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
    _episode_tool_budget,
    _required_for_episode,
)

# La campagna può sforare la deadline fino a un'ora per non scartare episodi
# già pianificati a causa di ritardi contenuti.
RITARDO_MASSIMO_SEC = 3600.0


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


def _matrice_episodi(
    config: ConfigurazioneCampagna,
    cycle: int = 1,
) -> list[varianti.Episodio]:
    """Costruisce un ciclo completo della matrice 4×3×EPISODI_PER_CELLA."""
    return varianti.episodi_matriz(
        config.run,
        config.seed,
        config.known_paths,
        _scan_paths(),
        episodi_per_cella=_env_int("EPISODI_PER_CELLA"),
        cycle=cycle,
    )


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


def _deadline_esecuzione(config: ConfigurazioneCampagna) -> datetime:
    """Deadline di esecuzione con la tolleranza di un'ora oltre la deadline."""
    return config.deadline + timedelta(seconds=RITARDO_MASSIMO_SEC)


def _assert_episode_fits(
    episode: varianti.Episodio,
    remaining: float,
    config: ConfigurazioneCampagna,
) -> bool:
    """True se l'episodio entra nel tempo residuo entro la tolleranza."""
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
    remaining = (_deadline_esecuzione(config) - utc_now()).total_seconds()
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


def _wait_until(
    target: datetime,
    utc_now: Callable[[], datetime],
    sleep: Callable[[float], None],
) -> None:
    """Attende la pausa deterministica pianificata prima dell'episodio."""
    delay = (target - utc_now()).total_seconds()
    if delay > 0:
        sleep(delay)


def _partition_episodes(
    episodes: Sequence[varianti.Episodio],
    parts: int,
) -> list[list[varianti.Episodio]]:
    """Divide gli episodi in blocchi contigui di dimensione quasi uguale."""
    base, extra = divmod(len(episodes), parts)
    chunks: list[list[varianti.Episodio]] = []
    index = 0
    for part in range(parts):
        size = base + (1 if part < extra else 0)
        chunks.append(list(episodes[index:index + size]))
        index += size
    return chunks


def _interleave_episodes(
    primary: Sequence[varianti.Episodio],
    secondary: Sequence[varianti.Episodio],
) -> list[varianti.Episodio]:
    """Alterna due liste preservandone l'ordine per distribuire le prove."""
    merged: list[varianti.Episodio] = []
    pi = si = 0
    np, ns = len(primary), len(secondary)
    while pi < np or si < ns:
        if si < ns and (pi == np or si * np < pi * ns):
            merged.append(secondary[si])
            si += 1
        else:
            merged.append(primary[pi])
            pi += 1
    return merged


def _complete_schedule(
    config: ConfigurazioneCampagna,
    start: datetime,
) -> list[list[tuple[varianti.Episodio, datetime]]]:
    """Piano completo: fasi consecutive con gobuster, challenge e cicli matrice."""
    fasi = config.fasi_campagna
    gobuster = varianti.episodi_generalizzazione(config.run, config.seed)
    challenge = varianti.episodi_challenge(config.run, config.seed)
    gobuster_chunks = _partition_episodes(gobuster, fasi)
    challenge_chunks = _partition_episodes(challenge, fasi)
    # Margine deterministico per garantire l'ultimo episodio entro la deadline.
    cycle_one = _matrice_episodi(config, 1)
    campione = [*gobuster, *challenge, *cycle_one]
    max_cost = max((_episode_cost(e, config) for e in campione), default=0.0)
    span = max(0.0, (config.deadline - start).total_seconds() - max_cost)
    phase_span = span / fasi
    cache: dict[int, list[varianti.Episodio]] = {1: cycle_one}
    next_cycle = 1
    phases: list[list[tuple[varianti.Episodio, datetime]]] = []
    for phase_index in range(fasi):
        phase_start = start + timedelta(seconds=phase_index * phase_span)
        fixed = _interleave_episodes(
            gobuster_chunks[phase_index], challenge_chunks[phase_index]
        )
        used = sum(_episode_cost(e, config) for e in fixed)
        matrix_eps: list[varianti.Episodio] = []
        # Cicli matrice pieni: se il successivo non entra nella fase, resta al
        # ciclo seguente (fase successiva) senza troncamenti parziali.
        while True:
            cycle_eps = cache.get(next_cycle)
            if cycle_eps is None:
                cycle_eps = _matrice_episodi(config, next_cycle)
                cache[next_cycle] = cycle_eps
            cycle_cost = sum(_episode_cost(e, config) for e in cycle_eps)
            if used + cycle_cost > phase_span:
                break
            matrix_eps.extend(cycle_eps)
            used += cycle_cost
            next_cycle += 1
        items = _interleave_episodes(matrix_eps, fixed)
        # Margine per durata episodio e jitter: l'ultima fase non sfora la deadline.
        costo_fase = max((_episode_cost(e, config) for e in items), default=0.0)
        spazio_utile = max(0.0, phase_span - costo_fase)
        slot = spazio_utile * 0.88 / len(items) if items else 0.0
        rng = random.Random(f"{config.seed}:completa-fase:{phase_index + 1}")
        targets = [
            phase_start + timedelta(seconds=index * slot + rng.uniform(0.0, slot * 0.55))
            for index in range(len(items))
        ]
        phases.append(list(zip(items, targets)))
    return phases


def _run_complete(
    config: ConfigurazioneCampagna,
    *,
    utc_now: Callable[[], datetime],
    benign_history: Callable[..., None],
    execute: Callable[..., None],
    sleep: Callable[[float], None],
) -> None:
    """Esegue il piano completo a fasi con checkpoint dei registri."""
    phases = _complete_schedule(config, utc_now())
    all_episodes = [episode for phase in phases for episode, _ in phase]
    network, hosts = _ip_pool_cidr()
    needs_locust = any(episode.shared_ip for episode in all_episodes)
    active_locust_ips = _load_locust_ips(config.run, network) if needs_locust else []
    assigned = _assign_ips(
        all_episodes, config.seed, network, hosts, active_locust_ips
    )
    out_dir = Path(os.environ.get("ATTACK_OUT_DIR", "/work/out"))
    attack_log, request_log = _open_logs(out_dir, config.run)
    request_rows: list[tuple[str, str, str, str, str]] = []
    assigned_iter = iter(assigned)
    stopped = False
    with _write_attack_log(attack_log) as (writer, handle):
        for phase_index, phase in enumerate(phases, start=1):
            for episode, target in phase:
                _, ip = next(assigned_iter)
                _wait_until(target, utc_now, sleep)
                remaining = (_deadline_esecuzione(config) - utc_now()).total_seconds()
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
            if stopped:
                break
            # Checkpoint di fase: registro richieste riscritto e attacchi flushato.
            _write_request_log(request_log, request_rows)
            handle.flush()
            print(
                f"[campagna] fase {phase_index}/{len(phases)} completata: "
                f"{len(request_rows)} richieste, deadline {_stamp(config.deadline)}",
                file=sys.stderr,
            )
    _write_request_log(request_log, request_rows)
    print(f"[campagna] registro scritto: {attack_log}", file=sys.stderr)
    print(
        f"[campagna] registro richieste scritto: {request_log}",
        file=sys.stderr,
    )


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
    _run_complete(
        config,
        utc_now=utc_now,
        benign_history=benign_history,
        execute=execute,
        sleep=sleep,
    )


if __name__ == "__main__":
    main()
