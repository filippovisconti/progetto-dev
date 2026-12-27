"""Wrapper degli strumenti di attacco, budget temporali e subset dev."""

from __future__ import annotations

import csv
import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence

from . import varianti
from .episodi import _url_path
from .impostazioni import PACKAGE_DIR, SCRIPT_DIR, _env, _env_float
from .intercettore import Intercettore
from .registri import REQUEST_COLUMNS


def _wrapper_command(
    episode: varianti.Episodio,
    url: str,
    ip: str,
    env: dict[str, str],
) -> tuple[list[str], str | None]:
    """Costruisce il comando dello strumento e prepara il log temporaneo se serve."""
    if episode.runner.endswith(".py"):
        command = [
            sys.executable,
            str(PACKAGE_DIR / episode.runner),
            url,
            ip,
            episode.challenge_group,
            episode.challenge_slug,
        ]
        fd, tmp_log = tempfile.mkstemp(prefix="richieste-challenge-", suffix=".csv")
        os.close(fd)
        env["CHALLENGE_REQUEST_LOG_FILE"] = tmp_log
        return command, tmp_log
    command = [str(SCRIPT_DIR / episode.runner), url, ip]
    if episode.runner == "gobuster.sh":
        command.append(_env("GOBUSTER_WORDLIST_PATH"))
    elif episode.runner == "ffuf.sh":
        command.append(_env("WORDLIST_PATH"))
    elif episode.runner == "sqlmap.sh" and episode.payload:
        command.append(episode.payload)
    return command, None


def _run_tool(
    episode: varianti.Episodio,
    command: list[str],
    env: dict[str, str],
    timeout: float,
) -> None:
    """Lancia lo strumento e logga exit code o timeout senza interrompere la campagna."""
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
        if result.returncode != 0:
            print(
                f"[campagna] {episode.runner} exit={result.returncode}: "
                f"{result.stderr.strip()[:300]}",
                file=sys.stderr,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[campagna] {episode.runner} non completato: {exc}", file=sys.stderr)


def _collect_tool_requests(
    tmp_log: str | None,
    request_sink: list[tuple[str, str, str, str, str]] | None,
    episode: varianti.Episodio,
    ip: str,
    url: str,
    user_agent: str,
) -> None:
    """Raccoglie le richieste della challenge dal log temporaneo, senza righe sintetiche."""
    if tmp_log is not None:
        try:
            with open(tmp_log, newline="", encoding="utf-8") as handle:
                reader = csv.reader(handle)
                for row in reader:
                    if not row or row == list(REQUEST_COLUMNS):
                        continue
                    if len(row) == len(REQUEST_COLUMNS) and request_sink is not None:
                        request_sink.append(tuple(row))  # type: ignore[arg-type]
        except OSError:
            pass
        try:
            os.unlink(tmp_log)
        except OSError:
            pass


def _wrapper_shell(
    episode: varianti.Episodio,
    url: str,
    ip: str,
    timeout: float,
    user_agent: str,
    request_sink: list[tuple[str, str, str, str, str]] | None,
    env: dict[str, str],
) -> None:
    """Intercetta lo strumento CLI sul proxy locale: normalizza UA/XFF e logga."""
    # Il proxy inoltra solo verso il TARGET_URL reale; allo strumento serve un
    # bersaglio locale con lo stesso path/query, altrimenti userebbe l'host esterno.
    target_url = _env("TARGET_URL")
    with Intercettore(target_url, ip, user_agent, request_sink, timeout) as proxy_url:
        env["TARGET_URL"] = proxy_url
        tool_url = f"{proxy_url}{_url_path(url)}"
        command, _ = _wrapper_command(episode, tool_url, ip, env)
        _run_tool(episode, command, env, timeout)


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
    if episode.runner.endswith(".sh"):
        _wrapper_shell(episode, url, ip, timeout, user_agent, request_sink, env)
        return
    command, tmp_log = _wrapper_command(episode, url, ip, env)
    try:
        _run_tool(episode, command, env, timeout)
    finally:
        _collect_tool_requests(tmp_log, request_sink, episode, ip, url, user_agent)


def _episode_tool_budget(episode: varianti.Episodio, challenge_timeout: float) -> float:
    """Tetto wall-clock del singolo strumento, da config.env."""
    if episode.runner == "sqlmap.sh":
        return _env_float("SQLMAP_MAX_DURATION_SEC")
    if episode.runner == "nikto.sh":
        return _env_float("NIKTO_MAX_DURATION_SEC")
    if episode.runner == "gobuster.sh":
        return _env_float("GOBUSTER_MAX_DURATION_SEC")
    if episode.runner in ("ffuf.sh", "challenges.py"):
        return challenge_timeout
    return 0.0


def _required_for_episode(
    episode: varianti.Episodio,
    *,
    history_requests: int,
    max_pause: float,
    slow_max: float,
    locust_wait_max: float,
    challenge_timeout: float,
) -> float:
    """Tetto deterministico di un singolo episodio (pause + limite strumento)."""
    total = 0.0
    if episode.history:
        total += max(0, history_requests - 1) * locust_wait_max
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
    history_requests: int,
    max_pause: float,
    slow_max: float,
    locust_wait_max: float,
    challenge_timeout: float,
) -> float:
    """Tempo massimo deterministico richiesto dal piano (pause + limiti strumenti)."""
    return sum(
        _required_for_episode(
            episode,
            history_requests=history_requests,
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
