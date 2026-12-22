"""Pool IP Locust condiviso e assegnazione deterministica degli IP agli episodi."""

from __future__ import annotations

import ipaddress
import json
import os
import random
from collections.abc import Sequence
from pathlib import Path

from . import varianti
from .impostazioni import _env, _pattern_name


def _ip_pool_cidr() -> tuple[ipaddress.IPv4Network, list[str]]:
    """Legge il pool unico D26 e restituisce rete e indirizzi utilizzabili."""
    raw = _env("IP_POOL_CIDR")
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise RuntimeError(f"IP_POOL_CIDR non valido: {raw!r} ({exc})") from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise TypeError(f"IP_POOL_CIDR deve essere IPv4: {raw!r}")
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
                    f"episodio {episode.id_episodio} difficile/challenge "
                    "senza IP Locust disponibili"
                )
            ip = shared[shared_index % len(shared)]
            shared_index += 1
        else:
            ip = shuffled_own[own_index % len(shuffled_own)]
            own_index += 1
        assigned.append((episode, ip))
    return assigned
