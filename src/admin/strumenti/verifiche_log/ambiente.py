#!/usr/bin/env python3
"""Ambiente Docker, config/config.env e comandi di sistema per verifica_log.py."""

from __future__ import annotations

import json
import re
import subprocess

from ..config_host import load_config

REQUIRED_FIELDS = {
    "timestamp",
    "ip",
    "method",
    "uri",
    "status",
    "bytes_sent",
    "user_agent",
    "request_time",
    "request_id",
    "body",
}

# Stessa sanificazione prevista in src/esperimento/dataset.py per eventuali byte binari \xNN di Nginx
HEX_ESCAPE_RE = re.compile(r"(?<!\\)\\x([0-9a-fA-F]{2})")
# IP dedicato alle verifiche, fuori dal pool IP_POOL_CIDR (TEST-NET-1, RFC 5737)
VERIFY_IP = "192.0.2.10"


def run_cmd(
    cmd: list[str], stdin_data: str | None = None
) -> subprocess.CompletedProcess[str]:
    """Esegue un comando di sistema con gestione esplicita degli errori."""
    result = subprocess.run(
        cmd,
        input=stdin_data,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Comando fallito ({' '.join(cmd)}):\nSTDOUT: {result.stdout}\nSTDERR: {result.stderr}"
        )
    return result


def get_nginx_network(container_name: str) -> str:
    """Ricava il nome effettivo della rete Docker a cui è collegato nginx."""
    res = run_cmd(
        [
            "docker",
            "inspect",
            container_name,
            "--format",
            "{{json .NetworkSettings.Networks}}",
        ]
    )
    networks = json.loads(res.stdout.strip())
    if not networks:
        raise RuntimeError(
            f"Il container '{container_name}' non è collegato ad alcuna rete Docker."
        )
    names = sorted(networks.keys())
    # Con due reti (lab_net e shop_net) il container di prova deve stare su lab_net:
    # solo lì la sorgente rientra in set_real_ip_from e l'IP di verifica resta intatto.
    for name in names:
        if name.endswith("lab_net"):
            return name
    raise RuntimeError(
        f"Il container '{container_name}' non è collegato a una rete lab_net "
        f"(reti trovate: {names}); set_real_ip_from copre solo DOCKER_INTERNAL_SUBNET."
    )


__all__ = [
    "HEX_ESCAPE_RE",
    "REQUIRED_FIELDS",
    "VERIFY_IP",
    "get_nginx_network",
    "load_config",
    "run_cmd",
]
