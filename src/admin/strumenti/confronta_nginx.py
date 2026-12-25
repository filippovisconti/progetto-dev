#!/usr/bin/env python3
"""Confronta i valori di config/config.env con le direttive attive di deploy/nginx/nginx.conf."""

from __future__ import annotations

import re
import sys
from pathlib import Path

from .config_host import load_config

NGINX_CONF_RELATIVE = Path("deploy/nginx/nginx.conf")
SIZE_MULTIPLIERS = {"k": 1024, "m": 1048576}
NUMBER_RE = re.compile(r"[0-9]+")


def nginx_value(conf_text: str, key: str) -> str:
    """Primo argomento di una direttiva attiva di nginx.conf (commenti esclusi)."""
    for raw_line in conf_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if fields[0] == key:
            value = fields[1] if len(fields) > 1 else ""
            return value.removesuffix(";")
    return ""


def size_to_bytes(raw: str) -> int:
    """Converte un valore con suffisso k/m (case-insensitive) in byte."""
    suffix = raw[-1:].lower()
    if suffix in SIZE_MULTIPLIERS:
        number = raw[:-1]
        multiplier = SIZE_MULTIPLIERS[suffix]
    else:
        number = raw
        multiplier = 1
    if NUMBER_RE.fullmatch(number) is None:
        raise ValueError(f'ERRORE: dimensione non valida "{raw}"')
    return int(number) * multiplier


def confronta(repo_root: Path) -> int:
    """Esegue i controlli di coerenza e restituisce 0 se coerenti, 1 altrimenti."""
    config = load_config(repo_root / "config" / "config.env")
    conf_path = repo_root / NGINX_CONF_RELATIVE
    conf_text = conf_path.read_text(encoding="utf-8")
    mismatches = 0

    def check_match(label: str, expected: str, found: str) -> None:
        nonlocal mismatches
        if expected == found:
            print(f"OK    {label} = {expected}")
        else:
            print(
                f"ERRORE {label}: config.env={expected}, "
                f"{NGINX_CONF_RELATIVE.as_posix()}={found}",
                file=sys.stderr,
            )
            mismatches += 1

    check_match(
        "set_real_ip_from (DOCKER_INTERNAL_SUBNET)",
        config["DOCKER_INTERNAL_SUBNET"],
        nginx_value(conf_text, "set_real_ip_from"),
    )
    check_match(
        "listen (TARGET_PORT)",
        config["TARGET_PORT"],
        nginx_value(conf_text, "listen"),
    )

    # Valore letterale della direttiva, non un parametro di config.env.
    real_ip_header = nginx_value(conf_text, "real_ip_header")
    if real_ip_header == "X-Forwarded-For":
        print("OK    real_ip_header = X-Forwarded-For")
    else:
        print(
            f"ERRORE real_ip_header: atteso X-Forwarded-For, "
            f"{NGINX_CONF_RELATIVE.as_posix()}={real_ip_header}",
            file=sys.stderr,
        )
        mismatches += 1

    buffer_config = config["CLIENT_BODY_BUFFER_SIZE"]
    buffer_nginx = nginx_value(conf_text, "client_body_buffer_size")
    check_match(
        "client_body_buffer_size (CLIENT_BODY_BUFFER_SIZE)",
        buffer_config,
        buffer_nginx,
    )
    check_match(
        "client_max_body_size (CLIENT_MAX_BODY_SIZE)",
        config["CLIENT_MAX_BODY_SIZE"],
        nginx_value(conf_text, "client_max_body_size"),
    )
    check_match(
        "access_log (NGINX_ACCESS_LOG)",
        config["NGINX_ACCESS_LOG"],
        nginx_value(conf_text, "access_log"),
    )

    max_log_bytes = config["MAX_BODY_LOG_BYTES"]
    try:
        buffer_bytes = size_to_bytes(buffer_config)
        nginx_buffer_bytes = size_to_bytes(buffer_nginx) if buffer_nginx else None
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    if (
        str(buffer_bytes) == max_log_bytes
        and nginx_buffer_bytes is not None
        and str(nginx_buffer_bytes) == max_log_bytes
    ):
        print(
            f"OK    client_body_buffer_size = {buffer_bytes} byte (MAX_BODY_LOG_BYTES)"
        )
    else:
        nginx_bytes_text = "" if nginx_buffer_bytes is None else str(nginx_buffer_bytes)
        print(
            f"ERRORE buffer: config.env CLIENT_BODY_BUFFER_SIZE={buffer_config} "
            f"({buffer_bytes} byte), MAX_BODY_LOG_BYTES={max_log_bytes} byte, "
            f"{NGINX_CONF_RELATIVE.as_posix()}={buffer_nginx} ({nginx_bytes_text} byte)",
            file=sys.stderr,
        )
        mismatches += 1

    if mismatches != 0:
        print(
            f"ERRORE: {mismatches} divergenze tra config.env e "
            f"{NGINX_CONF_RELATIVE.as_posix()}; correggere prima di proseguire.",
            file=sys.stderr,
        )
        return 1
    return 0


def main() -> int:
    repo_root = Path(__file__).resolve().parents[3]
    return confronta(repo_root)


if __name__ == "__main__":
    sys.exit(main())
