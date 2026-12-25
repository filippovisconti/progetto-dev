#!/usr/bin/env python3
"""Lettura condivisa di config/config.env per gli helper Python lanciati sull'host."""

from __future__ import annotations

from pathlib import Path


def load_config(config_path: Path) -> dict[str, str]:
    """Carica le coppie KEY=VALUE da config/config.env ignorando commenti e righe vuote."""
    if not config_path.is_file():
        raise FileNotFoundError(f"File di configurazione non trovato: {config_path}")

    config: dict[str, str] = {}
    for raw_line in config_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        config[key.strip()] = value.strip()
    return config
