#!/usr/bin/env python3
"""Verifica log JSON, X-Forwarded-For e $request_body contro Juice Shop reale.

Uso:
  docker compose --env-file config/config.env up -d juice-shop nginx
  python3 -m src.admin.strumenti.verifica_log
"""

from __future__ import annotations

import sys

from .verifiche_log.ambiente import (
    HEX_ESCAPE_RE,
    REQUIRED_FIELDS,
    VERIFY_IP,
    get_nginx_network,
    load_config,
    run_cmd,
)
from .verifiche_log.cli import main
from .verifiche_log.controlli import estrai_voci, valida_voci
from .verifiche_log.richieste import build_test_requests, send_requests_from_network

__all__ = [
    "HEX_ESCAPE_RE",
    "REQUIRED_FIELDS",
    "VERIFY_IP",
    "build_test_requests",
    "estrai_voci",
    "get_nginx_network",
    "load_config",
    "main",
    "run_cmd",
    "send_requests_from_network",
    "valida_voci",
]

if __name__ == "__main__":
    sys.exit(main())
