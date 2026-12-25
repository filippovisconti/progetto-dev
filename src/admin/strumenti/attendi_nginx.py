#!/usr/bin/env python3
"""Attende che TARGET_URL risponda con HTTP < 500 sulla rete isolata.

Eseguito via stdin nel container Python effimero di 01_genera_traffico.sh:
  python - <url> <timeout_sec> <poll_sec> < src/admin/strumenti/attendi_nginx.py
"""

from __future__ import annotations

import argparse
import sys
import time
import urllib.error
import urllib.request

HTTP_TIMEOUT_SEC = 5


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Legge URL, timeout complessivo e intervallo di polling in secondi."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("timeout_sec", type=float)
    parser.add_argument("poll_sec", type=float)
    return parser.parse_args(argv)


def attendi_pronto(url: str, timeout_sec: float, poll_sec: float) -> int:
    """Ripete la GET finché lo stack non risponde entro il timeout."""
    deadline = time.monotonic() + timeout_sec
    last_error = "nessun tentativo"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=HTTP_TIMEOUT_SEC) as response:
                if response.getcode() < 500:
                    print(f"OK    {url} -> HTTP {response.getcode()}")
                    return 0
        except (urllib.error.URLError, OSError) as exc:
            last_error = str(exc)
        time.sleep(poll_sec)
    print(
        f"ERRORE: {url} non pronto entro {timeout_sec:.0f}s "
        f"(ultimo errore: {last_error})",
        file=sys.stderr,
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return attendi_pronto(args.url, args.timeout_sec, args.poll_sec)


if __name__ == "__main__":
    sys.exit(main())
