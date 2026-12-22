"""Entrypoint per `python3 -m src.valutazione`."""
from __future__ import annotations

from .esecuzione import main

if __name__ == "__main__":
    raise SystemExit(main())
