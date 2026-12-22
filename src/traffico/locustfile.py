"""Entrypoint Locust del traffico normale per OWASP Juice Shop.

I tre profili (NavigatorUser, BuyerUser, DistractedUser) e lo stato comune stanno
nel package locale `traffico_normale`, accanto a questo file.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Locust carica `-f /mnt/locust/locustfile.py`: la directory del file va in sys.path
# per rendere importabile il package locale accanto a questo entrypoint.
_BASE_DIR = str(Path(__file__).resolve().parent)
if _BASE_DIR not in sys.path:
    sys.path.insert(0, _BASE_DIR)

from traffico_normale.utenti import (
    BaseUser,
    BuyerUser,
    DistractedUser,
    NavigatorUser,
)

__all__ = ["BaseUser", "BuyerUser", "DistractedUser", "NavigatorUser"]
