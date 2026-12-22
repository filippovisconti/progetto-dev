"""Profili utente Locust esposti a locustfile.py."""

from .acquirente import BuyerUser
from .base import BaseUser
from .distratto import DistractedUser
from .navigatore import NavigatorUser

__all__ = ["BaseUser", "BuyerUser", "DistractedUser", "NavigatorUser"]
