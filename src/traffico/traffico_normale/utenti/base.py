"""Utente Locust di base: host, IP simulato, RNG, attese e rumore condiviso."""

from __future__ import annotations

import logging
import random
from typing import Any

from locust import HttpUser, task

from .. import catalogo
from ..identita import allocate_user_slot
from ..impostazioni import (
    IDLE_MAX_SEC,
    IDLE_MIN_SEC,
    IDLE_PROB,
    NOISE_WEIGHT,
    PACE_MAX,
    PACE_MIN,
    SEED,
    TARGET_URL,
    WAIT_MAX_SEC,
    WAIT_MIN_SEC,
)

logger = logging.getLogger(__name__)


class BaseUser(HttpUser):
    """Parte comune: host, IP simulato, RNG per utente e tempi di attesa."""

    abstract = True
    host = TARGET_URL

    def wait_time(self) -> float:
        # Ogni utente ha il proprio ritmo; ogni tanto si concede una pausa lunga.
        if self.rng.random() < IDLE_PROB:
            return self.rng.uniform(IDLE_MIN_SEC, IDLE_MAX_SEC)
        # Attesa pescata dal generatore dell'utente: comportamento riproducibile per utente.
        return self.rng.uniform(WAIT_MIN_SEC, WAIT_MAX_SEC) * self.pace

    def on_start(self) -> None:
        self.index, self.ip = allocate_user_slot()
        # Generatore deterministico per utente, indipendente dall'interleaving dei greenlet.
        self.rng = random.Random(f"{SEED}:{self.index}")
        # Ritmo fisso della sessione (es. utente più o meno veloce).
        self.pace = self.rng.uniform(PACE_MIN, PACE_MAX)
        # X-Forwarded-For resta fisso per tutta la sessione: Nginx lo promuove a $remote_addr.
        self.client.headers["X-Forwarded-For"] = self.ip
        self.product_ids: list[int] = []
        self._products_loaded = False

    def _ensure_products(self) -> list[int]:
        """Carica una volta la lista prodotti per scegliere id realistici."""
        if self._products_loaded:
            return self.product_ids
        response = self.client.get("/api/Products")
        if response.status_code != 200:
            logger.warning("lista prodotti non disponibile: HTTP %s", response.status_code)
            return self.product_ids
        try:
            payload = response.json()
            self.product_ids = [
                int(item["id"])
                for item in payload.get("data", [])
                if isinstance(item, dict) and "id" in item
            ]
            self._products_loaded = bool(self.product_ids)
        except (ValueError, TypeError, KeyError) as exc:
            logger.warning("lista prodotti non interpretabile: %s", exc)
        return self.product_ids

    def _pick_product_id(
        self,
        exclude: set[int] | None = None,
        allowed: set[int] | None = None,
    ) -> int | None:
        return catalogo.pick_product_id(self._ensure_products(), self.rng, exclude, allowed)

    def _search(self) -> None:
        path = catalogo.search_path(self.rng.choice(catalogo.SEARCH_TERMS))
        self.client.get(path, name="GET /rest/products/search")

    @task(NOISE_WEIGHT)
    def noise(self) -> None:
        """Rumore condiviso: 404/ricerche vuote scelte dall'rng."""
        self._noise_request()

    def _noise_request(self) -> None:
        # Rumore condiviso senza payload d'attacco: 404/ricerche vuote scelte dall'rng.
        path = self.rng.choice(
            (
                catalogo.NOT_FOUND_PATH,
                catalogo.search_path(""),
                catalogo.search_path(self.rng.choice(catalogo.GIBBERISH_TERMS)),
            )
        )
        with self.client.get(path, name="GET noise", catch_response=True) as response:
            self._settle_expected_4xx(response)

    @staticmethod
    def _settle_expected_4xx(response: Any, *, only_404: bool = False) -> None:
        """Marca i 4xx voluti come successi Locust; gli altri 4xx e i 5xx falliscono."""
        status = response.status_code
        if 400 <= status < 500:
            if only_404 and status != 404:
                response.failure(f"HTTP {status}")
            else:
                response.success()
        elif status >= 500:
            response.failure(f"HTTP {status}")
