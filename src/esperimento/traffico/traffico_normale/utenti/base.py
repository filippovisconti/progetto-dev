"""Utente Locust di base: host, IP simulato, RNG, attese e rumore condiviso."""

from __future__ import annotations

import logging
import math
import random
from typing import Any

from locust import HttpUser, task

from .. import catalogo
from ..identita import allocate_user_slot
from ..impostazioni import (
    BURST_MAX_SEC,
    BURST_MIN_SEC,
    BURST_PROB,
    IDLE_MAX_SEC,
    IDLE_MIN_SEC,
    IDLE_PROB,
    IDLE_SIGMA,
    NOISE_WEIGHT,
    PACE_MAX,
    PACE_MIN,
    SEED,
    TARGET_URL,
    USER_AGENTS,
    WAIT_MAX_SEC,
    WAIT_MIN_SEC,
    WAIT_SIGMA,
)

logger = logging.getLogger(__name__)


def _clipped_lognormal(
    rng: random.Random,
    low: float,
    high: float,
    sigma: float,
) -> float:
    """Attesa lognormale centrata sulla media geometrica e clippata nell'intervallo."""
    if high <= low:
        return low
    mu = 0.5 * (math.log(max(low, 1e-6)) + math.log(max(high, 1e-6)))
    return min(high, max(low, rng.lognormvariate(mu, sigma)))


class BaseUser(HttpUser):
    """Parte comune: host, IP simulato, RNG per utente e tempi di attesa."""

    abstract = True
    host = TARGET_URL

    def wait_time(self) -> float:
        # Ogni utente ha il proprio ritmo: lunghe idle, brevi burst e attese
        # lognormali clippate rendono il traffico meno regolare ma riproducibile.
        roll = self.rng.random()
        if roll < IDLE_PROB:
            return _clipped_lognormal(
                self.rng, IDLE_MIN_SEC, IDLE_MAX_SEC, IDLE_SIGMA
            )
        if roll < IDLE_PROB + BURST_PROB:
            low = BURST_MIN_SEC * self.pace
            high = BURST_MAX_SEC * self.pace
            return self.rng.uniform(low, high)
        return _clipped_lognormal(
            self.rng,
            WAIT_MIN_SEC * self.pace,
            WAIT_MAX_SEC * self.pace,
            WAIT_SIGMA,
        )

    def on_start(self) -> None:
        self.index, self.ip = allocate_user_slot()
        # Generatore deterministico per utente, indipendente dall'interleaving dei greenlet.
        self.rng = random.Random(f"{SEED}:{self.index}")
        # Ritmo fisso della sessione (es. utente più o meno veloce).
        self.pace = self.rng.uniform(PACE_MIN, PACE_MAX)
        # UA browser vario e deterministico per utente; mai il prefisso d'attacco.
        self.user_agent = USER_AGENTS[(SEED + self.index) % len(USER_AGENTS)]
        self.client.headers["User-Agent"] = self.user_agent
        # X-Forwarded-For resta fisso per tutta la sessione: Nginx lo promuove a $remote_addr.
        self.client.headers["X-Forwarded-For"] = self.ip
        self.product_ids: list[int] = []
        self._products_loaded = False
        self._last_request: tuple[str, str] | None = None
        self._last_product_id: int | None = None
        self._nonce = 0
        self._search_seq = 0
        self._noise_seq = 0
        self._empty_searched = False

    def _next_nonce(self) -> int:
        self._nonce += 1
        return self._nonce

    def _pivot_path(self, path: str) -> str:
        """Percorso pubblico sicuro diverso da quello appena richiesto."""
        for candidate in catalogo.BROWSABLE_PAGES:
            if candidate != path:
                return candidate
        return "/"

    def _send(
        self,
        method: str,
        path: str,
        *,
        name: str | None = None,
        **kwargs: Any,
    ) -> Any:
        """Unica via delle richieste: solo path interni e mai doppioni immediati."""
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError(f"percorso non interno per il traffico normale: {path!r}")
        method = method.upper()
        if getattr(self, "_last_request", None) == (method, path):
            # Interpone una risorsa pubblica sicura: il client non rispedisce
            # subito la stessa coppia metodo+URI, mantenendo comunque il flusso.
            pivot = self._pivot_path(path)
            self.client.get(pivot)
            self._last_request = ("GET", pivot)
        self._last_request = (method, path)
        call = getattr(self.client, method.lower())
        if name is not None:
            kwargs["name"] = name
        return call(path, **kwargs)

    def _varied_search_path(
        self,
        terms: tuple[str, ...],
        counter_attr: str = "_search_seq",
    ) -> str:
        """Termine e query unici per richiesta all'interno della sessione utente."""
        sequence = getattr(self, counter_attr, 0)
        setattr(self, counter_attr, sequence + 1)
        term = terms[(self.index + sequence) % len(terms)]
        return catalogo.search_path(term, nonce=self._next_nonce())

    def _ensure_products(self) -> list[int]:
        """Carica una volta la lista prodotti per scegliere id realistici."""
        if self._products_loaded:
            return self.product_ids
        response = self._send("GET", "/api/Products", name="GET /api/Products")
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
        products = self._ensure_products()
        selected = catalogo.pick_product_id(products, self.rng, exclude, allowed)
        last = getattr(self, "_last_product_id", None)
        if selected is not None and selected == last:
            alternative = catalogo.pick_product_id(
                products,
                self.rng,
                set(exclude or ()) | {selected},
                allowed,
            )
            if alternative is not None:
                selected = alternative
        if selected is not None:
            self._last_product_id = selected
        return selected

    def _search(self) -> None:
        path = self._varied_search_path(catalogo.SEARCH_TERMS)
        self._send("GET", path, name="GET /rest/products/search")

    @task(NOISE_WEIGHT)
    def noise(self) -> None:
        """Rumore condiviso: 404 e ricerche gibberish variate, mai q= vuoto."""
        self._noise_request()

    def _noise_request(self) -> None:
        # Rumore condiviso senza payload d'attacco: URI variati per non ripetere
        # la stessa ricerca o lo stesso 404 molte volte di seguito.
        if self.rng.random() < 0.45:
            path = f"{catalogo.NOT_FOUND_PATH}?probe={self._next_nonce()}"
        else:
            path = self._varied_search_path(
                catalogo.GIBBERISH_TERMS, "_noise_seq"
            )
        with self._send("GET", path, name="GET noise", catch_response=True) as response:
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
