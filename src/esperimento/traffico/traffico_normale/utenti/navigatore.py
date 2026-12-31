"""Profilo Locust NavigatorUser: sfoglia il catalogo con sessione autenticata."""

from __future__ import annotations

import logging

from locust import task

from .. import catalogo
from ..impostazioni import WEIGHT_NAVIGATORE
from .base import BaseUser

logger = logging.getLogger(__name__)


class NavigatorUser(BaseUser):
    """Utente che sfoglia il catalogo e rinnova periodicamente la sessione."""

    weight = WEIGHT_NAVIGATORE

    @task(2)
    def view_home(self) -> None:
        self._current_product_id = None
        self._page_get("/")

    @task(3)
    def list_products(self) -> None:
        self._current_product_id = None
        self._page_get("/api/Products", name="GET /api/Products")

    @task(4)
    def search_products(self) -> None:
        self._current_product_id = None
        self._search()

    @task(4)
    def view_product(self) -> None:
        product_id = self._pick_product_id()
        if product_id is None:
            return
        self._current_product_id = product_id
        self._page_get(
            f"/api/Products/{product_id}",
            name="GET /api/Products/:id",
        )

    @task(2)
    def view_product_reviews(self) -> None:
        # Le recensioni seguono il dettaglio dello stesso prodotto.
        if self._current_product_id is None:
            self.view_product()
        if self._current_product_id is None:
            return
        product_id = self._current_product_id
        self._page_get(
            f"/rest/products/{product_id}/reviews",
            name="GET /rest/products/:id/reviews",
        )
        self._current_product_id = None

    @task(1)
    def view_tags(self) -> None:
        self._page_get("/rest/tags")

    @task(2)
    def browse_categories(self) -> None:
        # Percorso normale tags/categorie -> griglia prodotti.
        self._current_product_id = None
        self._page_get("/rest/tags", name="GET /rest/tags")
        self._brief_pause()
        self._page_get("/api/Products", name="GET /api/Products")

    @task(2)
    def product_detail_then_home(self) -> None:
        # Dettaglio prodotto seguito dal ritorno alla home.
        product_id = self._pick_product_id()
        if product_id is None:
            return
        self._current_product_id = product_id
        self._page_get(
            f"/api/Products/{product_id}",
            name="GET /api/Products/:id",
        )
        self._brief_pause()
        self._current_product_id = None
        self._page_get("/")

    @task(2)
    def view_static_asset(self) -> None:
        self._page_get(
            self.rng.choice(catalogo.STATIC_PATHS),
            name="GET static asset",
        )

    @task(1)
    def submit_feedback(self) -> None:
        captcha = self._captcha_fields()
        if captcha is None:
            return
        comment = self.rng.choice(catalogo.FEEDBACK_COMMENTS)
        self._send(
            "POST",
            "/api/Feedbacks",
            json={
                "comment": f"{comment} #{self._next_nonce()}",
                "rating": self.rng.randint(3, 5),
                **captcha,
            },
            name="POST /api/Feedbacks",
        )

    def _captcha_fields(self) -> dict[str, object] | None:
        """Recupera la sfida captcha senza mai far fallire il profilo."""
        with self._send(
            "GET", "/rest/captcha/", name="GET /rest/captcha/", catch_response=True
        ) as response:
            if response.status_code != 200:
                logger.warning("captcha non disponibile: HTTP %s", response.status_code)
                # Esito atteso/tollerato: il profilo continua senza feedback.
                response.success()
                return None
            try:
                payload = response.json()
                captcha_id = payload["captchaId"]
                answer = payload["answer"]
            except (ValueError, TypeError, KeyError) as exc:
                logger.warning("captcha non interpretabile: %s", exc)
                response.success()
                return None
            if captcha_id is None or not answer:
                logger.warning("captcha incompleto nella risposta")
                response.success()
                return None
            return {"captchaId": captcha_id, "captcha": answer}
