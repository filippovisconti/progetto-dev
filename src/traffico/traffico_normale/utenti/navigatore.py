"""Profilo Locust NavigatorUser: sfoglia il catalogo senza autenticarsi."""

from __future__ import annotations

from locust import task

from ..impostazioni import WEIGHT_NAVIGATORE
from .base import BaseUser


class NavigatorUser(BaseUser):
    """Utente che sfoglia il catalogo senza autenticarsi."""

    weight = WEIGHT_NAVIGATORE

    @task(2)
    def view_home(self) -> None:
        self.client.get("/")

    @task(3)
    def list_products(self) -> None:
        self.client.get("/api/Products")

    @task(4)
    def search_products(self) -> None:
        self._search()

    @task(4)
    def view_product(self) -> None:
        product_id = self._pick_product_id()
        if product_id is None:
            return
        self.client.get(f"/api/Products/{product_id}", name="GET /api/Products/:id")

    @task(2)
    def view_product_reviews(self) -> None:
        product_id = self._pick_product_id()
        if product_id is None:
            return
        self.client.get(
            f"/rest/products/{product_id}/reviews",
            name="GET /rest/products/:id/reviews",
        )

    @task(1)
    def view_tags(self) -> None:
        self.client.get("/rest/tags")
