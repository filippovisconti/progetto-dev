"""Profilo Locust DistractedUser: errori 404, ricerche vuote e URL ripetuti."""

from __future__ import annotations

from locust import task

from .. import catalogo
from ..impostazioni import WEIGHT_DISTRATTO
from .base import BaseUser


class DistractedUser(BaseUser):
    """Utente distratto: errori 404, ricerche vuote e URL ripetuti avanti/indietro."""

    weight = WEIGHT_DISTRATTO

    def on_start(self) -> None:
        super().on_start()
        self.visited: list[str] = []

    def _request(self, path: str, name: str | None = None) -> None:
        with self.client.get(path, name=name, catch_response=True) as response:
            # Il 404 e voluto da questo profilo: Nginx lo registra, ma Locust non deve
            # considerarlo errore (altrimenti la run esce con codice 1 e lo script fallisce).
            self._settle_expected_4xx(response, only_404=True)

    def _visit(self, path: str, name: str | None = None) -> None:
        self.visited.append(path)
        self._request(path, name)

    @task(3)
    def missing_product(self) -> None:
        self._visit(catalogo.NOT_FOUND_PATH, name="GET /api/Products/:id (404)")

    @task(3)
    def empty_search(self) -> None:
        self._visit("/rest/products/search?q=", name="GET /rest/products/search?q=")

    @task(2)
    def gibberish_search(self) -> None:
        path = catalogo.search_path(self.rng.choice(catalogo.GIBBERISH_TERMS))
        self._visit(path, name="GET /rest/products/search (gibberish)")

    @task(3)
    def back_forward(self) -> None:
        if not self.visited:
            self._visit("/")
            return
        # Ripete un URL gia visitato: simula avanti/indietro del browser.
        self._request(self.rng.choice(self.visited))

    @task(2)
    def open_page(self) -> None:
        self._visit(self.rng.choice(catalogo.BROWSABLE_PAGES))
