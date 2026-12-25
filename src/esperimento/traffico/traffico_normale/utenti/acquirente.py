"""Profilo Locust BuyerUser: registrazione in warmup, login, carrello e checkout."""

from __future__ import annotations

import logging
import time
from typing import Any

from locust import task

from ..impostazioni import (
    RUN_NAME,
    SEED,
    WARMUP_END_MONOTONIC,
    WEIGHT_ACQUIRENTE,
)
from .base import BaseUser

logger = logging.getLogger(__name__)


def _is_duplicate_email(response: Any) -> bool:
    """Riconosce il 400 di Juice Shop per email gia registrata ("email must be unique")."""
    try:
        payload = response.json()
    except ValueError:
        return False
    errors = payload.get("errors", []) if isinstance(payload, dict) else []
    return any(
        isinstance(error, dict) and "unique" in str(error.get("message", "")).lower()
        for error in errors
    )


def _is_out_of_stock(response: Any) -> bool:
    """Riconosce il 400 di Juice Shop per stock esaurito da un checkout concorrente."""
    try:
        payload = response.json()
    except ValueError:
        return False
    error = payload.get("error", "") if isinstance(payload, dict) else ""
    return "out of stock" in str(error).lower()


class BuyerUser(BaseUser):
    """Utente autenticato: registrazione in warmup, ricerca, carrello e checkout."""

    weight = WEIGHT_ACQUIRENTE

    def on_start(self) -> None:
        super().on_start()
        # Credenziali deterministiche per utente e run: niente collisioni tra run/utenti.
        self.email = f"locust.{RUN_NAME}.{SEED}.{self.index}@example.com"
        self.password = f"Locust-{SEED}-{self.index}!"
        self.token: str | None = None
        self.basket_id: int | None = None
        self.products_in_basket: set[int] = set()
        self.basket_item_ids: dict[int, int] = {}
        # Disponibilita per prodotto da /api/Quantitys: /api/Products non espone lo stock,
        # ma POST /api/BasketItems risponde 400 "out of stock" se la quantita richiesta manca.
        self.in_stock: set[int] | None = None

        if time.monotonic() < WARMUP_END_MONOTONIC:
            self._register()
        if not self._login():
            # Utente creato dopo la finestra di warmup (es. riavvio): registra comunque,
            # cosi il profilo resta funzionante; il traffico e normale ma non nel prefisso scartato.
            logger.warning("utente %s creato dopo il warmup: registro e riaccedo", self.email)
            self._register()
            self._login()

    def _register(self) -> None:
        with self._send(
            "POST",
            "/api/Users",
            json={
                "email": self.email,
                "password": self.password,
                "passwordRepeat": self.password,
            },
            catch_response=True,
            name="POST /api/Users",
        ) as response:
            if response.status_code in (200, 201):
                response.success()
            elif response.status_code == 409 or (
                response.status_code == 400 and _is_duplicate_email(response)
            ):
                # Account gia esistente (es. utente ricreato nella stessa run): basta il login.
                response.success()
            else:
                response.failure(f"registrazione Juice Shop fallita: HTTP {response.status_code}")

    def _login(self) -> bool:
        response = self._send(
            "POST",
            "/rest/user/login",
            json={"email": self.email, "password": self.password},
            name="POST /rest/user/login",
        )
        if response.status_code != 200:
            return False
        try:
            authentication = response.json()["authentication"]
            self.token = authentication["token"]
            self.basket_id = int(authentication["bid"])
        except (ValueError, TypeError, KeyError) as exc:
            logger.warning("risposta di login non interpretabile: %s", exc)
            return False
        self.client.headers["Authorization"] = f"Bearer {self.token}"
        return True

    def _ensure_authenticated(self) -> bool:
        if self.token is not None and self.basket_id is not None:
            return True
        return self._login()

    def _load_in_stock(self) -> set[int]:
        """Id prodotti acquistabili: quantita >= 1 e limite utente compatibile con 1 pezzo."""
        response = self._send("GET", "/api/Quantitys", name="GET /api/Quantitys")
        if response.status_code != 200:
            logger.warning("disponibilita prodotti non disponibile: HTTP %s", response.status_code)
            return set()
        try:
            return {
                int(item["ProductId"])
                for item in response.json().get("data", [])
                if isinstance(item, dict)
                and "ProductId" in item
                and int(item.get("quantity", 0)) >= 1
                and (item.get("limitPerUser") is None or int(item["limitPerUser"]) >= 1)
            }
        except (ValueError, TypeError, KeyError) as exc:
            logger.warning("disponibilita prodotti non interpretabile: %s", exc)
            return set()

    @task(3)
    def view_products(self) -> None:
        self._send("GET", "/api/Products", name="GET /api/Products")

    @task(3)
    def search_products(self) -> None:
        self._search()

    @task(2)
    def view_basket(self) -> None:
        if not self._ensure_authenticated():
            return
        self._send(
            "GET",
            f"/rest/basket/{self.basket_id}",
            name="GET /rest/basket/:id",
        )

    @task(4)
    def add_to_cart(self) -> None:
        if not self._ensure_authenticated():
            return
        if self.in_stock is None:
            # Lo stock cambia solo al checkout: si rilegge dopo ogni acquisto completato.
            self.in_stock = self._load_in_stock()
        # Evita ProductId gia nel carrello: Juice Shop risponde 500 se si duplica la coppia.
        product_id = self._pick_product_id(
            exclude=self.products_in_basket,
            allowed=self.in_stock,
        )
        if product_id is None:
            return
        with self._send(
            "POST",
            "/api/BasketItems",
            json={
                "ProductId": product_id,
                "BasketId": self.basket_id,
                "quantity": 1,
            },
            catch_response=True,
            name="POST /api/BasketItems",
        ) as response:
            if response.status_code == 200:
                response.success()
                self.products_in_basket.add(product_id)
                try:
                    item = response.json().get("data", {})
                    self.basket_item_ids[product_id] = int(item.get("id"))
                except (ValueError, TypeError, KeyError, AttributeError):
                    # Senza id restituito si prosegue: le task PUT/DELETE saltano l'item.
                    pass
            elif response.status_code == 400 and _is_out_of_stock(response):
                # Un altro acquirente ha esaurito lo stock tra /api/Quantitys e l'aggiunta:
                # esito normale di un acquisto concorrente, non un errore del profilo.
                # Si invalida la cache cosi la prossima aggiunta rilegge le disponibilita.
                response.success()
                self.in_stock = None
            else:
                response.failure(f"aggiunta al carrello fallita: HTTP {response.status_code}")

    @task(2)
    def update_basket_item(self) -> None:
        if not self._ensure_authenticated() or not self.basket_item_ids:
            return
        product_id = sorted(self.basket_item_ids)[
            self.rng.randrange(len(self.basket_item_ids))
        ]
        item_id = self.basket_item_ids[product_id]
        quantity = self.rng.randint(1, 2)
        with self._send(
            "PUT",
            f"/api/BasketItems/{item_id}",
            json={"quantity": quantity},
            catch_response=True,
            name="PUT /api/BasketItems/:id",
        ) as response:
            # 400 copre stock/limite non disponibile per la nuova quantita richiesta.
            if response.status_code in (200, 400):
                response.success()
            else:
                response.failure(f"aggiornamento carrello fallito: HTTP {response.status_code}")

    @task(2)
    def remove_basket_item(self) -> None:
        if not self._ensure_authenticated() or not self.basket_item_ids:
            return
        product_id = sorted(self.basket_item_ids)[
            self.rng.randrange(len(self.basket_item_ids))
        ]
        item_id = self.basket_item_ids[product_id]
        with self._send(
            "DELETE",
            f"/api/BasketItems/{item_id}",
            catch_response=True,
            name="DELETE /api/BasketItems/:id",
        ) as response:
            if response.status_code in (200, 404):
                response.success()
                self.basket_item_ids.pop(product_id, None)
                self.products_in_basket.discard(product_id)
            else:
                response.failure(f"rimozione carrello fallita: HTTP {response.status_code}")

    @task(2)
    def checkout(self) -> None:
        if not self._ensure_authenticated():
            return
        if not self.products_in_basket:
            return
        response = self._send(
            "POST",
            f"/rest/basket/{self.basket_id}/checkout",
            json={},
            name="POST /rest/basket/:id/checkout",
        )
        if response.status_code == 200:
            self.products_in_basket.clear()
            self.basket_item_ids.clear()
            # Il checkout scala lo stock: la prossima aggiunta rilegge le disponibilita.
            self.in_stock = None
