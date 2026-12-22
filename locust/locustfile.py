"""Profili Locust del traffico normale per OWASP Juice Shop.

Tre profili con pesi da config.env:
- NavigatorUser: sfoglia prodotti, ricerche e pagine pubbliche.
- BuyerUser: registra l'account durante il warmup, poi login, ricerca, carrello e checkout.
- DistractedUser: 404 reali, ricerche vuote e ripetizione di URL gia visitati.

Tutti i parametri (seed, pesi, pool IP, durate warmup, pause, TARGET_URL) arrivano dalle
variabili d'ambiente caricate da config.env nel container Locust. Ogni utente
virtuale riceve un IP fisso dal pool unico IP_POOL_CIDR e lo invia in
X-Forwarded-For, cosi Nginx registra l'IP simulato al posto di quello della rete
Docker. Il file `/results/ip_pool_<run>.json` elenca gli IP attivi della run per
la campagna di attacco (formato stabile: run, seed, pool_cidr, ips ordinati).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import random
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from locust import HttpUser, task
from locust.util.timespan import parse_timespan

logger = logging.getLogger(__name__)

# --- Lettura della configurazione (unica sorgente: config.env) ---------------


def _env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"parametro {name} mancante o vuoto nell'ambiente (config.env non caricato?)")
    return value


def _env_int(name: str) -> int:
    raw = _env(name)
    try:
        return int(raw)
    except ValueError as exc:
        raise RuntimeError(f"parametro {name} non intero: {raw!r}") from exc


def _env_float(name: str) -> float:
    raw = _env(name)
    try:
        return float(raw)
    except ValueError as exc:
        raise RuntimeError(f"parametro {name} non numerico: {raw!r}") from exc


def _env_weight(name: str) -> int:
    weight = _env_int(name)
    if weight <= 0:
        raise RuntimeError(f"peso {name} deve essere > 0, trovato {weight}")
    return weight


# RUN_NAME sceglie il seed della run (D29): seed separati per train, val, test1..3, challenge.
_RUN_NAME = _env("RUN_NAME")
_RUN_SEED_VARS = {
    "train": "SEED_TRAIN",
    "val": "SEED_VAL",
    "test1": "SEED_TEST1",
    "test2": "SEED_TEST2",
    "test3": "SEED_TEST3",
    "challenge": "SEED_CHALLENGE",
}
if _RUN_NAME not in _RUN_SEED_VARS:
    raise RuntimeError(
        f"RUN_NAME non valido {_RUN_NAME!r} (ammessi: {', '.join(_RUN_SEED_VARS)})"
    )
_SEED = _env_int(_RUN_SEED_VARS[_RUN_NAME])
# Seed globale per le scelte interne di Locust (es. task random degli utenti).
random.seed(_SEED)

_RUN_PROFILE = _env("RUN_PROFILE")
if _RUN_PROFILE not in ("prod", "dev"):
    raise RuntimeError(f"RUN_PROFILE non valido {_RUN_PROFILE!r} (ammessi: prod, dev)")
# Stesso formato di --run-time (es. 60s, 2m); parsa con l'helper di Locust per evitare duplicati.
_WARMUP_SECONDS = parse_timespan(_env(f"WARMUP_DURATION_{_RUN_PROFILE.upper()}"))
# Istante di fine warmup misurato dall'avvio del processo Locust: le registrazioni
# avvengono qui dentro, quindi finiscono nel prefisso che dataset.py scarta.
_WARMUP_END_MONOTONIC = time.monotonic() + _WARMUP_SECONDS

# --host di Locust sovrascrive class.host; se assente si usa TARGET_URL da config.env.
_TARGET_URL = _env("TARGET_URL")

# --- Pool di IP simulati -----------------------------------------------------

# Pool unico (D26): normali e attaccanti scelgono dallo stesso CIDR.
_IP_POOL_CIDR = _env("IP_POOL_CIDR")
try:
    _IP_NETWORK = ipaddress.ip_network(_IP_POOL_CIDR, strict=False)
except ValueError as exc:
    raise RuntimeError(f"IP_POOL_CIDR non valido: {_IP_POOL_CIDR!r} ({exc})") from exc
if not isinstance(_IP_NETWORK, ipaddress.IPv4Network):
    raise RuntimeError(f"IP_POOL_CIDR deve essere IPv4: {_IP_POOL_CIDR!r}")

# Mescolamento deterministico del pool con il seed della run: utenti concorrenti
# ricevono IP diversi finche il numero di utenti non supera la capienza del pool.
_IP_POOL = [str(address) for address in _IP_NETWORK.hosts()]
random.Random(_SEED).shuffle(_IP_POOL)
_IP_LOCK = threading.Lock()
_NEXT_USER_SLOT = 0
_ACTIVE_IPS: set[str] = set()

# Volume locust_results montato su /results da docker-compose: ci scrive il pool attivo.
_RESULTS_DIR = Path("/results")
_IP_POOL_FILE_PATTERN = _env("IP_POOL_FILE_PATTERN")


def _ip_pool_file() -> Path:
    """Percorso del pool attivo della run nel volume /results."""
    return _RESULTS_DIR / _IP_POOL_FILE_PATTERN.replace("<run>", _RUN_NAME)


def _write_ip_pool_file() -> None:
    """Scrive atomicamente il pool attivo (formato JSON stabile e ordinato)."""
    target = _ip_pool_file()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "run": _RUN_NAME,
        "seed": _SEED,
        "pool_cidr": str(_IP_NETWORK),
        "ips": sorted(_ACTIVE_IPS),
    }
    temporary = target.with_name(f"{target.name}.tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, target)


def _allocate_user_slot() -> tuple[int, str]:
    """Assegna in modo deterministico indice utente e IP fisso della sessione."""
    global _NEXT_USER_SLOT
    # Lock perche on_start gira in greenlet distinti; l'ordine di spawn e deterministico
    # (Locust assegna le classi con il generatore weighted senza casualita).
    with _IP_LOCK:
        slot = _NEXT_USER_SLOT
        _NEXT_USER_SLOT += 1
        ip = _IP_POOL[slot % len(_IP_POOL)]
        _ACTIVE_IPS.add(ip)
        # Il file va aggiornato prima che l'utente invii la prima richiesta: la campagna
        # legge il pool attivo per gli episodi difficili su IP Locust condiviso.
        _write_ip_pool_file()
    return slot, ip


# --- Contenuti realistici di navigazione -------------------------------------

# Termini comuni del catalogo Juice Shop per ricerche normali.
_SEARCH_TERMS = (
    "apple",
    "juice",
    "orange",
    "banana",
    "strawberry",
    "lemon",
    "waffle",
    "pear",
    "raspberry",
    "chocolate",
)
# Ricerche senza risultati ma con testo plausibile: l'utente distratto sbaglia i termini.
_GIBBERISH_TERMS = ("asdgfh", "juicee", "applee", "qwerty", "xyzzy")
# Pagine pubbliche che l'utente distratto apre e poi ripete avanti/indietro.
_BROWSABLE_PAGES = ("/", "/api/Products", "/rest/tags")
# Un id inesistente di /api/Products produce un vero 404: Juice Shop serve l'app
# Angular con 200 su path sconosciuti, quindi non basta inventare un URL.
_NOT_FOUND_PATH = "/api/Products/nonexistent"

# Pausa fra richieste successive di ogni utente virtuale, da config.env:
# minore = piu richieste/s, maggiore = traffico piu realistico e meno denso.
_WAIT_MIN_SEC = _env_float("LOCUST_WAIT_MIN_SEC")
_WAIT_MAX_SEC = _env_float("LOCUST_WAIT_MAX_SEC")
if _WAIT_MIN_SEC <= 0 or _WAIT_MAX_SEC < _WAIT_MIN_SEC:
    raise RuntimeError(
        f"pause non valide: LOCUST_WAIT_MIN_SEC={_WAIT_MIN_SEC}, "
        f"LOCUST_WAIT_MAX_SEC={_WAIT_MAX_SEC} (richiesti 0 < min <= max)"
    )


class BaseUser(HttpUser):
    """Parte comune: host, IP simulato, RNG per utente e tempi di attesa."""

    abstract = True
    host = _TARGET_URL

    def wait_time(self) -> float:
        # Attesa pescata dal generatore dell'utente: comportamento riproducibile per utente.
        return self.rng.uniform(_WAIT_MIN_SEC, _WAIT_MAX_SEC)

    def on_start(self) -> None:
        self.index, self.ip = _allocate_user_slot()
        # Generatore deterministico per utente, indipendente dall'interleaving dei greenlet.
        self.rng = random.Random(f"{_SEED}:{self.index}")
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

    def _pick_product_id(self, exclude: set[int] | None = None, allowed: set[int] | None = None) -> int | None:
        candidates = [
            pid
            for pid in self._ensure_products()
            if (exclude is None or pid not in exclude) and (allowed is None or pid in allowed)
        ]
        if not candidates:
            return None
        return self.rng.choice(candidates)

    def _search(self) -> None:
        query = quote(self.rng.choice(_SEARCH_TERMS))
        self.client.get(f"/rest/products/search?q={query}", name="GET /rest/products/search")


class NavigatorUser(BaseUser):
    """Utente che sfoglia il catalogo senza autenticarsi."""

    weight = _env_weight("LOCUST_WEIGHT_NAVIGATORE")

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
        self.client.get(f"/rest/products/{product_id}/reviews", name="GET /rest/products/:id/reviews")

    @task(1)
    def view_tags(self) -> None:
        self.client.get("/rest/tags")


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

    weight = _env_weight("LOCUST_WEIGHT_ACQUIRENTE")

    def on_start(self) -> None:
        super().on_start()
        # Credenziali deterministiche per utente e run: niente collisioni tra run/utenti.
        self.email = f"locust.{_RUN_NAME}.{_SEED}.{self.index}@example.com"
        self.password = f"Locust-{_SEED}-{self.index}!"
        self.token: str | None = None
        self.basket_id: int | None = None
        self.products_in_basket: set[int] = set()
        # Disponibilita per prodotto da /api/Quantitys: /api/Products non espone lo stock,
        # ma POST /api/BasketItems risponde 400 "out of stock" se la quantita richiesta manca.
        self.in_stock: set[int] | None = None

        if time.monotonic() < _WARMUP_END_MONOTONIC:
            self._register()
        if not self._login():
            # Utente creato dopo la finestra di warmup (es. riavvio): registra comunque,
            # cosi il profilo resta funzionante; il traffico e normale ma non nel prefisso scartato.
            logger.warning("utente %s creato dopo il warmup: registro e riaccedo", self.email)
            self._register()
            self._login()

    def _register(self) -> None:
        with self.client.post(
            "/api/Users",
            json={"email": self.email, "password": self.password, "passwordRepeat": self.password},
            catch_response=True,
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
        response = self.client.post("/rest/user/login", json={"email": self.email, "password": self.password})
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
        """Id dei prodotti acquistabili: quantita >= 1 e limite per utente compatibile con 1 pezzo."""
        response = self.client.get("/api/Quantitys")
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
        self.client.get("/api/Products")

    @task(3)
    def search_products(self) -> None:
        self._search()

    @task(2)
    def view_basket(self) -> None:
        if not self._ensure_authenticated():
            return
        self.client.get(f"/rest/basket/{self.basket_id}", name="GET /rest/basket/:id")

    @task(4)
    def add_to_cart(self) -> None:
        if not self._ensure_authenticated():
            return
        if self.in_stock is None:
            # Lo stock cambia solo al checkout: si rilegge dopo ogni acquisto completato.
            self.in_stock = self._load_in_stock()
        # Evita ProductId gia nel carrello: Juice Shop risponde 500 se si duplica la coppia.
        product_id = self._pick_product_id(exclude=self.products_in_basket, allowed=self.in_stock)
        if product_id is None:
            return
        with self.client.post(
            "/api/BasketItems",
            json={"ProductId": product_id, "BasketId": self.basket_id, "quantity": 1},
            catch_response=True,
        ) as response:
            if response.status_code == 200:
                response.success()
                self.products_in_basket.add(product_id)
            elif response.status_code == 400 and _is_out_of_stock(response):
                # Un altro acquirente ha esaurito lo stock tra /api/Quantitys e l'aggiunta:
                # esito normale di un acquisto concorrente, non un errore del profilo.
                # Si invalida la cache cosi la prossima aggiunta rilegge le disponibilita.
                response.success()
                self.in_stock = None
            else:
                response.failure(f"aggiunta al carrello fallita: HTTP {response.status_code}")

    @task(2)
    def checkout(self) -> None:
        if not self._ensure_authenticated():
            return
        if not self.products_in_basket:
            return
        response = self.client.post(
            f"/rest/basket/{self.basket_id}/checkout",
            json={},
            name="POST /rest/basket/:id/checkout",
        )
        if response.status_code == 200:
            self.products_in_basket.clear()
            # Il checkout scala lo stock: la prossima aggiunta rilegge le disponibilita.
            self.in_stock = None


class DistractedUser(BaseUser):
    """Utente distratto: errori 404, ricerche vuote e URL ripetuti avanti/indietro."""

    weight = _env_weight("LOCUST_WEIGHT_DISTRATTO")

    def on_start(self) -> None:
        super().on_start()
        self.visited: list[str] = []

    def _request(self, path: str, name: str | None = None) -> None:
        with self.client.get(path, name=name, catch_response=True) as response:
            if response.status_code == 404:
                # Il 404 e voluto da questo profilo: Nginx lo registra, ma Locust non deve
                # considerarlo errore (altrimenti la run esce con codice 1 e lo script fallisce).
                response.success()
            elif response.status_code >= 400:
                response.failure(f"HTTP {response.status_code}")

    def _visit(self, path: str, name: str | None = None) -> None:
        self.visited.append(path)
        self._request(path, name)

    @task(3)
    def missing_product(self) -> None:
        self._visit(_NOT_FOUND_PATH, name="GET /api/Products/:id (404)")

    @task(3)
    def empty_search(self) -> None:
        self._visit("/rest/products/search?q=", name="GET /rest/products/search?q=")

    @task(2)
    def gibberish_search(self) -> None:
        query = quote(self.rng.choice(_GIBBERISH_TERMS))
        self._visit(f"/rest/products/search?q={query}", name="GET /rest/products/search (gibberish)")

    @task(3)
    def back_forward(self) -> None:
        if not self.visited:
            self._visit("/")
            return
        # Ripete un URL gia visitato: simula avanti/indietro del browser.
        self._request(self.rng.choice(self.visited))

    @task(2)
    def open_page(self) -> None:
        self._visit(self.rng.choice(_BROWSABLE_PAGES))
