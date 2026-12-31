"""Utente Locust di base: host, IP simulato, RNG, attese e rumore condiviso."""

from __future__ import annotations

import logging
import math
import random
import time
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
    LOAD_BALANCE_FACTOR,
    LOAD_WAVE_PRIMARY_AMP,
    LOAD_WAVE_PRIMARY_PERIOD_SEC,
    LOAD_WAVE_SECONDARY_AMP,
    LOAD_WAVE_SECONDARY_PERIOD_SEC,
    MAX_DERIVED_SEARCH_TERMS,
    NOISE_WEIGHT,
    PACE_MAX,
    PACE_MIN,
    REQUEST_BURST_GAP_MAX_SEC,
    REQUEST_BURST_GAP_MIN_SEC,
    REQUEST_BURST_MAX_REQUESTS,
    REQUEST_BURST_MIN_REQUESTS,
    REQUEST_BURST_PROB,
    RUN_NAME,
    SEED,
    SESSION_ACTIVE_MAX_SEC,
    SESSION_ACTIVE_MIN_SEC,
    SESSION_PACE_MAX,
    SESSION_PACE_MIN,
    SESSION_PAUSE_MAX_SEC,
    SESSION_PAUSE_MIN_SEC,
    SESSION_REFRESH_MAX_SEC,
    SESSION_REFRESH_MIN_SEC,
    TARGET_URL,
    USER_AGENTS,
    USER_SPEED_MAX,
    USER_SPEED_MIN,
    USER_SPEED_SIGMA,
    WAIT_MAX_SEC,
    WAIT_MIN_SEC,
    WAIT_SIGMA,
    WARMUP_END_MONOTONIC,
)

try:
    # In Locust la greenlet va ceduta senza bloccare il processo.
    from gevent import sleep as _gevent_sleep
except ImportError:  # host senza gevent (test unitari)
    _gevent_sleep = None

logger = logging.getLogger(__name__)

# Origine e fase delle onde di carico globali: funzione deterministica del
# tempo trascorso nel processo, con fase scelta dal seed della run.
WAVE_ORIGIN_MONOTONIC = time.monotonic()
_WAVE_PHASE = random.Random(f"{SEED}:onde").uniform(0.0, math.tau)


def load_wave_factor(now: float) -> float:
    """Fattore di carico dolce nel tempo (periodi 7 e 23 min), medio ~1."""
    elapsed = max(0.0, now - WAVE_ORIGIN_MONOTONIC)
    primary = LOAD_WAVE_PRIMARY_AMP * math.sin(
        math.tau * elapsed / LOAD_WAVE_PRIMARY_PERIOD_SEC + _WAVE_PHASE
    )
    secondary = LOAD_WAVE_SECONDARY_AMP * math.sin(
        math.tau * elapsed / LOAD_WAVE_SECONDARY_PERIOD_SEC + _WAVE_PHASE * 1.7
    )
    return 1.0 + primary + secondary


def _sleep(seconds: float) -> None:
    """Pausa breve non bloccante tra richieste di una raffica."""
    if _gevent_sleep is not None:
        _gevent_sleep(seconds)
    else:
        time.sleep(seconds)

# Percorsi di autenticazione: non devono innescare un refresh di sessione
# (sarebbe ricorsivo durante il login stesso).
_AUTH_PATHS = frozenset({"/api/Users", "/rest/user/login"})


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
        # Fine della sessione attiva: l'utente dorme una pausa lunga (> soglia
        # di progressione) e Locust non genera richieste durante l'attesa.
        now = time.monotonic()
        if self._session_pause_until is None and now >= self._session_active_until:
            self._session_pause_until = now + self._session_pause_planned
            return self._session_pause_planned
        if self._session_pause_until is not None:
            return max(0.0, self._session_pause_until - now)
        # Ogni utente ha il proprio ritmo, variato leggermente per sessione e
        # modulato da onde di carico dolci; il fattore di bilanciamento compensa
        # pause di sessione e richieste extra delle raffiche mantenendo il rate
        # medio complessivo invariato.
        scale = (
            self.pace
            * self._session_pace
            * self.speed
            * LOAD_BALANCE_FACTOR
            / load_wave_factor(now)
        )
        roll = self.rng.random()
        if roll < IDLE_PROB:
            raw = _clipped_lognormal(self.rng, IDLE_MIN_SEC, IDLE_MAX_SEC, IDLE_SIGMA)
            return raw * scale
        if roll < IDLE_PROB + BURST_PROB:
            return self.rng.uniform(BURST_MIN_SEC, BURST_MAX_SEC) * scale
        raw = _clipped_lognormal(self.rng, WAIT_MIN_SEC, WAIT_MAX_SEC, WAIT_SIGMA)
        return raw * scale

    def _start_session(self, now: float) -> None:
        """Estrae durata, pausa e ritmo della sessione dal RNG dedicato."""
        self._session_pace = self._session_rng.uniform(SESSION_PACE_MIN, SESSION_PACE_MAX)
        duration = self._session_rng.uniform(SESSION_ACTIVE_MIN_SEC, SESSION_ACTIVE_MAX_SEC)
        self._session_pause_planned = self._session_rng.uniform(
            SESSION_PAUSE_MIN_SEC, SESSION_PAUSE_MAX_SEC
        )
        self._session_active_until = now + duration
        # Lo stato di flusso (es. prodotto in visione) riparte pulito a ogni sessione.
        self._current_product_id = None

    def _resume_session_after_pause(self) -> None:
        """Chiude la pausa lunga e apre la sessione con un ingresso sicuro."""
        if self._session_pause_until is None:
            return
        now = time.monotonic()
        if now < self._session_pause_until:
            return
        self._session_pause_until = None
        self._start_session(now)
        # Token, carrello e header Authorization restano quelli dell'utente.
        self._resuming_session = True
        try:
            self._send_session_entry()
        finally:
            self._resuming_session = False

    def _send_session_entry(self) -> None:
        """Prima richiesta della nuova sessione: home, catalogo o ricerca."""
        roll = self._session_rng.random()
        if roll < 1 / 3:
            self._send("GET", "/")
        elif roll < 2 / 3:
            self._send("GET", "/api/Products", name="GET /api/Products")
        else:
            path = self._varied_search_path(catalogo.SEARCH_TERMS)
            self._send("GET", path, name="GET /rest/products/search")

    def on_start(self) -> None:
        self.index, self.ip = allocate_user_slot()
        # Generatore deterministico per utente, indipendente dall'interleaving dei greenlet.
        self.rng = random.Random(f"{SEED}:{self.index}")
        # Ritmo fisso della sessione (es. utente più o meno veloce).
        self.pace = self.rng.uniform(PACE_MIN, PACE_MAX)
        # Eterogeneita per utente con media ~1: alcuni utenti sono stabilmente
        # piu lenti o veloci, con code realistiche senza estremi da attacco.
        speed_raw = self.rng.lognormvariate(0.0, USER_SPEED_SIGMA) / math.exp(
            0.5 * USER_SPEED_SIGMA * USER_SPEED_SIGMA
        )
        self.speed = min(max(speed_raw, USER_SPEED_MIN), USER_SPEED_MAX)
        # RNG dedicati alla pianificazione di sessione e raffiche: non consumano
        # lo stream di attesa/task, cosi il traffico resta riproducibile tra PC.
        self._session_rng = random.Random(f"{SEED}:{self.index}:session")
        self._burst_rng = random.Random(f"{SEED}:{self.index}:burst")
        self._session_pace = 1.0
        self._session_active_until = float("inf")
        self._session_pause_planned = 0.0
        self._session_pause_until: float | None = None
        self._resuming_session = False
        self._in_burst = False
        self._current_product_id: int | None = None
        self._derived_search_terms: list[str] = []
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
        # Credenziali deterministiche per utente e run: niente collisioni tra run/utenti.
        self.email = f"locust.{RUN_NAME}.{SEED}.{self.index}@example.com"
        self.password = f"Locust-{SEED}-{self.index}!"
        self.token: str | None = None
        self.basket_id: int | None = None
        self._next_session_refresh = float("inf")
        # RNG separato per il refresh: non consuma lo stream condiviso con
        # wait_time/scelte, cosi il traffico resta riproducibile tra PC.
        self._refresh_rng = random.Random(f"{SEED}:{self.index}:refresh")
        # Registrazione dentro il warmup (prefisso scartato dal dataset) e login
        # iniziale per tutti i profili; il fallback copre account mancanti o
        # utenti creati dopo il warmup (es. riavvio).
        if time.monotonic() < WARMUP_END_MONOTONIC:
            self._register()
        if not self._login():
            logger.warning("utente %s non autenticato al primo login: registro e riaccedo", self.email)
            self._register()
            self._login()
        self._schedule_session_refresh()
        self._start_session(time.monotonic())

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
        """POST /rest/user/login e aggiornamento di token, carrello e header Authorization."""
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

    def _schedule_session_refresh(self) -> None:
        """Fissa il prossimo refresh sessione con intervallo deterministico per utente."""
        self._next_session_refresh = time.monotonic() + self._refresh_rng.uniform(
            SESSION_REFRESH_MIN_SEC, SESSION_REFRESH_MAX_SEC
        )

    def _maybe_refresh_session(self) -> None:
        """Rifa il login periodicamente durante il run, senza influire sulle richieste."""
        if time.monotonic() < self._next_session_refresh:
            return
        # Il prossimo intervallo si programma prima del tentativo: un errore non blocca i refresh.
        self._schedule_session_refresh()
        try:
            if not self._login():
                logger.warning("refresh login fallito per %s", self.email)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            logger.warning("refresh sessione fallito per %s: %s", self.email, exc)

    def _ensure_authenticated(self) -> bool:
        if self.token is not None and self.basket_id is not None:
            return True
        return self._login()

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
        if not self._resuming_session:
            # Locust non espone un hook dopo la pausa: la nuova sessione si apre
            # alla prima richiesta utile, senza bloccare il greenlet.
            self._resume_session_after_pause()
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError(f"percorso non interno per il traffico normale: {path!r}")
        method = method.upper()
        if path not in _AUTH_PATHS:
            self._maybe_refresh_session()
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

    def _page_get(self, path: str, *, name: str | None = None) -> Any:
        """GET di pagina/API con eventuale raffica di risorse correlate."""
        response = self._send("GET", path, name=name)
        self._maybe_page_burst(path)
        return response

    def _brief_pause(self) -> None:
        """Pausa breve tra richieste correlate di una raffica o navigazione."""
        _sleep(
            self._burst_rng.uniform(REQUEST_BURST_GAP_MIN_SEC, REQUEST_BURST_GAP_MAX_SEC)
        )

    def _burst_followups(self, primary: str) -> list[str]:
        """Risorse correlate alla pagina/API primaria, in ordine fisso."""
        static = tuple(catalogo.STATIC_PATHS)
        if primary.startswith("/api/Products/"):
            product = primary[len("/api/Products/"):].split("?", 1)[0]
            if product.isdigit():
                # Dettaglio prodotto: recensioni dello stesso prodotto + asset.
                return [f"/rest/products/{product}/reviews", *static]
        if primary.startswith("/rest/products/") and primary.endswith("/reviews"):
            parts = primary.split("/")
            if len(parts) >= 4 and parts[3].isdigit():
                # Recensioni: ritorno al dettaglio dello stesso prodotto + asset.
                return [f"/api/Products/{parts[3]}", *static]
        if primary == "/":
            # Home: lista prodotti caricata dall'app + asset della pagina.
            return ["/api/Products", *static]
        if primary == "/api/Products":
            # Lista prodotti: tags/categorie del catalogo + asset.
            return ["/rest/tags", *static]
        if primary == "/rest/tags":
            # Tags/categorie: griglia prodotti + asset.
            return ["/api/Products", *static]
        if primary.startswith("/rest/products/search"):
            # Ricerca: asset della pagina risultati.
            return list(static)
        if primary.startswith("/rest/basket/"):
            # Carrello: disponibilita prodotti + asset.
            return ["/api/Quantitys", *static]
        if primary in static:
            return [path for path in [*static, "/api/Products"] if path != primary]
        return list(static)

    def _burst_request_name(self, path: str) -> str | None:
        """Nome Locust raggruppato per follow-up con ID dinamici."""
        if path.startswith("/api/Products/"):
            suffix = path[len("/api/Products/"):]
            if suffix.isdigit():
                return "GET /api/Products/:id"
        if path.startswith("/rest/products/") and path.endswith("/reviews"):
            suffix = path[len("/rest/products/"):-len("/reviews")]
            if suffix.isdigit():
                return "GET /rest/products/:id/reviews"
        return None

    def _maybe_page_burst(self, primary: str) -> None:
        """Raffica di 2-4 richieste ravvicinate con probabilita configurabile."""
        if self._in_burst or self._burst_rng.random() >= REQUEST_BURST_PROB:
            return
        total = self._burst_rng.randint(
            REQUEST_BURST_MIN_REQUESTS, REQUEST_BURST_MAX_REQUESTS
        )
        followups = self._burst_followups(primary)
        self._in_burst = True
        try:
            for index in range(total - 1):
                self._brief_pause()
                follow = followups[index % len(followups)]
                self._send(
                    "GET",
                    follow,
                    name=self._burst_request_name(follow),
                )
        finally:
            self._in_burst = False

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
            data = payload.get("data", [])
            self.product_ids = [
                int(item["id"])
                for item in data
                if isinstance(item, dict) and "id" in item
            ]
            self._products_loaded = bool(self.product_ids)
            names: list[str] = []
            for item in data:
                if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                    continue
                term = item["name"].strip().lower().split("(", 1)[0].strip()
                if (
                    term
                    and term not in names
                    and term not in catalogo.SEARCH_TERMS
                ):
                    names.append(term)
            self._derived_search_terms = sorted(names)[:MAX_DERIVED_SEARCH_TERMS]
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

    def _search_terms(self) -> tuple[str, ...]:
        """Termini base piu un piccolo set derivato dal catalogo prodotti reale."""
        self._ensure_products()
        if not self._derived_search_terms:
            return catalogo.SEARCH_TERMS
        return catalogo.SEARCH_TERMS + tuple(self._derived_search_terms)

    def _search(self) -> None:
        path = self._varied_search_path(self._search_terms())
        self._page_get(path, name="GET /rest/products/search")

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
