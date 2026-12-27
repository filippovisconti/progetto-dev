#!/usr/bin/env python3
"""Test unitari dei profili di traffico normale (senza Locust né rete reale)."""

from __future__ import annotations

import importlib.util
import os
import random
import sys
import time
import types
import unittest
from itertools import pairwise
from pathlib import Path
from typing import Self
from unittest import mock

if "locust" not in sys.modules:
    _locust = types.ModuleType("locust")

    class _HttpUser:
        """Stub minimo di locust.HttpUser per l'import dei profili su host."""

    def _task(weight: int = 1):
        if callable(weight):
            return weight

        def decorator(func):
            return func

        return decorator

    def _parse_timespan(raw: str) -> int:
        units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
        if raw and raw[-1] in units:
            return int(raw[:-1]) * units[raw[-1]]
        return int(raw)

    _locust.HttpUser = _HttpUser
    _locust.task = _task
    _util = types.ModuleType("locust.util")
    _timespan = types.ModuleType("locust.util.timespan")
    _timespan.parse_timespan = _parse_timespan
    _util.timespan = _timespan
    _locust.util = _util
    sys.modules["locust"] = _locust
    sys.modules["locust.util"] = _util
    sys.modules["locust.util.timespan"] = _timespan

from tests.test_traffico import load_config

_ROOT = Path(__file__).resolve().parent.parent
_CONFIG = load_config(_ROOT / "config" / "config.env")
_IMPORT_ENV = dict(_CONFIG)
_IMPORT_ENV.setdefault("RUN_NAME", "train")
with mock.patch.dict(os.environ, _IMPORT_ENV, clear=True):
    from src.esperimento.traffico.traffico_normale import catalogo, impostazioni
    from src.esperimento.traffico.traffico_normale.utenti import (
        acquirente,
        base,
        distratto,
        navigatore,
    )


class _FakeResponse:
    """Risposta finta con interfaccia minima di Locust."""

    def __init__(self, status_code: int, payload: dict[str, object] | None = None) -> None:
        self.status_code = status_code
        self._payload = payload or {}
        self.failures: list[str] = []
        self.successes = 0

    def json(self) -> dict[str, object]:
        return self._payload

    def success(self) -> None:
        self.successes += 1

    def failure(self, message: str) -> None:
        self.failures.append(message)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False


class _FakeClient:
    """Client Locust finto che registra metodo, URI e kwargs."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, object]]] = []
        self.responses: list[_FakeResponse] = []
        self.headers: dict[str, str] = {}
        self._item_id = 10
        self.captcha_status = 200
        self.captcha_payload: dict[str, object] = {"captchaId": 7, "answer": "abc123"}
        self.login_status = 200
        self.login_token = "tok"

    def _response(self, method: str, path: str) -> _FakeResponse:
        if path == "/rest/captcha/" and method == "GET":
            if self.captcha_status != 200:
                return _FakeResponse(self.captcha_status)
            return _FakeResponse(200, dict(self.captcha_payload))
        if path == "/api/Products" and method == "GET":
            return _FakeResponse(200, {"data": [{"id": i} for i in range(1, 11)]})
        if path.startswith(catalogo.NOT_FOUND_PATH):
            return _FakeResponse(404)
        if path == "/api/Quantitys" and method == "GET":
            return _FakeResponse(200, {"data": [{"ProductId": i, "quantity": 5} for i in range(1, 11)]})
        if path == "/rest/user/login" and method == "POST":
            if self.login_status != 200:
                return _FakeResponse(self.login_status)
            return _FakeResponse(
                200,
                {"authentication": {"token": self.login_token, "bid": 1}},
            )
        if path == "/api/Users" and method == "POST":
            return _FakeResponse(201)
        if path == "/api/BasketItems" and method == "POST":
            self._item_id += 1
            return _FakeResponse(200, {"data": {"id": self._item_id}})
        if path == "/api/Feedbacks" and method == "POST":
            return _FakeResponse(201)
        return _FakeResponse(200)

    def _call(
        self,
        method: str,
        path: str,
        kwargs: dict[str, object],
    ) -> _FakeResponse:
        self.calls.append((method, path, kwargs))
        response = self._response(method, path)
        self.responses.append(response)
        return response

    def get(self, path: str, **kwargs: object) -> _FakeResponse:
        return self._call("GET", path, kwargs)

    def post(self, path: str, **kwargs: object) -> _FakeResponse:
        return self._call("POST", path, kwargs)

    def put(self, path: str, **kwargs: object) -> _FakeResponse:
        return self._call("PUT", path, kwargs)

    def delete(self, path: str, **kwargs: object) -> _FakeResponse:
        return self._call("DELETE", path, kwargs)

    def patch(self, path: str, **kwargs: object) -> _FakeResponse:
        return self._call("PATCH", path, kwargs)


def _make_user(cls: type[base.BaseUser], index: int) -> base.BaseUser:
    user = cls.__new__(cls)
    user.client = _FakeClient()
    with mock.patch.object(
        base,
        "allocate_user_slot",
        return_value=(index, f"10.55.2.{index + 1}"),
    ):
        user.on_start()
    return user


class TrafficoNormaleTest(unittest.TestCase):
    """Ripetizioni, UA, varietà di query/path, attese e determinismo."""

    def test_nessuna_ripetizione_immediata_stessa_coppia(self) -> None:
        user = _make_user(navigatore.NavigatorUser, 1)
        user._send("GET", "/api/Products")
        user._send("GET", "/api/Products")
        calls = [
            (method, path) for method, path, _ in user.client.calls
            if path not in base._AUTH_PATHS
        ]
        self.assertEqual(len(calls), 3)
        for before, after in pairwise(calls):
            self.assertNotEqual(before, after)
        # Anche un flusso di task ripetuto non crea coppie adiacenti identiche.
        user2 = _make_user(distratto.DistractedUser, 2)
        user2.empty_search()
        user2.empty_search()
        user2.open_page()
        pairs = [
            (method, path) for method, path, _ in user2.client.calls
        ]
        for before, after in pairwise(pairs):
            self.assertNotEqual(before, after)

    def test_ua_browser_variegati_e_mai_attacco(self) -> None:
        agents = [_make_user(navigatore.NavigatorUser, i).user_agent for i in range(20)]
        self.assertTrue(all(agent and not agent.startswith("cyberai-attack/") for agent in agents))
        self.assertGreaterEqual(len(set(agents)), 4)
        again = _make_user(navigatore.NavigatorUser, 3)
        self.assertEqual(agents[3], again.user_agent)

    def test_query_ricerche_uniche_e_niente_q_vuoto_ripetuto(self) -> None:
        user = _make_user(navigatore.NavigatorUser, 5)
        for _ in range(12):
            user._search()
        search_paths = [
            path for method, path, _ in user.client.calls
            if method == "GET" and path.startswith("/rest/products/search")
        ]
        self.assertEqual(len(search_paths), 12)
        self.assertEqual(len(set(search_paths)), 12)
        terms = []
        for path in search_paths:
            query = path.split("q=", 1)[1].split("&", 1)[0]
            self.assertTrue(query)
            terms.append(query)
            self.assertIn("&_=", path)
        self.assertGreater(len(set(terms)), 3)

        distracted = _make_user(distratto.DistractedUser, 7)
        distracted.empty_search()
        distracted.empty_search()
        paths = [path for _, path, _ in distracted.client.calls]
        self.assertEqual(paths.count("/rest/products/search?q="), 1)
        gibberish = [p for p in paths if p.startswith("/rest/products/search?q=") and p != "/rest/products/search?q="]
        self.assertTrue(gibberish)
        self.assertTrue(all("&_=" in path for path in gibberish))

    def test_percorsi_e_id_prodotto_variati(self) -> None:
        user = _make_user(navigatore.NavigatorUser, 4)
        ids = [user._pick_product_id() for _ in range(20)]
        self.assertTrue(all(value is not None for value in ids))
        self.assertGreater(len(set(ids)), 1)
        for before, after in pairwise(ids):
            self.assertNotEqual(before, after)
        user.view_product()
        user.view_product_reviews()
        user.view_product_reviews()
        product_paths = [
            path for _, path, _ in user.client.calls
            if path.startswith(("/api/Products/", "/rest/products/"))
        ]
        self.assertGreaterEqual(len(product_paths), 3)

    def test_metodi_e_body_realistici_senza_host_esterni(self) -> None:
        buyer = _make_user(acquirente.BuyerUser, 6)
        buyer.in_stock = set(range(1, 11))
        buyer.add_to_cart()
        buyer.update_basket_item()
        buyer.remove_basket_item()
        methods = {method for method, _, _ in buyer.client.calls}
        self.assertTrue({"POST", "PUT", "DELETE"}.issubset(methods))
        body_kwargs = [kwargs for method, path, kwargs in buyer.client.calls if method == "POST"]
        self.assertTrue(any("json" in kwargs for kwargs in body_kwargs))
        nav = _make_user(navigatore.NavigatorUser, 8)
        nav.submit_feedback()
        feedback_calls = [
            (method, path, kwargs)
            for method, path, kwargs in nav.client.calls
            if path == "/api/Feedbacks"
        ]
        self.assertEqual(len(feedback_calls), 1)
        self.assertEqual(feedback_calls[0][0], "POST")
        self.assertIn("json", feedback_calls[0][2])

        for user in (buyer, nav):
            for _, path, _ in user.client.calls:
                self.assertTrue(path.startswith("/"))
                self.assertFalse(path.startswith("//"))
                self.assertNotIn("://", path)
        with self.assertRaises(ValueError):
            nav._send("GET", "http://example.com/esterno")

    def test_feedback_include_captcha_e_non_parte_senza(self) -> None:
        user = _make_user(navigatore.NavigatorUser, 10)
        user.submit_feedback()
        paths = [(method, path) for method, path, _ in user.client.calls]
        self.assertIn(("GET", "/rest/captcha/"), paths)
        feedback_calls = [
            kwargs for method, path, kwargs in user.client.calls
            if method == "POST" and path == "/api/Feedbacks"
        ]
        self.assertEqual(len(feedback_calls), 1)
        body = feedback_calls[0]["json"]
        self.assertEqual(body["captchaId"], 7)
        self.assertEqual(body["captcha"], "abc123")
        self.assertIn("comment", body)
        self.assertIn("rating", body)

        broken = _make_user(navigatore.NavigatorUser, 11)
        broken.client.captcha_status = 503
        broken.submit_feedback()
        broken_captcha = [
            (path, kwargs) for _, path, kwargs in broken.client.calls
            if path == "/rest/captcha/"
        ]
        self.assertEqual([path for path, _ in broken_captcha], ["/rest/captcha/"])
        self.assertTrue(broken_captcha[0][1]["catch_response"])
        self.assertTrue(all(not r.failures for r in broken.client.responses))
        self.assertGreaterEqual(broken.client.responses[-1].successes, 1)

        incomplete = _make_user(navigatore.NavigatorUser, 12)
        incomplete.client.captcha_payload = {"captchaId": 7}
        incomplete.submit_feedback()
        self.assertEqual(
            [path for _, path, _ in incomplete.client.calls if path == "/rest/captcha/"],
            ["/rest/captcha/"],
        )

    def test_tutti_i_profili_si_autenticano_in_warmup(self) -> None:
        profili = (
            navigatore.NavigatorUser,
            acquirente.BuyerUser,
            distratto.DistractedUser,
        )
        for index, cls in enumerate(profili, start=30):
            with (
                self.subTest(profilo=cls.__name__),
                mock.patch.object(
                    base,
                    "WARMUP_END_MONOTONIC",
                    time.monotonic() + impostazioni.WARMUP_SECONDS,
                ),
            ):
                user = _make_user(cls, index)
                paths = [(method, path) for method, path, _ in user.client.calls]
                self.assertEqual(
                    paths[:2],
                    [("POST", "/api/Users"), ("POST", "/rest/user/login")],
                )
                self.assertEqual(user.token, "tok")
                self.assertEqual(user.client.headers["Authorization"], "Bearer tok")

    def test_refresh_post_warmup_rifa_login_e_aggiorna_token(self) -> None:
        user = _make_user(navigatore.NavigatorUser, 31)
        user.client.login_token = "nuovo-token"
        user._next_session_refresh = 0.0
        user._send("GET", "/rest/tags")
        logins = [
            (method, path) for method, path, _ in user.client.calls
            if path == "/rest/user/login"
        ]
        self.assertEqual(logins, [("POST", "/rest/user/login")] * 2)
        self.assertEqual(user.token, "nuovo-token")
        self.assertEqual(user.client.headers["Authorization"], "Bearer nuovo-token")
        self.assertEqual(user.client.calls[-1][1], "/rest/tags")

    def test_refresh_fallito_non_fa_cadere_utente(self) -> None:
        user = _make_user(navigatore.NavigatorUser, 32)
        user.client.login_status = 503
        user._next_session_refresh = 0.0
        user._send("GET", "/rest/tags")
        self.assertEqual(user.token, "tok")
        self.assertEqual(user.client.headers["Authorization"], "Bearer tok")
        self.assertEqual(user.client.calls[-1][1], "/rest/tags")

    def test_validazione_intervallo_refresh_da_config(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "impostazioni_isolata", impostazioni.__file__
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        for min_sec, max_sec in (("0", "120"), ("-1", "120"), ("60", "30"), ("30", "0")):
            with self.subTest(min=min_sec, max=max_sec):
                env = dict(_IMPORT_ENV)
                env["LOCUST_SESSION_REFRESH_MIN_SEC"] = min_sec
                env["LOCUST_SESSION_REFRESH_MAX_SEC"] = max_sec
                module = importlib.util.module_from_spec(spec)
                with (
                    mock.patch.dict(os.environ, env, clear=True),
                    self.assertRaises(RuntimeError),
                ):
                    spec.loader.exec_module(module)

    def test_attese_lognormali_clippate_deterministiche(self) -> None:
        low, high = impostazioni.WAIT_MIN_SEC, impostazioni.WAIT_MAX_SEC
        rng_a = random.Random(42)
        rng_b = random.Random(42)
        values = [base._clipped_lognormal(rng_a, low, high, 0.55) for _ in range(200)]
        same = [base._clipped_lognormal(rng_b, low, high, 0.55) for _ in range(200)]
        self.assertEqual(values, same)
        self.assertGreater(len(set(values)), 50)
        self.assertTrue(all(low <= value <= high for value in values))

        user_a = _make_user(navigatore.NavigatorUser, 9)
        user_b = _make_user(navigatore.NavigatorUser, 9)
        waits_a = [user_a.wait_time() for _ in range(300)]
        waits_b = [user_b.wait_time() for _ in range(300)]
        self.assertEqual(waits_a, waits_b)
        self.assertGreater(len(set(waits_a)), 30)
        self.assertTrue(all(value > 0 for value in waits_a))
        # La distribuzione include pause brevi da burst sotto la soglia minima ordinaria.
        self.assertTrue(any(value < low * user_a.pace for value in waits_a))

    def test_stesso_seed_stesse_sequenze(self) -> None:
        def sequence(index: int) -> list[tuple[str, str]]:
            user = _make_user(navigatore.NavigatorUser, index)
            user.view_home()
            user.list_products()
            user.list_products()
            user.search_products()
            user.search_products()
            user.view_product()
            user.view_static_asset()
            return [(method, path) for method, path, _ in user.client.calls]

        self.assertEqual(sequence(11), sequence(11))
        self.assertNotEqual(sequence(11), sequence(12))


if __name__ == "__main__":
    unittest.main()
