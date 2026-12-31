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
from urllib.parse import unquote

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


_FAKE_PRODUCT_NAMES = (
    "Apple Juice",
    "Orange Juice",
    "Lemon Juice",
    "Strawberry Juice",
    "Melon Juice",
    "Guava Juice",
    "Pear Juice",
    "Peach Juice",
    "Banana Juice",
    "Pineapple Juice",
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
            return _FakeResponse(
                200,
                {
                    "data": [
                        {"id": index, "name": name}
                        for index, name in enumerate(_FAKE_PRODUCT_NAMES, start=1)
                    ]
                },
            )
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

    def setUp(self) -> None:
        # Le pause brevi delle raffiche non devono rallentare i test unitari.
        patcher = mock.patch.object(base, "_sleep", lambda seconds: None)
        patcher.start()
        self.addCleanup(patcher.stop)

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
        with mock.patch.object(base, "load_wave_factor", return_value=1.0):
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

    def test_sessione_lunga_oltre_soglia_progressione_e_ripartenza_sicura(self) -> None:
        user = _make_user(navigatore.NavigatorUser, 40)
        calls_before = len(user.client.calls)
        user._session_active_until = time.monotonic() - 1
        rng_before = user.rng.getstate()
        pause = user.wait_time()
        # Il ramo pausa non deve consumare lo stream RNG di attese/task.
        self.assertEqual(user.rng.getstate(), rng_before)
        self.assertGreater(pause, 0)
        rng_during_pause = user.rng.getstate()
        self.assertGreater(user.wait_time(), 0)
        self.assertEqual(user.rng.getstate(), rng_during_pause)
        # La pausa tra sessioni supera sempre la soglia di progressione (300 s).
        self.assertGreater(pause, 300)
        self.assertGreaterEqual(pause, impostazioni.SESSION_PAUSE_MIN_SEC)
        self.assertLessEqual(pause, impostazioni.SESSION_PAUSE_MAX_SEC)
        self.assertEqual(len(user.client.calls), calls_before)
        # A pausa conclusa la nuova sessione riparte da un ingresso sicuro.
        user._session_pause_until = time.monotonic() - 1
        auth_before = user.client.headers["Authorization"]
        user._send("GET", "/rest/tags")
        new_calls = user.client.calls[calls_before:]
        self.assertTrue(new_calls)
        first_path = new_calls[0][1]
        self.assertTrue(
            first_path in ("/", "/api/Products")
            or first_path.startswith("/rest/products/search?q=")
        )
        self.assertEqual(new_calls[-1][1], "/rest/tags")
        self.assertEqual(user.client.headers["Authorization"], auth_before)
        self.assertIsNone(user._session_pause_until)
        self.assertGreater(user._session_active_until, time.monotonic())

    def test_sessioni_deterministiche_e_ritmo_variato_per_sessione(self) -> None:
        def trace(index: int) -> tuple[tuple[object, ...], list[float]]:
            user = _make_user(navigatore.NavigatorUser, index)
            events: list[object] = []
            paces: list[float] = []
            for _ in range(5):
                paces.append(round(user._session_pace, 12))
                user._session_active_until = time.monotonic() - 1
                events.append(("pause", round(user.wait_time(), 12)))
                user._session_pause_until = time.monotonic() - 1
                before = len(user.client.calls)
                user._resume_session_after_pause()
                events.append(
                    tuple((method, path) for method, path, _ in user.client.calls[before:])
                )
            return tuple(events), paces

        trace_a, paces_a = trace(41)
        trace_b, paces_b = trace(41)
        self.assertEqual(trace_a, trace_b)
        self.assertEqual(paces_a, paces_b)
        # Il ritmo varia tra sessioni dello stesso utente.
        self.assertGreater(len(set(paces_a)), 1)
        for pause_event in trace_a[0::2]:
            self.assertIsInstance(pause_event, tuple)
            self.assertGreater(pause_event[1], 300)

    def test_raffica_richieste_ravvicinate_solo_endpoint_sicuri(self) -> None:
        user = _make_user(navigatore.NavigatorUser, 45)
        start = len(user.client.calls)
        with (
            mock.patch.object(base, "REQUEST_BURST_PROB", 1.0),
            mock.patch.object(base, "_sleep") as sleeps,
        ):
            user._page_get("/api/Products", name="GET /api/Products")
        burst_calls = user.client.calls[start:]
        self.assertGreaterEqual(len(burst_calls), impostazioni.REQUEST_BURST_MIN_REQUESTS)
        self.assertLessEqual(len(burst_calls), impostazioni.REQUEST_BURST_MAX_REQUESTS)
        self.assertEqual(len(sleeps.call_args_list), len(burst_calls) - 1)
        for sleep_call in sleeps.call_args_list:
            gap = sleep_call.args[0]
            self.assertGreaterEqual(gap, impostazioni.REQUEST_BURST_GAP_MIN_SEC)
            self.assertLessEqual(gap, impostazioni.REQUEST_BURST_GAP_MAX_SEC)
            self.assertLess(gap, 0.3)
        allowed = set(catalogo.STATIC_PATHS) | {"/api/Products", "/rest/tags"}
        for method, path, _ in burst_calls:
            self.assertEqual(method, "GET")
            self.assertIn(path, allowed)

        quiet = _make_user(navigatore.NavigatorUser, 46)
        start_quiet = len(quiet.client.calls)
        with (
            mock.patch.object(base, "REQUEST_BURST_PROB", 0.0),
            mock.patch.object(base, "_sleep") as quiet_sleeps,
        ):
            quiet._page_get("/api/Products", name="GET /api/Products")
        self.assertEqual(len(quiet.client.calls) - start_quiet, 1)
        quiet_sleeps.assert_not_called()

    def test_nessun_path_o_ua_di_attacco_nei_profili(self) -> None:
        profili = (
            navigatore.NavigatorUser,
            acquirente.BuyerUser,
            distratto.DistractedUser,
        )
        markers = (
            "cyberai-attack",
            "/.env",
            "/.git",
            "wp-admin",
            "wp-login",
            "etc/passwd",
            "union select",
            "<script",
            "..",
        )
        for index, cls in enumerate(profili, start=60):
            user = _make_user(cls, index)
            if hasattr(user, "browse_categories"):
                user.browse_categories()
            if hasattr(user, "product_detail_then_home"):
                user.product_detail_then_home()
            user._page_get("/api/Products")
            self.assertFalse(user.user_agent.startswith("cyberai-attack/"))
            for _, path, _ in user.client.calls:
                self.assertTrue(path.startswith("/"))
                self.assertFalse(path.startswith("//"))
                self.assertNotIn("://", path)
                lower = path.lower()
                for marker in markers:
                    self.assertNotIn(marker, lower)

    def test_validazione_parametri_sessione_e_raffica(self) -> None:
        self.assertGreater(impostazioni.SESSION_PAUSE_MIN_SEC, 300)
        self.assertGreater(impostazioni.SESSION_PAUSE_MIN_SEC, impostazioni.SESSION_GAP_SEC)
        self.assertLessEqual(
            impostazioni.SESSION_ACTIVE_MIN_SEC, impostazioni.SESSION_ACTIVE_MAX_SEC
        )
        self.assertGreaterEqual(impostazioni.REQUEST_BURST_MIN_REQUESTS, 2)
        self.assertLessEqual(impostazioni.REQUEST_BURST_MAX_REQUESTS, 4)
        for patch_args in (
            {"SESSION_PAUSE_MIN_SEC": 100.0},
            {"SESSION_ACTIVE_MIN_SEC": 0.0},
            {"REQUEST_BURST_PROB": 1.5},
            {"REQUEST_BURST_MIN_REQUESTS": 1},
            {"LOAD_WAVE_PRIMARY_PERIOD_SEC": 0.0},
            {"LOAD_WAVE_PRIMARY_AMP": 0.95},
            {"USER_SPEED_SIGMA": -0.1},
        ):
            with self.subTest(patch_args=patch_args):
                target, value = next(iter(patch_args.items()))
                with (
                    mock.patch.object(impostazioni, target, value),
                    self.assertRaises(RuntimeError),
                ):
                    impostazioni._validate_timing_params()

    def test_default_session_gap_allineato_a_impostazioni_esperimento(self) -> None:
        from src.esperimento.impostazioni import DEFAULTS
        spec = importlib.util.spec_from_file_location(
            "impostazioni_gap_allineata", impostazioni.__file__
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        env = dict(_IMPORT_ENV)
        env.pop("PROGRESSIONE_SESSION_GAP_SEC", None)
        module = importlib.util.module_from_spec(spec)
        with mock.patch.dict(os.environ, env, clear=True):
            spec.loader.exec_module(module)
        self.assertEqual(
            module.SESSION_GAP_SEC,
            int(DEFAULTS["PROGRESSIONE_SESSION_GAP_SEC"]),
        )

    def test_progressione_session_gap_da_ambiente(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "impostazioni_gap_isolata", impostazioni.__file__
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        for raw, expected in (("", 300), ("240", 240)):
            with self.subTest(raw=raw):
                env = dict(_IMPORT_ENV)
                if raw:
                    env["PROGRESSIONE_SESSION_GAP_SEC"] = raw
                else:
                    env.pop("PROGRESSIONE_SESSION_GAP_SEC", None)
                module = importlib.util.module_from_spec(spec)
                with mock.patch.dict(os.environ, env, clear=True):
                    spec.loader.exec_module(module)
                self.assertEqual(module.SESSION_GAP_SEC, expected)
        for raw in ("0", "-5", "abc"):
            with self.subTest(raw=raw):
                env = dict(_IMPORT_ENV)
                env["PROGRESSIONE_SESSION_GAP_SEC"] = raw
                module = importlib.util.module_from_spec(spec)
                with (
                    mock.patch.dict(os.environ, env, clear=True),
                    self.assertRaises(RuntimeError),
                ):
                    spec.loader.exec_module(module)

    def test_onde_di_carico_dolci_deterministiche_e_modulano_attese(self) -> None:
        origin = base.WAVE_ORIGIN_MONOTONIC
        values = [
            base.load_wave_factor(origin + second)
            for second in range(0, 9660, 5)
        ]
        self.assertEqual(
            values,
            [
                base.load_wave_factor(origin + second)
                for second in range(0, 9660, 5)
            ],
        )
        amp = (
            impostazioni.LOAD_WAVE_PRIMARY_AMP
            + impostazioni.LOAD_WAVE_SECONDARY_AMP
        )
        self.assertTrue(all(1.0 - amp <= value <= 1.0 + amp for value in values))
        self.assertGreater(max(values) - min(values), 0.2)
        for before, after in pairwise(values):
            self.assertLess(abs(after - before), 0.05)
        self.assertAlmostEqual(sum(values) / len(values), 1.0, delta=0.02)

        def waits(index: int, wave: float) -> list[float]:
            user = _make_user(navigatore.NavigatorUser, index)
            with mock.patch.object(base, "load_wave_factor", return_value=wave):
                return [user.wait_time() for _ in range(40)]

        high_wave = waits(71, 0.75)
        low_wave = waits(71, 1.25)
        ratio = 0.75 / 1.25
        for slow, fast in zip(high_wave, low_wave):
            self.assertAlmostEqual(fast / slow, ratio, places=9)

    def test_eterogeneita_utente_deterministica_e_bilanciamento(self) -> None:
        speeds = [
            _make_user(navigatore.NavigatorUser, index).speed
            for index in range(1, 81)
        ]
        again = [
            _make_user(navigatore.NavigatorUser, index).speed
            for index in range(1, 81)
        ]
        self.assertEqual(speeds, again)
        self.assertTrue(
            all(
                impostazioni.USER_SPEED_MIN <= speed <= impostazioni.USER_SPEED_MAX
                for speed in speeds
            )
        )
        self.assertLess(min(speeds), 0.9)
        self.assertGreater(max(speeds), 1.1)
        self.assertGreater(len(set(speeds)), 30)
        self.assertAlmostEqual(sum(speeds) / len(speeds), 1.0, delta=0.1)
        active_mean = 0.5 * (
            impostazioni.SESSION_ACTIVE_MIN_SEC + impostazioni.SESSION_ACTIVE_MAX_SEC
        )
        pause_mean = 0.5 * (
            impostazioni.SESSION_PAUSE_MIN_SEC + impostazioni.SESSION_PAUSE_MAX_SEC
        )
        burst_multiplier = 1.0 + impostazioni.REQUEST_BURST_PROB * (
            0.5
            * (
                impostazioni.REQUEST_BURST_MIN_REQUESTS
                + impostazioni.REQUEST_BURST_MAX_REQUESTS
            )
            - 1.0
        )
        expected_balance = (
            active_mean / (active_mean + pause_mean)
        ) * burst_multiplier
        self.assertAlmostEqual(
            impostazioni.LOAD_BALANCE_FACTOR,
            expected_balance,
            places=12,
        )
        self.assertAlmostEqual(impostazioni.LOAD_BALANCE_FACTOR, 0.777, delta=0.005)

    def test_flusso_recensioni_dopo_dettaglio_stesso_prodotto(self) -> None:
        with mock.patch.object(base, "REQUEST_BURST_PROB", 0.0):
            user = _make_user(navigatore.NavigatorUser, 72)
            start = len(user.client.calls)
            self.assertIsNone(user._current_product_id)
            user.view_product_reviews()
            paths = [path for _, path, _ in user.client.calls[start:]]
            detail_index, detail_path = next(
                (index, path)
                for index, path in enumerate(paths)
                if path.startswith("/api/Products/")
            )
            review_index, review_path = next(
                (index, path)
                for index, path in enumerate(paths)
                if path.startswith("/rest/products/") and path.endswith("/reviews")
            )
            self.assertLess(detail_index, review_index)
            product_id = detail_path.rsplit("/", 1)[-1]
            self.assertEqual(review_path, f"/rest/products/{product_id}/reviews")
            self.assertIsNone(user._current_product_id)
            user.view_product()
            self.assertIsNotNone(user._current_product_id)
            user.view_home()
            self.assertIsNone(user._current_product_id)

    def test_flusso_acquirente_carrello_checkout_coerente(self) -> None:
        with mock.patch.object(base, "REQUEST_BURST_PROB", 0.0):
            buyer = _make_user(acquirente.BuyerUser, 73)
            start = len(buyer.client.calls)
            buyer.checkout()
            self.assertEqual(len(buyer.client.calls), start)
            buyer.view_product()
            product_id = buyer._current_product_id
            self.assertIsNotNone(product_id)
            buyer.add_to_cart()
            self.assertIsNone(buyer._current_product_id)
            self.assertIn(product_id, buyer.products_in_basket)
            buyer.checkout()
            new_calls = [
                (method, path)
                for method, path, _ in buyer.client.calls[start:]
            ]
            detail_index = next(
                index
                for index, (_, path) in enumerate(new_calls)
                if path == f"/api/Products/{product_id}"
            )
            add_index = next(
                index
                for index, call in enumerate(new_calls)
                if call == ("POST", "/api/BasketItems")
            )
            checkout_index = next(
                index
                for index, (method, path) in enumerate(new_calls)
                if method == "POST" and path.endswith("/checkout")
            )
            self.assertLess(detail_index, add_index)
            self.assertLess(add_index, checkout_index)

    def test_raffica_correlata_a_pagina_e_prodotto(self) -> None:
        user = _make_user(navigatore.NavigatorUser, 74)
        cases = (
            (
                "/api/Products/3",
                ["/rest/products/3/reviews", *catalogo.STATIC_PATHS],
            ),
            ("/", ["/api/Products", *catalogo.STATIC_PATHS]),
            ("/rest/tags", ["/api/Products", *catalogo.STATIC_PATHS]),
            (
                "/rest/products/search?q=juice&_=1",
                list(catalogo.STATIC_PATHS),
            ),
        )
        for primary, expected in cases:
            start = len(user.client.calls)
            with (
                mock.patch.object(base, "REQUEST_BURST_PROB", 1.0),
                mock.patch.object(base, "_sleep"),
            ):
                user._page_get(primary)
            calls = user.client.calls[start:]
            self.assertEqual(calls[0][1], primary)
            followups = [path for _, path, _ in calls[1:]]
            self.assertGreaterEqual(len(followups), 1)
            self.assertEqual(followups, expected[: len(followups)])
            for _, path, kwargs in calls[1:]:
                if path.startswith("/api/Products/") and path.rsplit("/", 1)[-1].isdigit():
                    self.assertEqual(kwargs.get("name"), "GET /api/Products/:id")
                if path.startswith("/rest/products/") and path.endswith("/reviews"):
                    self.assertEqual(
                        kwargs.get("name"), "GET /rest/products/:id/reviews"
                    )

    def test_termini_derivati_catalogo_e_template_legittimi(self) -> None:
        with mock.patch.object(base, "REQUEST_BURST_PROB", 0.0):
            user = _make_user(navigatore.NavigatorUser, 75)
            terms = user._search_terms()
            derived = [term for term in terms if term not in catalogo.SEARCH_TERMS]
            self.assertTrue(derived)
            self.assertLessEqual(len(derived), impostazioni.MAX_DERIVED_SEARCH_TERMS)
            self.assertEqual(derived, sorted(set(derived)))
            self.assertTrue(all(term and term == term.lower() for term in derived))
            for _ in range(15):
                user._search()
            search_terms = []
            for _, path, _ in user.client.calls:
                if path.startswith("/rest/products/search?q="):
                    query = unquote(path.split("q=", 1)[1].split("&", 1)[0])
                    self.assertTrue(query)
                    search_terms.append(query)
            self.assertTrue(set(search_terms).issubset(set(terms)))
            self.assertLessEqual(len(set(search_terms)), len(set(terms)))
            self.assertFalse(
                any(catalogo.NOT_FOUND_PATH in path for _, path, _ in user.client.calls)
            )

            nav = _make_user(navigatore.NavigatorUser, 76)
            nav.search_products()
            nav.view_product()
            nav.view_product_reviews()
            nav.view_tags()
            nav.submit_feedback()
            buyer = _make_user(acquirente.BuyerUser, 77)
            buyer.view_products()
            buyer.view_product()
            buyer.add_to_cart()
            buyer.view_basket()
            buyer.checkout()
            nav_paths = [(method, path) for method, path, _ in nav.client.calls]
            buyer_paths = [(method, path) for method, path, _ in buyer.client.calls]
            all_paths = nav_paths + buyer_paths
            self.assertTrue(
                any(
                    path.startswith("/rest/products/search?q=") and "q=&" not in path
                    for _, path in nav_paths
                )
            )
            self.assertTrue(
                any(path.startswith("/api/Products/") for _, path in nav_paths)
            )
            self.assertTrue(
                any(
                    path.startswith("/rest/products/") and path.endswith("/reviews")
                    for _, path in nav_paths
                )
            )
            self.assertTrue(
                any(
                    method == "POST" and path == "/api/Feedbacks"
                    for method, path in nav_paths
                )
            )
            self.assertTrue(any(path == "/rest/tags" for _, path in nav_paths))
            self.assertTrue(
                any(method == "POST" and path == "/api/BasketItems" for method, path in buyer_paths)
            )
            self.assertTrue(any(path == "/rest/basket/1" for _, path in buyer_paths))
            self.assertTrue(
                any(method == "POST" and path.endswith("/checkout") for method, path in buyer_paths)
            )
            for _, path in all_paths:
                self.assertNotIn(catalogo.NOT_FOUND_PATH, path)


if __name__ == "__main__":
    unittest.main()
