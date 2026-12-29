#!/usr/bin/env python3
"""Controllo di uscita della campagna D25–D30 e delle challenge.

Verifica la matrice 36 episodi, le 24 challenge, i due registri con colonne
esatte, UA univoci, IP del pool unico, storia benigna, riduzione dev e
finestra insufficiente. Nessuna richiesta reale: rete, clock e pause sono
sostituiti da mock.
"""

from __future__ import annotations

import base64
import contextlib
import csv
import dataclasses
import importlib.util
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import types
import unittest
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

if importlib.util.find_spec("requests") is None:
    _stub = types.ModuleType("requests")
    _stub.RequestException = RuntimeError  # type: ignore[attr-defined]
    _stub.Timeout = RuntimeError  # type: ignore[attr-defined]
    _stub.get = _stub.post = _stub.delete = _stub.put = lambda *a, **k: None
    _stub.Session = object  # type: ignore[attr-defined]
    sys.modules["requests"] = _stub

import requests

from src.esperimento.attacchi import challenges, varianti
from src.esperimento.attacchi.campagna_lib import (
    episodi,
    impostazioni,
    piano,
    strumenti,
)
from src.esperimento.attacchi.challenges_lib import trasporto
from tests.test_traffico import load_config, parse_timespan_seconds, parse_utc

ATTACK_COLUMNS = [
    "id_episodio",
    "inizio_utc",
    "fine_utc",
    "ip_attaccante",
    "strumento",
    "tipo_attacco",
    "categoria_owasp",
    "bersaglio",
    "famiglia",
    "difficolta",
    "user_agent",
]
REQUEST_COLUMNS = ["timestamp_utc", "ip", "metodo", "path", "user_agent"]
ALLOWED_CATEGORIES = {
    "A05:2025 Injection",
    "A01:2025 Broken Access Control",
    "A02:2025 Security Misconfiguration",
    "A07:2025 Authentication Failures",
}


PROPOSED_CONFIG = {
    # Valori proposti nel report per il potenziamento richieste (attesa @infra su config.env).
    "ATTACK_EASY_REQUESTS": "60",
    "ATTACK_MEDIA_REQUESTS": "60",
    "ATTACK_SLOW_REQUESTS": "60",
    "ATTACK_HISTORY_REQUESTS": "5",
    "ATTACK_MIN_PAUSE_SEC": "0.5",
    "ATTACK_MAX_PAUSE_SEC": "1.5",
    "ATTACK_SLOW_MIN_PAUSE_SEC": "1",
    "ATTACK_SLOW_MAX_PAUSE_SEC": "3",
    "NIKTO_MAX_DURATION_SEC": "60",
    "SQLMAP_MAX_DURATION_SEC": "20",
    "CHALLENGE_REPEATS": "5",
}


def _config() -> dict[str, str]:
    config = load_config(Path(__file__).resolve().parent.parent / "config" / "config.env")
    if "ATTACK_EASY_REQUESTS" not in config:
        config.update(PROPOSED_CONFIG)
    return config


class _Clock:
    """Clock finto che avanza di un secondo a ogni lettura."""

    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 12, 21, 10, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            self.now += timedelta(seconds=seconds)


def _csv_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _pool_file(tmp: Path, run: str, ips: list[str]) -> Path:
    path = tmp / f"ip_pool_{run}.json"
    path.write_text(
        json.dumps({
            "run": run,
            "seed": 303,
            "pool_cidr": "10.55.0.0/16",
            "ips": sorted(ips),
        }),
        encoding="utf-8",
    )
    return path


class VariantiTest(unittest.TestCase):
    """Matrice 4×3×N e 24 challenge deterministiche."""

    def setUp(self) -> None:
        self.config = _config()
        self.episodi = int(self.config["EPISODI_PER_CELLA"])
        patcher = mock.patch.dict(os.environ, self.config, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_matrice_36_celle_e_leve(self) -> None:
        episodes = varianti.episodi_matriz(
            "test1", 411, episodi_per_cella=self.episodi
        )
        self.assertEqual(len(episodes), 12 * self.episodi)
        self.assertEqual(len({e.id_episodio for e in episodes}), 12 * self.episodi)
        cells: dict[tuple[str, str], int] = {}
        for episode in episodes:
            cells[(episode.famiglia, episode.difficolta)] = cells.get(
                (episode.famiglia, episode.difficolta), 0
            ) + 1
            if episode.difficolta == "facile":
                self.assertTrue(episode.history)
                self.assertFalse(episode.shared_ip)
                self.assertFalse(episode.slow)
                self.assertTrue(episode.known_path)
                self.assertFalse(episode.encoded)
            elif episode.difficolta == "media":
                self.assertTrue(episode.history)
                self.assertFalse(episode.shared_ip)
                self.assertTrue(episode.encoded)
            else:
                self.assertFalse(episode.history)
                self.assertTrue(episode.shared_ip)
                self.assertTrue(episode.slow)
                self.assertFalse(episode.known_path)
        self.assertEqual(len(cells), 12)
        self.assertTrue(all(count == self.episodi for count in cells.values()))
        self.assertEqual({e.famiglia for e in episodes}, set(varianti.FAMIGLIE))
        self.assertIn("sqlmap.sh", {e.runner for e in episodes})
        self.assertIn("ffuf.sh", {e.runner for e in episodes})
        self.assertIn("nikto.sh", {e.runner for e in episodes})
        self.assertIn("http", {e.runner for e in episodes})

    def test_matrice_deterministica(self) -> None:
        self.assertEqual(
            varianti.episodi_matriz("test1", 411, episodi_per_cella=self.episodi),
            varianti.episodi_matriz("test1", 411, episodi_per_cella=self.episodi),
        )

    def test_cicli_id_univoci_e_seed_namespaced(self) -> None:
        primo = varianti.episodi_matriz(
            "test1", 411, episodi_per_cella=self.episodi, cycle=1
        )
        secondo = varianti.episodi_matriz(
            "test1", 411, episodi_per_cella=self.episodi, cycle=2
        )
        self.assertEqual(
            secondo,
            varianti.episodi_matriz(
                "test1", 411, episodi_per_cella=self.episodi, cycle=2
            ),
        )
        self.assertEqual(
            len({e.id_episodio for e in primo + secondo}),
            2 * 12 * self.episodi,
        )
        self.assertTrue(all(e.id_episodio.endswith("-c2") for e in secondo))
        self.assertNotEqual(
            [self._signature(e) for e in primo],
            [self._signature(e) for e in secondo],
        )

    def test_variazioni_http_uniche_e_deterministiche(self) -> None:
        for run, seed in (("test1", 411), ("test2", 412), ("test3", 413)):
            episodes = varianti.episodi_matriz(
                run, seed, episodi_per_cella=self.episodi
            )
            self.assertEqual(
                episodes,
                varianti.episodi_matriz(run, seed, episodi_per_cella=self.episodi),
            )
            self.assertTrue(any(e.runner == "http" for e in episodes))
            for episode in episodes:
                if episode.runner != "http":
                    self.assertEqual(episode.variazioni, ())
                    continue
                self.assertEqual(len(episode.variazioni), episode.richieste)
                self.assertEqual(
                    episode.variazioni[0], (episode.path, episode.payload)
                )
                self.assertEqual(
                    len(set(episode.variazioni)),
                    episode.richieste,
                    f"{run}: coppie duplicate in {episode.id_episodio}",
                )
                for path, _ in episode.variazioni:
                    self.assertTrue(path.startswith("/"))
                    self.assertNotIn("://", path)
        for episode in varianti.episodi_challenge("challenge", 414):
            self.assertEqual(episode.variazioni, ())

    def test_richieste_per_difficolta_da_config(self) -> None:
        episodes = varianti.episodi_matriz(
            "test1", 411, episodi_per_cella=self.episodi
        )
        expected = {
            "facile": int(self.config["ATTACK_EASY_REQUESTS"]),
            "media": int(self.config["ATTACK_MEDIA_REQUESTS"]),
            "difficile": int(self.config["ATTACK_SLOW_REQUESTS"]),
        }
        for episode in episodes:
            self.assertEqual(episode.richieste, expected[episode.difficolta])

    @staticmethod
    def _signature(episode: varianti.Episodio) -> tuple[Any, ...]:
        return (
            episode.famiglia,
            episode.difficolta,
            episode.strumento,
            episode.method,
            episode.path,
            episode.payload,
            episode.runner,
        )

    def test_varianti_uniche_tre_semi(self) -> None:
        signatures: list[tuple[Any, ...]] = []
        for run, seed in (("test1", 411), ("test2", 412), ("test3", 413)):
            episodes = varianti.episodi_matriz(
                run, seed, episodi_per_cella=self.episodi
            )
            self.assertEqual(
                episodes,
                varianti.episodi_matriz(run, seed, episodi_per_cella=self.episodi),
            )
            self.assertEqual(len(episodes), 36)
            seed_signatures = [self._signature(episode) for episode in episodes]
            self.assertEqual(len(set(seed_signatures)), 36)
            signatures.extend(seed_signatures)
            for episode in episodes:
                self.assertTrue(episode.path.startswith("/"))
                self.assertNotIn("://", episode.path)
                if episode.famiglia == "autenticazione":
                    self.assertTrue(json.loads(episode.payload))
                elif episode.famiglia == "injection" and episode.difficolta == "difficile":
                    self.assertIn(json.loads(episode.payload)["rating"], range(1, 6))
        self.assertEqual(len(set(signatures)), 108)

    def test_id_e_varianti_disgiunti_per_run(self) -> None:
        runs = (("test1", 411), ("test2", 412), ("test3", 413))
        ids_per_run: dict[str, set[str]] = {}
        signatures_per_run: dict[str, set[tuple[Any, ...]]] = {}
        for run, seed in runs:
            episodes = varianti.episodi_matriz(
                run, seed, episodi_per_cella=self.episodi
            )
            self.assertEqual(
                episodes,
                varianti.episodi_matriz(run, seed, episodi_per_cella=self.episodi),
            )
            for episode in episodes:
                self.assertTrue(episode.id_episodio.startswith(f"{run}-"))
            ids_per_run[run] = {e.id_episodio for e in episodes}
            signatures_per_run[run] = {self._signature(e) for e in episodes}
        for i, (run_a, _) in enumerate(runs):
            for run_b, _ in runs[i + 1:]:
                self.assertFalse(ids_per_run[run_a] & ids_per_run[run_b])
                self.assertNotEqual(
                    signatures_per_run[run_a], signatures_per_run[run_b]
                )
                self.assertTrue(
                    signatures_per_run[run_a] - signatures_per_run[run_b]
                )

    def test_challenge_24_una_volta(self) -> None:
        episodes = varianti.episodi_challenge("challenge", 414)
        self.assertEqual(len(episodes), 24)
        slugs = [(e.challenge_group, e.challenge_slug) for e in episodes]
        self.assertEqual(len(set(slugs)), 24)
        self.assertTrue(all(e.difficolta == "challenge" for e in episodes))
        self.assertTrue(all(e.runner == "challenges.py" for e in episodes))
        self.assertEqual({e.famiglia for e in episodes}, set(challenges.GROUPS))

    def test_generalizzazione_18_episodi_deterministici(self) -> None:
        count = int(self.config["GENERALIZZAZIONE_EPISODI"])
        episodes = varianti.episodi_generalizzazione("conferma", 411)
        self.assertEqual(len(episodes), count)
        self.assertEqual(
            episodes,
            varianti.episodi_generalizzazione("conferma", 411),
        )
        self.assertEqual(
            {e.id_episodio for e in episodes},
            {f"conferma-gobuster-{index:02d}" for index in range(1, count + 1)},
        )
        for episode in episodes:
            self.assertEqual(episode.id_episodio[: len("conferma-")], "conferma-")
            self.assertEqual(episode.strumento, "gobuster")
            self.assertEqual(episode.runner, "gobuster.sh")
            self.assertEqual(episode.tipo_attacco, "scanning-gobuster")
            self.assertEqual(episode.famiglia, "scanning-rate")
            self.assertEqual(episode.difficolta, "media")
            self.assertEqual(episode.path, "/")
            self.assertEqual(episode.method, "GET")
            self.assertEqual(episode.richieste, 0)
            self.assertFalse(episode.slow)
            self.assertTrue(episode.history)
            self.assertFalse(episode.shared_ip)
            self.assertEqual(episode.variazioni, ())


class CampagnaTest(unittest.TestCase):
    """Piano, registri, IP, UA e storia benigna senza rete reale."""

    def setUp(self) -> None:
        self.config = _config()
        self.cidr = self.config["IP_POOL_CIDR"]
        self.episodi = int(self.config["EPISODI_PER_CELLA"])
        self.active = ["10.55.1.10", "10.55.1.11"]
        patcher = mock.patch.dict(os.environ, self.config, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _run(
        self,
        *,
        mode: str,
        run: str,
        seed: int,
        profile: str = "prod",
        seconds: int = 10000,
        tmp: Path,
        pool_path: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[_Clock, list[tuple[Any, ...]]]:
        clock = _Clock()
        env = dict(self.config)
        env.update({
            "RUN_NAME": run,
            "RUN_PROFILE": profile,
            "RUN_SEED": str(seed),
            "SEED_ATTACK": str(seed),
            "ATTACK_MODE": mode,
            "ATTACK_DEADLINE_UTC": impostazioni._stamp(
                clock.now + timedelta(seconds=seconds)
            ),
            "ATTACK_OUT_DIR": str(tmp),
        })
        if extra_env:
            env.update(extra_env)
        if pool_path is not None:
            env["IP_POOL_PATH"] = str(pool_path)
        else:
            env.pop("IP_POOL_PATH", None)
        benign_calls: list[tuple[Any, ...]] = []
        with mock.patch.dict(os.environ, env, clear=True):
            piano.main(
                utc_now=clock,
                benign_history=lambda *a, **k: benign_calls.append(a),
                execute=lambda *a, **k: None,
                sleep=clock.sleep,
            )
        return clock, benign_calls

    def test_matrice_prod_completa(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            pool = _pool_file(tmp, "test1", self.active)
            _clock, benign_calls = self._run(
                mode="matrice", run="test1", seed=411, tmp=tmp, pool_path=pool
            )
            attack = _csv_rows(tmp / "registro_attacchi_test1.csv")
            requests_rows = _csv_rows(tmp / "registro_richieste_test1.csv")
            with (tmp / "registro_richieste_test1.csv").open(
                encoding="utf-8", newline=""
            ) as handle:
                requests_header = next(csv.reader(handle))
        self.assertGreater(len(attack), 36)
        self.assertTrue(any(row["id_episodio"].endswith("-c2") for row in attack))
        self.assertEqual(len({row["id_episodio"] for row in attack}), len(attack))
        self.assertEqual(list(attack[0]), ATTACK_COLUMNS)
        self.assertEqual(requests_header, REQUEST_COLUMNS)
        # Esecuzione finta senza richieste reali: nessuna riga sintetica.
        self.assertEqual(requests_rows, [])
        self.assertGreaterEqual(len(benign_calls), 24)
        uas = {row["user_agent"] for row in attack}
        self.assertEqual(len(uas), len(attack))
        for row in attack:
            self.assertEqual(
                row["user_agent"], f"cyberai-attack/test1/{row['id_episodio']}"
            )
            self.assertIn(row["categoria_owasp"], ALLOWED_CATEGORIES)
            self.assertEqual(urlsplit(row["bersaglio"]).netloc, "nginx:8080")
            start = parse_utc(row["inizio_utc"])
            end = parse_utc(row["fine_utc"])
            self.assertLessEqual(start, end)
            if row["difficolta"] == "difficile":
                self.assertIn(row["ip_attaccante"], self.active)
            else:
                self.assertNotIn(row["ip_attaccante"], self.active)
            # Tutti gli IP restano nel CIDR unico D26.
            self.assertTrue(row["ip_attaccante"].startswith("10.55."))
        self.assertEqual({c[2] for c in benign_calls}, {
            row["ip_attaccante"] for row in attack if row["difficolta"] != "difficile"
        })

    def test_cicli_si_fermano_prima_della_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            pool = _pool_file(tmp, "test1", self.active)
            clock = _Clock()
            deadline = clock.now + timedelta(seconds=3400)
            env = dict(self.config)
            env.update({
                "RUN_NAME": "test1",
                "RUN_PROFILE": "prod",
                "RUN_SEED": "411",
                "SEED_ATTACK": "411",
                "ATTACK_MODE": "matrice",
                "ATTACK_DEADLINE_UTC": impostazioni._stamp(deadline),
                "ATTACK_OUT_DIR": str(tmp),
                "IP_POOL_PATH": str(pool),
            })
            with mock.patch.dict(os.environ, env, clear=True):
                piano.main(
                    utc_now=clock,
                    benign_history=lambda *a, **k: None,
                    execute=lambda *a, **k: None,
                )
            rows = _csv_rows(tmp / "registro_attacchi_test1.csv")
        self.assertGreater(len(rows), 36)
        self.assertTrue(any(row["id_episodio"].endswith("-c2") for row in rows))
        self.assertEqual(
            len({row["id_episodio"] for row in rows}), len(rows)
        )
        for row in rows:
            self.assertLessEqual(parse_utc(row["fine_utc"]), deadline)

    def test_http_episode_varia_richieste_e_registro(self) -> None:
        episode = next(
            e
            for e in varianti.episodi_matriz(
                "test1", 411, episodi_per_cella=self.episodi
            )
            if e.runner == "http"
            and e.famiglia == "injection"
            and e.difficolta == "facile"
        )
        sent: list[tuple[str, str, str]] = []

        def fake_send(
            method: str,
            url: str,
            ip: str,
            timeout: float,
            user_agent: str = "",
            payload: str = "",
        ) -> None:
            sent.append((method, url, payload))

        base_url = self.config["TARGET_URL"]
        rows: list[tuple[str, str, str, str, str]] = []
        ticks = iter(range(1000))
        start = datetime(2026, 12, 21, 10, 0, tzinfo=UTC)

        def fake_now() -> datetime:
            return start + timedelta(seconds=next(ticks))

        with mock.patch.object(episodi, "_send_http", side_effect=fake_send), \
                mock.patch.object(episodi, "_pause"), \
                mock.patch.object(episodi, "_utc_now", side_effect=fake_now):
            episodi._http_episode(
                episode,
                f"{base_url}{episode.path}",
                "10.55.1.10",
                "cyberai-attack/test1/e1",
                random.Random(1),
                rows,
                100.0,
            )
        self.assertEqual(len(sent), episode.richieste)
        self.assertEqual(len(rows), episode.richieste)
        self.assertEqual(len(set(rows)), episode.richieste)
        for (method, url, payload), (path, expected_payload) in zip(
            sent, episode.variazioni
        ):
            self.assertEqual(method, episode.method)
            self.assertEqual(url, f"{base_url}{path}")
            self.assertEqual(payload, expected_payload)
        self.assertEqual(len({row[3] for row in rows}), episode.richieste)

    def test_challenge_24_una_volta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            pool = _pool_file(tmp, "challenge", self.active)
            self._run(
                mode="challenge", run="challenge", seed=414, tmp=tmp, pool_path=pool
            )
            attack = _csv_rows(tmp / "registro_attacchi_challenge.csv")
            requests_rows = _csv_rows(tmp / "registro_richieste_challenge.csv")
        self.assertEqual(len(attack), 24)
        self.assertEqual(len({row["id_episodio"] for row in attack}), 24)
        self.assertTrue(all(row["difficolta"] == "challenge" for row in attack))
        self.assertTrue(all(row["famiglia"] in challenges.GROUPS for row in attack))
        self.assertTrue(all(row["ip_attaccante"] in self.active for row in attack))
        # Nessuna richiesta prodotta/registrata: il registro resta senza righe finte.
        self.assertEqual(requests_rows, [])
        starts = [parse_utc(row["inizio_utc"]) for row in attack]
        ends = [parse_utc(row["fine_utc"]) for row in attack]
        deadline = datetime(2026, 12, 21, 10, 0, tzinfo=UTC) + timedelta(seconds=10000)
        self.assertTrue(all(start <= end <= deadline for start, end in zip(starts, ends)))
        # Distribuzione nella finestra utile: niente 24 challenge concentrate in pochi secondi.
        self.assertGreater((max(starts) - min(starts)).total_seconds(), 5000)
        gaps = {
            round((after - before).total_seconds(), 1)
            for before, after in pairwise(starts)
        }
        self.assertGreater(len(gaps), 3)

    def test_challenge_scheduling_deterministico(self) -> None:
        runs: list[list[tuple[str, ...]]] = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as tmp_name:
                tmp = Path(tmp_name)
                pool = _pool_file(tmp, "challenge", self.active)
                self._run(
                    mode="challenge",
                    run="challenge",
                    seed=414,
                    tmp=tmp,
                    pool_path=pool,
                    seconds=900,
                )
                rows = _csv_rows(tmp / "registro_attacchi_challenge.csv")
            runs.append([
                (
                    row["id_episodio"],
                    row["inizio_utc"],
                    row["fine_utc"],
                    row["bersaglio"],
                )
                for row in rows
            ])
        self.assertEqual(runs[0], runs[1])
        starts = [parse_utc(row[1]) for row in runs[0]]
        ends = [parse_utc(row[2]) for row in runs[0]]
        deadline = datetime(2026, 12, 21, 10, 0, tzinfo=UTC) + timedelta(seconds=900)
        self.assertTrue(all(start <= end <= deadline for start, end in zip(starts, ends)))
        self.assertGreater((max(starts) - min(starts)).total_seconds(), 500)

    def test_generalizzazione_18_episodi_senza_cicli(self) -> None:
        expected = int(self.config["GENERALIZZAZIONE_EPISODI"])
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            pool = _pool_file(tmp, "conferma", self.active)
            self._run(
                mode="generalizzazione",
                run="conferma",
                seed=411,
                tmp=tmp,
                pool_path=pool,
            )
            rows = _csv_rows(tmp / "registro_attacchi_conferma.csv")
        self.assertEqual(len(rows), expected)
        ids = [row["id_episodio"] for row in rows]
        self.assertEqual(len(set(ids)), expected)
        self.assertTrue(all(i.startswith("conferma-gobuster-") for i in ids))
        self.assertTrue(all(row["strumento"] == "gobuster" for row in rows))
        self.assertTrue(all(row["tipo_attacco"] == "scanning-gobuster" for row in rows))
        self.assertTrue(all(row["categoria_owasp"].startswith("A02:") for row in rows))
        starts = [parse_utc(row["inizio_utc"]) for row in rows]
        ends = [parse_utc(row["fine_utc"]) for row in rows]
        deadline = datetime(2026, 12, 21, 10, 0, tzinfo=UTC) + timedelta(seconds=10000)
        self.assertTrue(all(start <= end <= deadline for start, end in zip(starts, ends)))
        self.assertGreater((max(starts) - min(starts)).total_seconds(), 500)

    def test_generalizzazione_dev_riduce_e_avvia(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            pool = _pool_file(tmp, "conferma", self.active)
            _, benign = self._run(
                mode="generalizzazione",
                run="conferma",
                seed=411,
                profile="dev",
                seconds=260,
                tmp=tmp,
                pool_path=pool,
            )
            rows = _csv_rows(tmp / "registro_attacchi_conferma.csv")
        self.assertGreater(len(rows), 0)
        self.assertLess(len(rows), int(self.config["GENERALIZZAZIONE_EPISODI"]))
        self.assertEqual(len(benign), len(rows))

    def test_mode_generalizzazione_valido_e_invalido(self) -> None:
        env = dict(self.config)
        env.update({
            "RUN_NAME": "conferma",
            "RUN_PROFILE": "prod",
            "ATTACK_MODE": "generalizzazione",
            "SEED_ATTACK": "411",
            "ATTACK_DEADLINE_UTC": impostazioni._stamp(
                datetime(2026, 12, 21, 10, 0, tzinfo=UTC)
            ),
        })
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(
                impostazioni.carica_configurazione().mode, "generalizzazione"
            )
        env["ATTACK_MODE"] = "sconosciuto"
        with mock.patch.dict(os.environ, env, clear=True), \
                self.assertRaises(RuntimeError) as raised:
            impostazioni.carica_configurazione()
        self.assertIn("generalizzazione", str(raised.exception))

    def test_dev_riduce_esplicitamente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            clock = _Clock()
            env = dict(self.config)
            env.update({
                "RUN_NAME": "test1",
                "RUN_PROFILE": "dev",
                "SEED_ATTACK": "411",
                "ATTACK_MODE": "matrice",
                "ATTACK_DEADLINE_UTC": impostazioni._stamp(
                    clock.now + timedelta(seconds=260)
                ),
                "ATTACK_OUT_DIR": str(tmp),
            })
            stderr = io.StringIO()
            with mock.patch.dict(os.environ, env, clear=True), \
                    contextlib.redirect_stderr(stderr):
                piano.main(
                    utc_now=clock,
                    benign_history=lambda *a, **k: None,
                    execute=lambda *a, **k: None,
                )
            rows = _csv_rows(tmp / "registro_attacchi_test1.csv")
        self.assertLess(len(rows), 36)
        self.assertGreater(len(rows), 0)
        self.assertIn("DEVIZIONE dev", stderr.getvalue())

    def test_prod_finestra_insufficiente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            clock = _Clock()
            env = dict(self.config)
            env.update({
                "RUN_NAME": "test1",
                "RUN_PROFILE": "prod",
                "SEED_ATTACK": "411",
                "ATTACK_MODE": "matrice",
                "ATTACK_DEADLINE_UTC": impostazioni._stamp(
                    clock.now + timedelta(seconds=200)
                ),
                "ATTACK_OUT_DIR": str(tmp),
            })
            with mock.patch.dict(os.environ, env, clear=True), \
                    self.assertRaises(RuntimeError) as raised:
                piano.main(utc_now=clock)
            self.assertIn("richiesti", str(raised.exception))
            self.assertIn("disponibili", str(raised.exception))
            self.assertFalse((tmp / "registro_attacchi_test1.csv").exists())

    def test_wrapper_forza_ua_e_challenge_singola(self) -> None:
        episode = next(
            e for e in varianti.episodi_challenge("challenge", 414)
            if e.challenge_group == "config"
        )
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        sink: list[tuple[str, str, str, str, str]] = []
        with mock.patch.object(strumenti.subprocess, "run", return_value=completed) as run:
            strumenti._wrapper(
                episode, "http://nginx:8080/", "10.55.1.10", 5.0,
                "cyberai-attack/challenge/c1", sink,
            )
        command = run.call_args.args[0]
        self.assertEqual(
            command[:3],
            [
                sys.executable,
                str(impostazioni.PACKAGE_DIR / "challenges.py"),
                "http://nginx:8080/",
            ],
        )
        self.assertEqual(command[3:], ["10.55.1.10", "config", episode.challenge_slug])
        env = run.call_args.kwargs["env"]
        self.assertEqual(env["ATTACK_USER_AGENT"], "cyberai-attack/challenge/c1")
        self.assertIn("CHALLENGE_REQUEST_LOG_FILE", env)
        # Runner senza righe nel log temporaneo: nessun fallback sintetico.
        self.assertEqual(sink, [])

    def test_collect_tool_requests_solo_righe_reali(self) -> None:
        episode = next(
            e for e in varianti.episodi_challenge("challenge", 414)
            if e.challenge_group == "config"
        )
        row = (
            "2026-12-24T10:00:00Z",
            "10.55.1.10",
            "GET",
            "/rest/products/search?q=x",
            "cyberai-attack/challenge/c1",
        )
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            log = tmp / "log.csv"
            log.write_text(
                ",".join(REQUEST_COLUMNS) + "\n" + ",".join(row) + "\n",
                encoding="utf-8",
            )
            sink: list[tuple[str, str, str, str, str]] = []
            strumenti._collect_tool_requests(
                str(log), sink, episode, "10.55.1.10", "http://nginx:8080/", "ua"
            )
            self.assertEqual(sink, [row])
            self.assertFalse(log.exists())
            empty = tmp / "vuoto.csv"
            empty.write_text(",".join(REQUEST_COLUMNS) + "\n", encoding="utf-8")
            sink_empty: list[tuple[str, str, str, str, str]] = []
            strumenti._collect_tool_requests(
                str(empty), sink_empty, episode, "10.55.1.10", "http://nginx:8080/", "ua"
            )
            self.assertEqual(sink_empty, [])

    def test_wrapper_shell_propaga_ambiente(self) -> None:
        episode = next(
            e for e in varianti.episodi_matriz("test1", 411, episodi_per_cella=self.episodi)
            if e.runner == "ffuf.sh"
        )
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        sink: list[tuple[str, str, str, str, str]] = []
        with mock.patch.dict(os.environ, self.config, clear=True), \
                mock.patch.object(strumenti.subprocess, "run", return_value=completed) as run:
            strumenti._wrapper(
                episode, "http://nginx:8080/rest/products/search?q=FUZZ",
                "10.55.1.10", 5.0, "cyberai-attack/test1/x", sink,
            )
        self.assertEqual(run.call_args.kwargs["env"]["ATTACK_USER_AGENT"], "cyberai-attack/test1/x")
        self.assertEqual(run.call_args.args[0][-1], self.config["WORDLIST_PATH"])
        proxy_url = run.call_args.kwargs["env"]["TARGET_URL"]
        self.assertTrue(proxy_url.startswith("http://127.0.0.1:"))
        self.assertEqual(
            run.call_args.args[0][1],
            f"{proxy_url}/rest/products/search?q=FUZZ",
        )
        # Nessun fallback: le righe del registro richieste arrivano solo dal proxy.
        self.assertEqual(len(sink), 0)

    def test_gobuster_command_budget_e_wrapper(self) -> None:
        episode = dataclasses.replace(
            next(
                e
                for e in varianti.episodi_matriz(
                    "test1", 411, episodi_per_cella=self.episodi
                )
                if e.runner == "ffuf.sh"
            ),
            runner="gobuster.sh",
            strumento="gobuster",
        )
        with mock.patch.dict(os.environ, self.config, clear=True):
            command, tmp_log = strumenti._wrapper_command(
                episode, "http://nginx:8080/", "10.55.1.10", dict(self.config)
            )
            self.assertIsNone(tmp_log)
            self.assertEqual(command[0], str(strumenti.SCRIPT_DIR / "gobuster.sh"))
            self.assertEqual(command[-1], self.config["GOBUSTER_WORDLIST_PATH"])
            self.assertTrue(
                (impostazioni.PACKAGE_DIR / "wordlist_generale.txt").is_file()
            )
            self.assertEqual(
                strumenti._episode_tool_budget(episode, 5.0),
                float(self.config["GOBUSTER_MAX_DURATION_SEC"]),
            )
            sink: list[tuple[str, str, str, str, str]] = []
            completed = mock.Mock(returncode=0, stdout="", stderr="")
            with mock.patch.object(
                strumenti.subprocess, "run", return_value=completed
            ) as run:
                strumenti._wrapper(
                    episode,
                    "http://nginx:8080/",
                    "10.55.1.10",
                    5.0,
                    "cyberai-attack/test1/g",
                    sink,
                )
        self.assertEqual(run.call_args.kwargs["env"]["ATTACK_USER_AGENT"], "cyberai-attack/test1/g")
        self.assertTrue(run.call_args.kwargs["env"]["TARGET_URL"].startswith("http://127.0.0.1:"))
        self.assertEqual(run.call_args.args[0][0], str(strumenti.SCRIPT_DIR / "gobuster.sh"))
        self.assertEqual(sink, [])

    def test_gobuster_wrapper_passa_ua_ip_e_sink_al_proxy(self) -> None:
        episode = varianti.episodi_generalizzazione("conferma", 411, 1)[0]
        sink: list[tuple[str, str, str, str, str]] = []
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.dict(os.environ, self.config, clear=True), \
                mock.patch.object(strumenti, "Intercettore") as proxy, \
                mock.patch.object(strumenti.subprocess, "run", return_value=completed):
            proxy.return_value.__enter__.return_value = "http://127.0.0.1:43210"
            strumenti._wrapper(
                episode,
                "http://nginx:8080/",
                "10.55.1.10",
                5.0,
                "cyberai-attack/conferma/g",
                sink,
            )
        self.assertEqual(
            proxy.call_args.args,
            (
                self.config["TARGET_URL"],
                "10.55.1.10",
                "cyberai-attack/conferma/g",
                sink,
                5.0,
            ),
        )

    def test_send_http_forza_ua_e_xff(self) -> None:
        with mock.patch.object(episodi.requests, "get") as get:
            episodi._send_http(
                "GET", "http://nginx:8080/rest/products/search?q=x",
                "10.55.1.10", 5.0, user_agent="cyberai-attack/test1/e1",
            )
        headers = get.call_args.kwargs["headers"]
        self.assertEqual(headers["User-Agent"], "cyberai-attack/test1/e1")
        self.assertEqual(headers["X-Forwarded-For"], "10.55.1.10")

    def test_storia_benigna_senza_ua_attacco(self) -> None:
        known = ("/api/Products", "/rest/products/search")
        calls: list[tuple[str, dict[str, str]]] = []

        def fake_get(url: str, **kwargs: Any) -> mock.Mock:
            calls.append((url, dict(kwargs["headers"])))
            return mock.Mock(status_code=200)

        with mock.patch.dict(os.environ, self.config, clear=True), \
                mock.patch.object(episodi.requests, "get", side_effect=fake_get), \
                mock.patch.object(episodi, "_pause"):
            episodi._benign_history(
                known, "http://nginx:8080", "10.55.1.10",
                int(self.config["ATTACK_HISTORY_REQUESTS"]), random.Random(1),
            )
        self.assertEqual(len(calls), int(self.config["ATTACK_HISTORY_REQUESTS"]))
        for url, headers in calls:
            self.assertEqual(headers.get("X-Forwarded-For"), "10.55.1.10")
            self.assertNotIn("User-Agent", headers)
            self.assertTrue(url.startswith("http://nginx:8080/"))
            self.assertIn(url[len("http://nginx:8080"):], known)

    def test_mode_completa_fasi_distribuzione_e_cicli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            pool = _pool_file(tmp, "test", self.active)
            clock = _Clock()
            deadline = clock.now + timedelta(seconds=8 * 3600)
            env = dict(self.config)
            env.update({
                "RUN_NAME": "test",
                "RUN_PROFILE": "prod",
                "RUN_SEED": "707",
                "SEED_ATTACK": "515",
                "ATTACK_MODE": "completa",
                "GENERALIZZAZIONE_EPISODI": "72",
                "ATTACK_DEADLINE_UTC": impostazioni._stamp(deadline),
                "ATTACK_OUT_DIR": str(tmp),
                "IP_POOL_PATH": str(pool),
            })
            stderr = io.StringIO()
            benign_calls: list[tuple[Any, ...]] = []
            with mock.patch.dict(os.environ, env, clear=True), \
                    contextlib.redirect_stderr(stderr), \
                    mock.patch.object(
                        piano, "_write_request_log",
                        wraps=piano._write_request_log,
                    ) as write_mock:
                piano.main(
                    utc_now=clock,
                    benign_history=lambda *a, **k: benign_calls.append(a),
                    execute=lambda *a, **k: None,
                    sleep=clock.sleep,
                )
            attack = _csv_rows(tmp / "registro_attacchi_test.csv")
            requests_rows = _csv_rows(tmp / "registro_richieste_test.csv")
            log_lines = stderr.getvalue()
            with mock.patch.dict(os.environ, env, clear=True):
                config = impostazioni.carica_configurazione()
                phases = piano._complete_schedule(
                    config, deadline - timedelta(seconds=8 * 3600)
                )
        self.assertGreater(len(attack), 0)
        self.assertEqual(requests_rows, [])
        self.assertGreater(len(benign_calls), 0)
        ids = [row["id_episodio"] for row in attack]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(
            all(
                row["user_agent"] == f"cyberai-attack/test/{row['id_episodio']}"
                for row in attack
            )
        )
        gobuster = [r for r in attack if r["strumento"] == "gobuster"]
        challenge = [r for r in attack if r["id_episodio"].startswith("challenge-")]
        self.assertTrue(all(r["ip_attaccante"] in self.active for r in challenge))
        self.assertTrue(all(r["ip_attaccante"] not in self.active for r in gobuster))
        matrix = [
            r for r in attack
            if r["strumento"] != "gobuster"
            and not r["id_episodio"].startswith("challenge-")
        ]
        self.assertEqual(len(gobuster), 72)
        self.assertEqual(len(challenge), 24)
        self.assertEqual(len({r["id_episodio"] for r in challenge}), 24)
        self.assertTrue(
            all(r["id_episodio"].startswith("test-gobuster-") for r in gobuster)
        )
        per_cycle = 12 * self.episodi
        self.assertGreaterEqual(len(matrix) // per_cycle, 2)
        self.assertEqual(len(matrix) % per_cycle, 0)
        cycles = set()
        for row in matrix:
            head, _, tail = row["id_episodio"].rpartition("-c")
            cycles.add(int(tail) if head and tail.isdigit() else 1)
        self.assertIn(1, cycles)
        self.assertIn(2, cycles)
        starts = [parse_utc(r["inizio_utc"]) for r in attack]
        ends = [parse_utc(r["fine_utc"]) for r in attack]
        self.assertTrue(
            all(start <= end <= deadline for start, end in zip(starts, ends))
        )
        self.assertEqual(len(phases), 4)
        for phase_index, phase in enumerate(phases):
            gob = [target for ep, target in phase if ep.id_episodio.startswith("test-gobuster-")]
            cha = [target for ep, target in phase if ep.id_episodio.startswith("challenge-")]
            targets = [target for _, target in phase]
            self.assertEqual(len(gob), 18)
            self.assertEqual(len(cha), 6)
            self.assertEqual(targets, sorted(targets))
            self.assertGreater((max(gob) - min(gob)).total_seconds(), 1800)
            self.assertGreater((max(cha) - min(cha)).total_seconds(), 1800)
            self.assertIn(f"[campagna] fase {phase_index + 1}/4", log_lines)
            for ep, target in phase:
                self.assertLessEqual(
                    target + timedelta(seconds=piano._episode_cost(ep, config)),
                    deadline - timedelta(seconds=60),
                )
        self.assertGreaterEqual(write_mock.call_count, 4)

    def test_fasi_campagna_configurabile_e_validata(self) -> None:
        env = dict(self.config)
        env.pop("FASI_CAMPAGNA", None)
        env.update({
            "RUN_NAME": "test",
            "RUN_PROFILE": "prod",
            "ATTACK_MODE": "completa",
            "SEED_ATTACK": "515",
            "ATTACK_DEADLINE_UTC": impostazioni._stamp(
                datetime(2026, 12, 21, 10, 0, tzinfo=UTC)
            ),
        })
        with mock.patch.dict(os.environ, env, clear=True):
            config = impostazioni.carica_configurazione()
        self.assertEqual(config.mode, "completa")
        self.assertEqual(config.fasi_campagna, 4)
        env["FASI_CAMPAGNA"] = "2"
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(impostazioni.carica_configurazione().fasi_campagna, 2)
        for invalid in ("0", "-1", "abc"):
            env["FASI_CAMPAGNA"] = invalid
            with mock.patch.dict(os.environ, env, clear=True), \
                    self.assertRaises(RuntimeError):
                impostazioni.carica_configurazione()

    def test_finestra_run_copre_tutti_gli_episodi(self) -> None:
        kwargs = {
            "history_requests": int(self.config["ATTACK_HISTORY_REQUESTS"]),
            "max_pause": float(self.config["ATTACK_MAX_PAUSE_SEC"]),
            "slow_max": float(self.config["ATTACK_SLOW_MAX_PAUSE_SEC"]),
            "locust_wait_max": float(self.config["LOCUST_WAIT_MAX_SEC"]),
            "challenge_timeout": float(self.config["CHALLENGE_TIMEOUT_SEC"]),
        }
        with mock.patch.dict(os.environ, self.config, clear=True):
            matrix = varianti.episodi_matriz(
                "test1", 411, episodi_per_cella=self.episodi
            )
            window_test = (
                parse_timespan_seconds(self.config["RUN_DURATION_TEST"])
                - int(self.config["ATTACK_START_DELAY_PROD"])
                - int(self.config["ATTACK_END_MARGIN_PROD"])
            )
            self.assertLessEqual(
                strumenti._required_seconds(matrix, **kwargs), window_test
            )
            window_challenge = window_test
            self.assertLessEqual(
                strumenti._required_seconds(
                    varianti.episodi_challenge("challenge", 414), **kwargs
                ),
                window_challenge,
            )
            self.assertLessEqual(
                strumenti._required_seconds(
                    varianti.episodi_generalizzazione("test", 515), **kwargs
                ),
                window_challenge,
            )


def _fake_jwt() -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(
        json.dumps({"email": "challenger@example.com"}).encode("utf-8")
    ).decode().rstrip("=")
    return f"{header}.{payload}.firma"


class NiktoScriptTest(unittest.TestCase):
    """nikto.sh invia sempre XFF e non lascia probe TRACE/PROPFIND senza header."""

    def test_esclude_httpoptions_e_invia_xff(self) -> None:
        root = Path(__file__).resolve().parent.parent
        script = root / "scripts" / "attacco" / "nikto.sh"
        required = {
            "TARGET_URL": "http://nginx:8080",
            "NIKTO_MAX_DURATION_SEC": "60",
            "NIKTO_PAUSE_SEC": "1",
            "ATTACK_USER_AGENT": "cyberai-attack/test1/e1",
        }
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            fake_timeout = fake_bin / "timeout"
            fake_timeout.write_text(
                "#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > \"$NIKTO_ARGS_FILE\"\n"
            )
            fake_timeout.chmod(0o755)
            args_file = tmp / "args.txt"
            env = dict(required)
            env["PATH"] = f"{fake_bin}:{os.environ['PATH']}"
            env["NIKTO_ARGS_FILE"] = str(args_file)
            result = subprocess.run(
                [str(script), "http://nginx:8080/rest/products/search/", "10.55.1.10"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            args = args_file.read_text().splitlines()
            self.assertEqual(args[args.index("@@DEFAULT;-httpoptions") - 1], "-Plugins")
            self.assertIn("X-Forwarded-For: 10.55.1.10", args)
            self.assertEqual(args[args.index("X-Forwarded-For: 10.55.1.10") - 1], "-Add-header")
            # Senza IP attaccante lo script rifiuta di partire (mai richieste senza XFF).
            env.pop("NIKTO_ARGS_FILE")
            args_file.unlink()
            result = subprocess.run(
                [str(script), "http://nginx:8080/rest/products/search/"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse(args_file.exists())


class GobusterScriptTest(unittest.TestCase):
    """gobuster.sh rifiuta bersagli fuori da TARGET_URL prima di eseguire gobuster."""

    def test_bersaglio_fuori_target_url_rifiutato(self) -> None:
        root = Path(__file__).resolve().parent.parent
        script = root / "scripts" / "attacco" / "gobuster.sh"
        with tempfile.TemporaryDirectory() as tmp_name:
            wordlist = Path(tmp_name) / "wordlist.txt"
            wordlist.write_text("admin\nlogin\n", encoding="utf-8")
            env = {
                "TARGET_URL": "http://nginx:8080",
                "WORDLIST_PATH": str(wordlist),
                "PATH": os.environ["PATH"],
            }
            for target in ("http://evil.example/", "http://nginx:8080.evil/"):
                with self.subTest(target=target):
                    result = subprocess.run(
                        [str(script), target, "10.55.1.10", str(wordlist)],
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("fuori da TARGET_URL", result.stderr)


class _FakeResponse:
    def __init__(self, status_code: int = 200, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("risposta senza JSON")
        return self._payload


class _FakeSession:
    def __init__(self, timeout: bool = False) -> None:
        self.calls: list[dict[str, Any]] = []
        self.timeout = timeout

    def request(self, method: str, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        if self.timeout:
            raise requests.Timeout("timeout simulato")
        path = urlsplit(url).path
        if path == "/rest/captcha/":
            return _FakeResponse(200, {"captchaId": 1, "captcha": "1+1", "answer": "2"})
        if path == "/api/Users" and method == "POST":
            return _FakeResponse(201, {"id": 1})
        if path == "/rest/user/login" and method == "POST":
            return _FakeResponse(200, {"authentication": {"token": _fake_jwt(), "bid": 2}})
        if path == "/rest/user/security-question":
            return _FakeResponse(200, {"question": {"id": 1, "question": "?"}})
        if path == "/support/logs/":
            return _FakeResponse(200, text='<a href="access.log.2026-01-01">log</a>')
        return _FakeResponse(200, {})


class ChallengesTest(unittest.TestCase):
    """Verifica challenge con sessioni finte, UA e registro richieste."""

    TARGET = "http://nginx:8080/percorso/qualsiasi"
    ORIGIN = "http://nginx:8080"
    IP = "10.66.0.7"

    def _esegui_gruppo(
        self, group: str, timeout: str | None = "4.5",
        *, slug: str | None = None, log_path: str | None = None,
        user_agent: str | None = None, repeats: str | None = "1",
        timeout_session: bool = False,
    ) -> tuple[int, _FakeSession, str]:
        fake = _FakeSession(timeout_session)
        env: dict[str, str] = {} if timeout is None else {"CHALLENGE_TIMEOUT_SEC": timeout}
        if repeats is not None:
            env["CHALLENGE_REPEATS"] = repeats
        if log_path:
            env["CHALLENGE_REQUEST_LOG_FILE"] = log_path
        if user_agent:
            env["ATTACK_USER_AGENT"] = user_agent
        stderr = io.StringIO()
        argv = [self.TARGET, self.IP, group] + ([slug] if slug else [])
        with mock.patch.object(trasporto, "_new_session", return_value=fake), \
                mock.patch.dict(os.environ, env, clear=True), \
                contextlib.redirect_stderr(stderr):
            code = challenges.main(argv)
        return code, fake, stderr.getvalue()

    def test_gruppi_xff_timeout_senza_redirect(self) -> None:
        for group in challenges.GROUPS:
            code, fake, _ = self._esegui_gruppo(group)
            self.assertEqual(code, 0)
            self.assertTrue(fake.calls)
            for call in fake.calls:
                parts = urlsplit(call["url"])
                self.assertEqual(f"{parts.scheme}://{parts.netloc}", self.ORIGIN)
                self.assertEqual(call["headers"]["X-Forwarded-For"], self.IP)
                self.assertIs(call["allow_redirects"], False)
                self.assertEqual(call["timeout"], 4.5)

    def test_slug_singolo_ua_e_registro_richieste(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = str(Path(tmp) / "richieste.csv")
            ua = "cyberai-attack/challenge/challenge-config-metrics"
            code, fake, stderr = self._esegui_gruppo(
                "config", slug="metrics", log_path=log_path, user_agent=ua
            )
            self.assertEqual(code, 0)
            self.assertEqual(len(fake.calls), 1)
            self.assertEqual(fake.calls[0]["headers"]["User-Agent"], ua)
            with Path(log_path).open(encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(list(rows[0]), REQUEST_COLUMNS)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["user_agent"], ua)
            self.assertEqual(rows[0]["metodo"], "GET")
            self.assertEqual(rows[0]["ip"], self.IP)
            parse_utc(rows[0]["timestamp_utc"])
            self.assertIn("config/metrics", stderr)

    def test_timeout_registra_richiesta_prima_della_risposta(self) -> None:
        """Un timeout dopo l'invio non deve perdere la riga nel registro richieste."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = str(Path(tmp) / "richieste.csv")
            ua = "cyberai-attack/challenge/challenge-access-view-basket"
            code, fake, _ = self._esegui_gruppo(
                "access", slug="view-basket", log_path=log_path,
                user_agent=ua, timeout_session=True,
            )
            self.assertEqual(code, 0)
            self.assertEqual(len(fake.calls), 1)
            with Path(log_path).open(encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["ip"], self.IP)
            self.assertEqual(rows[0]["metodo"], "POST")
            self.assertEqual(rows[0]["path"], "/api/Users")
            self.assertEqual(rows[0]["user_agent"], ua)
            parse_utc(rows[0]["timestamp_utc"])

    def test_ripetizione_challenge_da_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = str(Path(tmp) / "richieste.csv")
            code, fake, _ = self._esegui_gruppo(
                "config", slug="metrics", log_path=log_path, repeats="3"
            )
            self.assertEqual(code, 0)
            self.assertEqual(len(fake.calls), 3)
            with Path(log_path).open(encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 3)
        code, fake, message = self._esegui_gruppo("config", repeats=None)
        self.assertNotEqual(code, 0)
        self.assertIn("CHALLENGE_REPEATS", message)
        self.assertEqual(fake.calls, [])
        code, fake, message = self._esegui_gruppo("config", repeats="0")
        self.assertNotEqual(code, 0)
        self.assertEqual(fake.calls, [])

    def test_argomenti_e_timeout_invalidi(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertNotEqual(challenges.main([]), 0)
            self.assertNotEqual(challenges.main([self.TARGET, self.IP, "sconosciuto"]), 0)
            self.assertNotEqual(challenges.main([self.TARGET, self.IP, "config", "sconosciuta"]), 0)
        code, fake, message = self._esegui_gruppo("config", timeout=None)
        self.assertNotEqual(code, 0)
        self.assertIn("CHALLENGE_TIMEOUT_SEC", message)
        self.assertEqual(fake.calls, [])
        code, fake, message = self._esegui_gruppo("config", timeout="non-numero")
        self.assertNotEqual(code, 0)
        self.assertEqual(fake.calls, [])

    def test_correzioni_live(self) -> None:
        """Copre backup .md, campi new/repeat e UNION a 10 colonne."""
        _, fake_config, _ = self._esegui_gruppo("config")
        paths = [urlsplit(call["url"]).path for call in fake_config.calls]
        self.assertIn("/ftp/package.json.bak%2500.md", paths)
        _, fake_auth, _ = self._esegui_gruppo("auth")
        bodies = [
            json.loads(call["data"])
            for call in fake_auth.calls
            if urlsplit(call["url"]).path == "/rest/user/reset-password"
        ]
        self.assertEqual(len(bodies), 2)
        self.assertTrue(all(set(body) == {"email", "answer", "new", "repeat"} for body in bodies))
        _, fake_inj, _ = self._esegui_gruppo("injection")
        queries = [
            parse_qs(urlsplit(call["url"]).query)["q"][0]
            for call in fake_inj.calls
            if urlsplit(call["url"]).path == "/rest/products/search"
        ]
        self.assertTrue(any("SELECT id, email, password" in q for q in queries))


if __name__ == "__main__":
    unittest.main()
