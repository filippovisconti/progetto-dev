#!/usr/bin/env python3
"""Controlli sul quarto rilevatore 04_isolation_forest (in RILEVATORI_MATRICE)."""
from __future__ import annotations

import importlib.util
import unittest
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from src.esperimento.rilevatori import rilevatore_04_isolation_forest as iso
from src.esperimento.rilevatori.comuni import Allarme, arrotonda_score, calibra_soglia

SKLEARN_PRESENTE = importlib.util.find_spec("sklearn") is not None

BASE = datetime(2026, 1, 1, tzinfo=UTC)
CONFIG: dict[str, str] = {
    "WINDOW_SIZE_SEC": "60",
    "SCORE_DECIMAL_PLACES": "4",
    "SEED_ISOLATION_FOREST": "505",
    "ISOLATION_FOREST_VAL_PERCENTILE": "99.5",
}


def evento(
    sec: int,
    ip: str,
    request_id: str,
    *,
    path: str = "/login",
    status: int = 200,
    query_pairs: list[tuple[str, str]] | None = None,
    body_pairs: list[tuple[str, str]] | None = None,
    user_agent: str = "Mozilla/5.0",
) -> dict[str, Any]:
    """Evento sintetico con la stessa forma di `dataset._normalize_event`."""
    query_pairs = query_pairs or []
    body_pairs = body_pairs or []
    query = urlencode(query_pairs)
    return {
        "timestamp_utc": BASE + timedelta(seconds=sec),
        "ip": ip,
        "user_agent": user_agent,
        "request_id": request_id,
        "method": "GET",
        "raw_uri": path + ("?" + query if query else ""),
        "path": path,
        "query_pairs": query_pairs,
        "body_pairs": body_pairs,
        "status": status,
        "bytes_sent": 128,
        "body_truncated": False,
    }


def _traffico_normale(
    base_sec: int, *, prefisso: str, n_finestre: int = 8, n_ip: int = 4
) -> list[dict[str, Any]]:
    """Traffico normale sintetico: più IP per finestra, richieste variabili."""
    eventi: list[dict[str, Any]] = []
    for w in range(n_finestre):
        for i in range(n_ip):
            ip = f"10.0.0.{i + 1}"
            n_richieste = 1 + ((w + i) % 4)
            for j in range(n_richieste):
                eventi.append(
                    evento(
                        base_sec + w * 60 + j * 5,
                        ip,
                        f"{prefisso}-{w}-{i}-{j}",
                        path=("/login", "/a", "/b", "/c")[(w + j) % 4],
                        query_pairs=[("u", f"user{(w + i + j) % 5}")],
                    )
                )
    return eventi


def _traffico_anomalo(base_sec: int, *, prefisso: str) -> list[dict[str, Any]]:
    """Finestre con 4xx/5xx, payload lunghi e caratteri speciali."""
    eventi: list[dict[str, Any]] = []
    for w in range(4):
        for j in range(8):
            eventi.append(
                evento(
                    base_sec + w * 60 + j * 3,
                    "10.0.0.99",
                    f"{prefisso}-{w}-{j}",
                    path=f"/admin/{w}/{j}",
                    status=404 if j % 2 else 500,
                    query_pairs=[("q", "' OR 1=1 --" + "!" * 20)],
                )
            )
    return eventi


def _rimappa_metadati(
    eventi: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Cambia ip (biiettivamente) e user_agent lasciando invariato il resto."""
    mappa = {
        "10.0.0.1": "172.16.0.1",
        "10.0.0.2": "172.16.0.2",
        "10.0.0.3": "172.16.0.3",
        "10.0.0.4": "172.16.0.4",
        "10.0.0.99": "172.16.0.99",
    }
    rimappati: list[dict[str, Any]] = []
    for evento_base in eventi:
        copia = dict(evento_base)
        copia["ip"] = mappa[copia["ip"]]
        copia["user_agent"] = "UA-diverso/1.0"
        rimappati.append(copia)
    return rimappati


def _riassunto(allarmi: list[Allarme]) -> list[tuple[Any, ...]]:
    return [
        (
            a.tentativo,
            a.granularita,
            a.timestamp_utc,
            a.ip,
            a.request_id,
            a.score,
            tuple(sorted(a.features.items())),
            tuple(sorted(a.valori_normali.items())),
            a.finestra_start,
            a.finestra_end,
        )
        for a in allarmi
    ]


@unittest.skipIf(SKLEARN_PRESENTE is False, "scikit-learn non installato")
class IsolationForestBaselineTest(unittest.TestCase):
    def setUp(self) -> None:
        self.train = _traffico_normale(0, prefisso="tr", n_finestre=8)
        self.val = _traffico_normale(60 * 20, prefisso="va", n_finestre=8)
        self.test = _traffico_normale(60 * 40, prefisso="te", n_finestre=8)
        # Percentile 50 rende non vuoti gli allarmi sintetici e verifica la
        # calibrazione su cal senza dipendere da un episodio reale.
        self.cfg50 = {**CONFIG, "ISOLATION_FOREST_VAL_PERCENTILE": "50"}

    def test_addestra_solo_su_train(self) -> None:
        stato = iso.addestra(self.train, CONFIG)
        self.assertEqual(
            stato["contesto"]["n_finestre_train"],
            len(iso.finestre_per_ip(self.train, 60)),
        )
        probe = _traffico_anomalo(60 * 80, prefisso="pr")
        punteggi_probe = iso.punteggi_test(stato, probe, CONFIG)
        # Cambiare val (anche con anomalie) non deve cambiare il modello:
        # l'addestramento è fissato solo sulle finestre di train.
        val_anomala = _traffico_anomalo(60 * 100, prefisso="van")
        _, stato_alt = iso.prepara_punteggi(self.train, val_anomala, CONFIG)
        punteggi_alt = iso.punteggi_test(stato_alt, probe, CONFIG)
        self.assertEqual(
            _riassunto(punteggi_probe), _riassunto(punteggi_alt)
        )

    def test_ip_ua_non_sono_feature(self) -> None:
        base_val, base_test = iso.punteggi(
            self.train, self.val, self.test, CONFIG
        )
        self.assertTrue(base_val)
        self.assertTrue(base_test)
        rimappati_val, rimappati_test = iso.punteggi(
            _rimappa_metadati(self.train),
            _rimappa_metadati(self.val),
            _rimappa_metadati(self.test),
            CONFIG,
        )
        self.assertEqual(
            [(a.timestamp_utc, a.score, a.features) for a in base_val],
            [(a.timestamp_utc, a.score, a.features) for a in rimappati_val],
        )
        self.assertNotEqual(
            [a.ip for a in base_val], [a.ip for a in rimappati_val]
        )
        self.assertEqual(
            [(a.timestamp_utc, a.score, a.features) for a in base_test],
            [(a.timestamp_utc, a.score, a.features) for a in rimappati_test],
        )
        for allarme in base_val + base_test:
            self.assertEqual(set(allarme.features), set(iso.FEATURE_ISOLATION))
            self.assertNotIn("ip", allarme.features)
            self.assertNotIn("user_agent", allarme.features)
        # Cambiare solo dello UA a parità di IP non tocca i punteggi.
        solo_ua = [
            {**e, "user_agent": "Altro-UA/9.9"} for e in self.test
        ]
        _, test_ua = iso.punteggi(self.train, self.val, solo_ua, CONFIG)
        self.assertEqual(
            [(a.timestamp_utc, a.ip, a.score) for a in base_test],
            [(a.timestamp_utc, a.ip, a.score) for a in test_ua],
        )

    def test_determinismo_stesso_seed(self) -> None:
        val1, test1 = iso.punteggi(self.train, self.val, self.test, CONFIG)
        val2, test2 = iso.punteggi(self.train, self.val, self.test, CONFIG)
        self.assertEqual(_riassunto(val1), _riassunto(val2))
        self.assertEqual(_riassunto(test1), _riassunto(test2))
        allarmi1 = iso.rileva(self.train, self.val, self.test, self.cfg50)
        allarmi2 = iso.rileva(self.train, self.val, self.test, self.cfg50)
        self.assertEqual(_riassunto(allarmi1), _riassunto(allarmi2))
        contesto = iso.addestra(self.train, CONFIG)["contesto"]
        self.assertEqual(
            contesto["random_state"], int(CONFIG["SEED_ISOLATION_FOREST"])
        )
        self.assertEqual(contesto["n_jobs"], 1)

    def test_soglia_calibrata_su_val(self) -> None:
        cfg = self.cfg50
        candidati_val, stato = iso.prepara_punteggi(self.train, self.val, cfg)
        attesa = arrotonda_score(
            calibra_soglia([a.score for a in candidati_val], 50.0), cfg
        )
        candidati_test = iso.punteggi_test(stato, self.test, cfg)
        allarmi = iso.rileva(self.train, self.val, self.test, cfg)
        self.assertEqual(
            [(a.timestamp_utc, a.ip) for a in allarmi],
            [(a.timestamp_utc, a.ip) for a in candidati_test if a.score > attesa],
        )
        for allarme in allarmi:
            self.assertGreater(allarme.score, attesa)
            self.assertEqual(allarme.valori_normali["soglia"], attesa)
        # La soglia viene da val: cambiare il test non la sposta.
        allarmi_altro_test = iso.rileva(
            self.train,
            self.val,
            _traffico_anomalo(60 * 140, prefisso="tex"),
            cfg,
        )
        self.assertTrue(allarmi_altro_test)
        for allarme in allarmi_altro_test:
            self.assertEqual(allarme.valori_normali["soglia"], attesa)
        with self.assertRaises(ValueError):
            iso.prepara_punteggi(self.train, [], cfg)
        with self.assertRaises(ValueError):
            iso.addestra([], cfg)
        self.assertEqual(iso.rileva(self.train, self.val, [], cfg), [])

    def test_forma_output(self) -> None:
        cfg = self.cfg50
        candidati_val, stato = iso.prepara_punteggi(self.train, self.val, cfg)
        self.assertTrue(candidati_val)
        candidati_test = iso.punteggi_test(stato, self.test, cfg)
        self.assertTrue(candidati_test)
        for allarme in candidati_test:
            self.assertIsInstance(allarme, Allarme)
            self.assertEqual(allarme.tentativo, iso.NOME_RILEVATORE)
            self.assertEqual(allarme.tentativo, "04_isolation_forest")
            self.assertEqual(allarme.granularita, "finestra")
            self.assertEqual(allarme.request_id, "")
            self.assertTrue(allarme.ip)
            self.assertEqual(allarme.timestamp_utc, allarme.finestra_end)
            self.assertEqual(
                allarme.finestra_end - allarme.finestra_start,
                timedelta(seconds=60),
            )
            self.assertEqual(
                allarme.score, round(allarme.score, int(cfg["SCORE_DECIMAL_PLACES"]))
            )
            self.assertEqual(set(allarme.features), set(iso.FEATURE_ISOLATION))
            self.assertNotIn("ip", allarme.features)
            self.assertNotIn("user_agent", allarme.features)
            self.assertIn("random_state", allarme.valori_normali)
            self.assertIn("percentile_val", allarme.valori_normali)
            self.assertIn("n_estimators", allarme.valori_normali)
        allarmi = iso.rileva(self.train, self.val, self.test, cfg)
        self.assertTrue(allarmi)
        for allarme in allarmi:
            self.assertEqual(allarme.tentativo, "04_isolation_forest")
            self.assertIn("soglia", allarme.valori_normali)
            self.assertGreater(allarme.score, allarme.valori_normali["soglia"])


if __name__ == "__main__":
    unittest.main()
