#!/usr/bin/env python3
"""Controlli su interfaccia, calibrazione su val, determinismo e casi noti."""
from __future__ import annotations

import builtins
import importlib
import unittest
from dataclasses import fields
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import urlencode

from src import tentativo0_soglia as t0
from src import tentativo_a_caratteri as ta
from src import tentativo_b_iforest as tb
from src import tentativo_c_sequenze as tc
from src import tentativo_ibrido as ti
from src.rilevatori_comuni import (
    Allarme,
    calibra_soglia,
    finestre_per_ip,
)

BASE = datetime(2026, 1, 1, tzinfo=UTC)

# Config sintetico: i test non leggono config.env per restare isolati dalle run.
CONFIG: dict[str, str] = {
    "WINDOW_SIZE_SEC": "60",
    "SCORE_DECIMAL_PLACES": "4",
    "SEED_MODEL": "505",
    "T0_MAD_K": "5.0",
    "T0_VAL_PERCENTILE": "99.5",
    "TA_SMOOTHING_ALPHA": "1e-3",
    "TA_VAL_PERCENTILE": "99.5",
    "TB_N_ESTIMATORS": "20",
    "TB_MAX_SAMPLES": "8",
    "TB_CONTAMINATION": "auto",
    "TB_N_JOBS": "1",
    "TB_VAL_PERCENTILE": "99.5",
    "TC_VAL_PERCENTILE": "99.5",
    "C_ORDER_MIN_INTERIOR": "2",
}


def evento(
    sec: int,
    ip: str,
    path: str,
    request_id: str,
    *,
    status: int = 200,
    query_pairs: list[tuple[str, str]] | None = None,
    body_pairs: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Evento sintetico con la stessa forma di `dataset._normalize_event`."""
    query_pairs = query_pairs or []
    body_pairs = body_pairs or []
    query = urlencode(query_pairs)
    return {
        "timestamp_utc": BASE + timedelta(seconds=sec),
        "ip": ip,
        "user_agent": "Mozilla/5.0",
        "request_id": request_id,
        "method": "GET",
        "raw_uri": path + ("?" + query if query else ""),
        "path": path,
        "query": query,
        "query_pairs": query_pairs,
        "body": "",
        "body_truncated": False,
        "body_pairs": body_pairs,
        "percent_encoded_bytes": 0,
        "status": status,
        "bytes_sent": 100,
        "request_time": 0.1,
    }


def eventi_normali(
    prefisso: str, conteggio: int, *, inizio: int = 0, ip: str = "1.1.1.1"
) -> list[dict[str, Any]]:
    """Flusso normale: /login come ingresso, poi /a, /b, /c."""
    sequenza = ["/login", "/a", "/b", "/c"]
    return [
        evento(
            inizio + i * 5,
            ip,
            sequenza[i % len(sequenza)],
            f"{prefisso}-{i}",
            query_pairs=[("q", "abc")],
        )
        for i in range(conteggio)
    ]


def eventi_finestre(
    prefisso: str, n_finestre: int, *, inizio: int = 0, ip: str = "1.1.1.1"
) -> list[dict[str, Any]]:
    """Più finestre distinte, una ogni 60 secondi, per il Tentativo B."""
    eventi: list[dict[str, Any]] = []
    for w in range(n_finestre):
        for j in range(3):
            eventi.append(
                evento(
                    inizio + w * 60 + j * 10,
                    ip,
                    f"/p{j}",
                    f"{prefisso}-{w}-{j}",
                    status=200 if j < 2 else 500,
                    query_pairs=[("q", "abc")],
                )
            )
    return eventi


TRAIN = eventi_normali("tr", 12)
VAL = eventi_normali("va", 1000, inizio=100)
TEST = eventi_normali("te", 4, inizio=200) + [
    evento(220, "1.1.1.1", "/a", "te-lungo", query_pairs=[("q", "X" * 100)]),
    evento(225, "1.1.1.1", "/nuovo", "te-nuovo"),
]

RILEVATORI = [
    (t0, "0", "richiesta"),
    (ta, "A", "richiesta"),
    (tc, "C", "finestra"),
    (ti, "ibrido", {"richiesta", "finestra"}),
]

SKLEARN_OK = importlib.util.find_spec("sklearn") is not None


def vieta_registro(orig: Any) -> Any:
    """Avvolge open/read_text e fallisce se tentano di leggere il registro attacchi."""

    def guard(*args: Any, **kwargs: Any) -> Any:
        if any("registro_attacchi" in str(arg) for arg in args):
            raise AssertionError("lettura vietata di registro_attacchi.csv")
        return orig(*args, **kwargs)

    return guard


class RilevatoriTest(unittest.TestCase):
    def test_interfaccia_uniforme_e_campi_allarme(self) -> None:
        self.assertEqual(
            [f.name for f in fields(Allarme)],
            [
                "tentativo",
                "granularita",
                "timestamp_utc",
                "ip",
                "request_id",
                "score",
                "features",
                "valori_normali",
                "finestra_start",
                "finestra_end",
            ],
        )
        for modulo, tentativo, granularita in RILEVATORI:
            with self.subTest(tentativo=tentativo):
                allarmi = modulo.rileva(TRAIN, VAL, TEST, CONFIG)
                self.assertTrue(allarmi, f"{tentativo} non ha prodotto allarmi")
                for allarme in allarmi:
                    self.assertIsInstance(allarme, Allarme)
                    self.assertEqual(allarme.tentativo, tentativo)
                    granularite = (
                        {granularita}
                        if isinstance(granularita, str)
                        else granularita
                    )
                    self.assertIn(allarme.granularita, granularite)
                    self.assertIsInstance(allarme.timestamp_utc, datetime)
                    self.assertIsInstance(allarme.ip, str)
                    self.assertIsInstance(allarme.request_id, str)
                    self.assertIsInstance(allarme.score, float)
                    self.assertEqual(allarme.score, round(allarme.score, 4))
                    self.assertIsInstance(allarme.features, dict)
                    self.assertIsInstance(allarme.valori_normali, dict)

    def test_calibrazione_solo_su_val(self) -> None:
        self.assertEqual(calibra_soglia([0.0, 1.0, 2.0, 3.0], 50.0), 1.5)
        with self.assertRaises(ValueError):
            calibra_soglia([], 99.5)

        # T0 non calibra su val: usa la regola fissa >K MAD.
        attesi = {
            ta: len(VAL),
            tc: len(finestre_per_ip(VAL, 60)),
        }
        for modulo, numero_atteso in attesi.items():
            with self.subTest(modulo=modulo.__name__), patch.object(
                modulo, "calibra_soglia", wraps=calibra_soglia
            ) as cattura:
                modulo.rileva(TRAIN, VAL, TEST, CONFIG)
            self.assertTrue(cattura.called)
            self.assertEqual(len(cattura.call_args.args[0]), numero_atteso)

    def test_determinismo(self) -> None:
        for modulo, _, _ in RILEVATORI:
            with self.subTest(modulo=modulo.__name__):
                attesi = modulo.rileva(TRAIN, VAL, TEST, CONFIG)
                self.assertEqual(
                    attesi,
                    modulo.rileva(
                        list(reversed(TRAIN)),
                        list(reversed(VAL)),
                        list(reversed(TEST)),
                        CONFIG,
                    ),
                )

    def test_nessuna_lettura_del_registro(self) -> None:
        for modulo, _, _ in RILEVATORI + [(tb, "B", "finestra")]:
            with self.subTest(modulo=modulo.__name__):
                sorgente = Path(modulo.__file__).read_text(encoding="utf-8")
                self.assertNotIn("registro_attacchi", sorgente)
        # I rilevatori non aprono file: la guardia intercetta qualsiasi lettura.
        with patch(
            "builtins.open", vieta_registro(builtins.open)
        ), patch.object(Path, "read_text", vieta_registro(Path.read_text)):
            for modulo, _, _ in RILEVATORI:
                modulo.rileva(TRAIN, VAL, TEST, CONFIG)

    def test_t0_regola_mad_k(self) -> None:
        def per_lunghezza(n: int, sec: int, rid: str) -> dict[str, Any]:
            return evento(sec, "1.1.1.1", "/" + "a" * (n - 1), rid)

        train = [per_lunghezza(n, i, f"tr-{i}") for i, n in enumerate([10, 11, 12, 13, 14])]
        # Val con valori estremi: T0 non deve usarli per decidere la soglia.
        val = [per_lunghezza(n, 100 + i, f"va-{i}") for i, n in enumerate([500, 600])]
        test = [
            per_lunghezza(17, 200, "te-soglia"),  # 5 MAD: non allarma (>5, non >=5)
            per_lunghezza(22, 205, "te-bad"),  # 10 MAD: allarma
        ]
        allarmi = t0.rileva(train, val, test, CONFIG)
        self.assertEqual(len(allarmi), 1)
        self.assertEqual(allarmi[0].request_id, "te-bad")
        self.assertEqual(allarmi[0].score, 10.0)  # 10 / MAD(1)
        self.assertEqual(allarmi[0].valori_normali["mediana_lunghezza_uri"], 12)
        self.assertEqual(allarmi[0].valori_normali["mad"], 1)
        self.assertEqual(allarmi[0].valori_normali["soglia"], 5.0)  # T0_MAD_K
        # La decisione non dipende da val: stesso esito con val vuoto.
        self.assertEqual(allarmi, t0.rileva(train, [], test, CONFIG))

    def test_b_feature_finestra_caso_noto(self) -> None:
        eventi = [
            evento(0, "1.1.1.1", "/a", "r1", query_pairs=[("q", "abc")]),
            evento(5, "1.1.1.1", "/b", "r2", status=500, body_pairs=[("x", "a!b")]),
        ]
        features = tb.feature_finestra(eventi)
        self.assertEqual(features["n_richieste"], 2.0)
        self.assertEqual(features["quota_4xx"], 0.0)
        self.assertEqual(features["quota_5xx"], 0.5)
        self.assertEqual(features["lunghezza_media_parametri"], 3.0)
        self.assertAlmostEqual(features["quota_caratteri_speciali"], 1 / 6)
        self.assertEqual(features["entropia_path"], 1.0)  # due path equifrequenti
        self.assertEqual(features["n_path_distinti"], 2.0)
        self.assertEqual(len(tb.vettore_finestra(eventi)), len(tb.FEATURE_B))

    def test_c_entry_endpoint_e_conteggi(self) -> None:
        train = [
            evento(0, "1.1.1.1", "/login", "tr-0"),
            evento(5, "1.1.1.1", "/a", "tr-1"),
            evento(10, "1.1.1.1", "/b", "tr-2"),
        ]
        val = [
            evento(100, "1.1.1.1", "/login", "va-0"),
            evento(105, "1.1.1.1", "/a", "va-1"),
        ]
        test = [
            evento(200, "1.1.1.1", "/a", "te-1"),
            evento(205, "1.1.1.1", "/b", "te-2"),  # senza ingresso nella finestra
            evento(300, "1.1.1.1", "/login", "te-3"),
            evento(305, "1.1.1.1", "/a", "te-4"),  # con ingresso: non allarma
            evento(400, "1.1.1.1", "/nuovo", "te-5"),  # path mai visto
        ]
        ingressi, normali = tc.apprendi_flusso(train)
        self.assertEqual(ingressi, ["/login"])
        self.assertEqual(normali, ["/a", "/b", "/login"])
        self.assertEqual(
            tc.conteggi_finestra(test[2:4], ingressi, normali),
            {"interni_senza_ingresso": 0, "path_mai_visti": 0},
        )

        allarmi = tc.rileva(train, val, test, CONFIG)
        self.assertEqual(len(allarmi), 2)
        conteggi = [allarme.features for allarme in allarmi]
        self.assertIn({"interni_senza_ingresso": 2, "path_mai_visti": 0}, conteggi)
        self.assertIn({"interni_senza_ingresso": 0, "path_mai_visti": 1}, conteggi)
        for allarme in allarmi:
            self.assertEqual(allarme.score, float(sum(allarme.features.values())))
            self.assertEqual(allarme.valori_normali["entry_endpoints"], ["/login"])

    @unittest.skipUnless(SKLEARN_OK, "sklearn non installato in locale")
    def test_b_interfaccia_e_determinismo(self) -> None:
        train = eventi_finestre("tr", 6)
        val = eventi_finestre("va", 4, inizio=600)
        test = eventi_finestre("te", 3, inizio=1200)
        allarmi = tb.rileva(train, val, test, CONFIG)
        self.assertIsInstance(allarmi, list)
        for allarme in allarmi:
            self.assertIsInstance(allarme, Allarme)
            self.assertEqual(allarme.tentativo, "B")
            self.assertEqual(allarme.granularita, "finestra")
            self.assertEqual(allarme.request_id, "")
            self.assertEqual(allarme.score, round(allarme.score, 4))
        self.assertEqual(allarmi, tb.rileva(train, val, test, CONFIG))


class TentativoACarattereTest(unittest.TestCase):
    """Carattere/parametro più raro registrato per la spiegazione, deterministico."""

    def test_carattere_e_parametro_a_maggior_contributo(self) -> None:
        train = [
            evento(indice, "1.1.1.1", "/a", f"tr{indice}", query_pairs=[("q", "aaa")])
            for indice in range(5)
        ]
        modello = ta.addestra(train, CONFIG)
        anomalo = evento(10, "1.1.1.1", "/a", "te-raro", query_pairs=[("q", "az")])
        primo = ta._allarme_evento(modello, anomalo, CONFIG)
        secondo = ta._allarme_evento(modello, anomalo, CONFIG)
        self.assertEqual(primo.features["carattere_piu_raro"], "z")
        self.assertEqual(primo.features["parametro_piu_raro"], "q")
        self.assertGreater(primo.features["contributo"], 0.0)
        self.assertEqual(primo.features, secondo.features)
        self.assertEqual(primo.score, secondo.score)


class RateCausaleTest(unittest.TestCase):
    """Rate robusto e causale dell'ibrido: storia per IP, nessun dato futuro."""

    @staticmethod
    def _eventi(conteggi: list[int], ip: str = "10.0.0.1") -> list[dict[str, Any]]:
        eventi: list[dict[str, Any]] = []
        for indice, conteggio in enumerate(conteggi):
            for posizione in range(conteggio):
                sec = indice * 60 + posizione
                eventi.append(evento(sec, ip, "/a", f"{ip}-{indice}-{posizione}"))
        return eventi

    def _valori(self, conteggi: list[int], **extra: str) -> dict[str, float]:
        config = dict(CONFIG, **extra)
        return ti._valori_rate(self._eventi(conteggi), 60, config)

    def test_prima_finestra_warmup_zero(self) -> None:
        valori = self._valori([4])
        self.assertEqual(len(valori), 4)
        self.assertEqual(set(valori.values()), {0.0})

    def test_tasso_stabile_e_calo_non_allarmano(self) -> None:
        valori = self._valori([3, 3, 2, 3, 1])
        self.assertEqual(set(valori.values()), {0.0})

    def test_picco_dopo_storia_bassa_allarma(self) -> None:
        valori = self._valori([1, 1, 1, 1, 1, 6])
        self.assertGreater(valori["10.0.0.1-5-0"], 3.0)

    def test_picco_dopo_storia_alta_molto_meno(self) -> None:
        bassa = self._valori([1, 1, 1, 1, 1, 6])["10.0.0.1-5-0"]
        alta = self._valori([20, 20, 20, 20, 20, 25])["10.0.0.1-5-0"]
        self.assertGreater(alta, 0.0)
        self.assertLess(alta, bassa / 3.0)

    def test_gap_finestre_inattive_non_inserisce_zeri(self) -> None:
        config = dict(CONFIG)
        contigui = self._valori([1, 1, 5])
        sparsi: list[dict[str, Any]] = []
        for indice, (secondo, conteggio) in enumerate([(0, 1), (600, 1), (1200, 5)]):
            for posizione in range(conteggio):
                sparsi.append(
                    evento(
                        secondo + posizione,
                        "10.0.0.1",
                        "/a",
                        f"sp-{indice}-{posizione}",
                    )
                )
        valori_sparsi = ti._valori_rate(sparsi, 60, config)
        # Solo le due finestre attive precedenti entrano nella storia: il gap
        # non crea zeri sintetici e il picco vale come nella serie contigua.
        self.assertEqual(contigui["10.0.0.1-2-0"], 4.0)
        self.assertEqual(valori_sparsi["sp-2-0"], 4.0)

    def test_determinismo_e_indipendenza_dal_futuro(self) -> None:
        eventi = self._eventi([1, 2, 5, 1, 1])
        config = dict(CONFIG)
        valori = ti._valori_rate(eventi, 60, config)
        self.assertEqual(valori, ti._valori_rate(list(reversed(eventi)), 60, config))

        prefisso = [e for e in eventi if e["timestamp_utc"] < BASE + timedelta(seconds=240)]
        valori_prefisso = ti._valori_rate(prefisso, 60, config)
        for request_id, valore in valori_prefisso.items():
            self.assertEqual(valore, valori[request_id])

    def test_storia_limitata_a_rate_history_windows(self) -> None:
        # Con storia di 2 finestre il picco confronta solo le due precedenti.
        corta = self._valori([1, 2, 1, 2, 1, 6], RATE_HISTORY_WINDOWS="2")
        lunga = self._valori([1, 2, 1, 2, 1, 6], RATE_HISTORY_WINDOWS="12")
        self.assertNotEqual(corta["10.0.0.1-5-0"], lunga["10.0.0.1-5-0"])


if __name__ == "__main__":
    unittest.main()
