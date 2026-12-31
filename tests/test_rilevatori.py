#!/usr/bin/env python3
"""Controlli su interfaccia, calibrazione su cal, determinismo e casi noti."""
from __future__ import annotations

import builtins
import unittest
from dataclasses import fields
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import urlencode

from src.esperimento.rilevatori import rilevatore_01_base as base
from src.esperimento.rilevatori import (
    rilevatore_02_char_distribution as char_distribution,
)
from src.esperimento.rilevatori import rilevatore_03_hybrid as hybrid
from src.esperimento.rilevatori.comuni import (
    Allarme,
    calibra_soglia,
)

BASE = datetime(2026, 1, 1, tzinfo=UTC)

# Config sintetico: i test non leggono config.env per restare isolati dalle run.
CONFIG: dict[str, str] = {
    "WINDOW_SIZE_SEC": "60",
    "SCORE_DECIMAL_PLACES": "4",
    "BASE_MAD_K": "5.0",
    "BASE_VAL_PERCENTILE": "99.5",
    "CHAR_DISTRIBUTION_SMOOTHING_ALPHA": "1e-3",
    "CHAR_DISTRIBUTION_VAL_PERCENTILE": "99.5",
    "PROGRESSIONE_VAL_PERCENTILE": "99.5",
    "PROGRESSIONE_MIN_INTERIOR": "2",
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


TRAIN = eventi_normali("tr", 12)
VAL = eventi_normali("va", 1000, inizio=100)
TEST = eventi_normali("te", 4, inizio=200) + [
    evento(220, "1.1.1.1", "/a", "te-lungo", query_pairs=[("q", "X" * 100)]),
    evento(225, "1.1.1.1", "/nuovo", "te-nuovo"),
]

RILEVATORI = [
    (base, "01_base", "richiesta"),
    (char_distribution, "02_char_distribution", "richiesta"),
    (hybrid, "03_hybrid", {"richiesta", "finestra"}),
]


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

    def test_calibrazione_solo_su_cal(self) -> None:
        self.assertEqual(calibra_soglia([0.0, 1.0, 2.0, 3.0], 50.0), 1.5)
        with self.assertRaises(ValueError):
            calibra_soglia([], 99.5)

        # 01_base non calibra su val: usa la regola fissa >K MAD.
        attesi = {
            char_distribution: len(VAL),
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
        for modulo, _, _ in RILEVATORI:
            with self.subTest(modulo=modulo.__name__):
                sorgente = Path(modulo.__file__).read_text(encoding="utf-8")
                self.assertNotIn("registro_attacchi", sorgente)
        # I rilevatori non aprono file: la guardia intercetta qualsiasi lettura.
        with patch(
            "builtins.open", vieta_registro(builtins.open)
        ), patch.object(Path, "read_text", vieta_registro(Path.read_text)):
            for modulo, _, _ in RILEVATORI:
                modulo.rileva(TRAIN, VAL, TEST, CONFIG)

    def test_base_regola_mad_k(self) -> None:
        def per_lunghezza(n: int, sec: int, rid: str) -> dict[str, Any]:
            return evento(sec, "1.1.1.1", "/" + "a" * (n - 1), rid)

        train = [per_lunghezza(n, i, f"tr-{i}") for i, n in enumerate([10, 11, 12, 13, 14])]
        # Val con valori estremi: 01_base non deve usarli per decidere la soglia.
        val = [per_lunghezza(n, 100 + i, f"va-{i}") for i, n in enumerate([500, 600])]
        test = [
            per_lunghezza(17, 200, "te-soglia"),  # 5 MAD: non allarma (>5, non >=5)
            per_lunghezza(22, 205, "te-bad"),  # 10 MAD: allarma
        ]
        allarmi = base.rileva(train, val, test, CONFIG)
        self.assertEqual(len(allarmi), 1)
        self.assertEqual(allarmi[0].request_id, "te-bad")
        self.assertEqual(allarmi[0].score, 10.0)  # 10 / MAD(1)
        self.assertEqual(allarmi[0].valori_normali["mediana_lunghezza_uri"], 12)
        self.assertEqual(allarmi[0].valori_normali["mad"], 1)
        self.assertEqual(allarmi[0].valori_normali["soglia"], 5.0)  # BASE_MAD_K
        # La decisione non dipende da val: stesso esito con val vuoto.
        self.assertEqual(allarmi, base.rileva(train, [], test, CONFIG))

class CharDistributionCarattereTest(unittest.TestCase):
    """Carattere/parametro più raro registrato per la spiegazione, deterministico."""

    def test_carattere_e_parametro_a_maggior_contributo(self) -> None:
        train = [
            evento(indice, "1.1.1.1", "/a", f"tr{indice}", query_pairs=[("q", "aaa")])
            for indice in range(5)
        ]
        modello = char_distribution.addestra(train, CONFIG)
        anomalo = evento(10, "1.1.1.1", "/a", "te-raro", query_pairs=[("q", "az")])
        primo = char_distribution._allarme_evento(modello, anomalo, CONFIG)
        secondo = char_distribution._allarme_evento(modello, anomalo, CONFIG)
        self.assertEqual(primo.features["carattere_piu_raro"], "z")
        self.assertEqual(primo.features["parametro_piu_raro"], "q")
        self.assertGreater(primo.features["contributo"], 0.0)
        self.assertEqual(primo.features, secondo.features)
        self.assertEqual(primo.score, secondo.score)

    def test_nome_parametro_sconosciuto_aumenta_score(self) -> None:
        train = [
            evento(indice, "1.1.1.1", "/a", f"tr{indice}", query_pairs=[("q", "aaa")])
            for indice in range(5)
        ]
        modello = char_distribution.addestra(train, CONFIG)
        noto = evento(10, "1.1.1.1", "/a", "te-noto", query_pairs=[("q", "aaa")])
        ignoto = evento(
            10,
            "1.1.1.1",
            "/a",
            "te-ignoto",
            query_pairs=[("q", "aaa"), ("probe", "123")],
        )
        allarme_noto = char_distribution._allarme_evento(modello, noto, CONFIG)
        allarme_ignoto = char_distribution._allarme_evento(modello, ignoto, CONFIG)
        self.assertEqual(allarme_ignoto.features["n_parametri_sconosciuti"], 1)
        self.assertEqual(allarme_ignoto.features["parametri_sconosciuti"], ["probe"])
        self.assertGreater(allarme_ignoto.score, allarme_noto.score)
        self.assertEqual(
            allarme_ignoto.valori_normali["n_parametri_sconosciuti_max"], 0.0
        )


class RiusoPunteggiTest(unittest.TestCase):
    """Preparazione una volta sola per giro di valutazione, stessi punteggi numerici."""

    def test_char_distribution_prepara_una_volta_e_stessi_punteggi(self) -> None:
        with patch.object(char_distribution, "addestra", wraps=char_distribution.addestra) as spia:
            punteggi_val, stato = char_distribution.prepara_punteggi(TRAIN, VAL, CONFIG)
            primo = char_distribution.punteggi_test(stato, TEST, CONFIG)
            secondo = char_distribution.punteggi_test(stato, TEST, CONFIG)
        self.assertEqual(spia.call_count, 1)
        self.assertEqual(primo, secondo)
        val_diretto, test_diretto = char_distribution.punteggi(TRAIN, VAL, TEST, CONFIG)
        self.assertEqual(punteggi_val, val_diretto)
        self.assertEqual(primo, test_diretto)

    def test_hybrid_prepara_una_volta_e_stessi_allarmi(self) -> None:
        with (
            patch.object(char_distribution, "addestra", wraps=char_distribution.addestra) as addestra_spia,
            patch.object(hybrid, "_campioni_val", wraps=hybrid._campioni_val) as campioni_spia,
        ):
            allarmi_val, stato = hybrid.prepara_punteggi(TRAIN, VAL, CONFIG)
            primo = hybrid.punteggi_test(stato, TEST, CONFIG)
            secondo = hybrid.punteggi_test(stato, TEST, CONFIG)
        self.assertEqual(addestra_spia.call_count, 1)
        self.assertEqual(campioni_spia.call_count, 1)
        self.assertEqual(primo, secondo)
        val_diretto, test_diretto = hybrid.punteggi(TRAIN, VAL, TEST, CONFIG)
        self.assertEqual(allarmi_val, val_diretto)
        self.assertEqual(primo, test_diretto)


class RateCausaleTest(unittest.TestCase):
    """Rate robusto e causale di 03_hybrid: storia per IP, nessun dato futuro."""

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
        return hybrid._valori_rate(self._eventi(conteggi), 60, config)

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

    def test_fattore_modified_z(self) -> None:
        # modified z classica: 0.6745 * scarto / scala.
        valori = self._valori([1, 1, 1, 1, 1, 6])
        self.assertEqual(valori["10.0.0.1-5-0"], 3.3725)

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
        valori_sparsi = hybrid._valori_rate(sparsi, 60, config)
        # Solo le due finestre attive precedenti entrano nella storia: il gap
        # non crea zeri sintetici e il picco vale come nella serie contigua.
        self.assertEqual(contigui["10.0.0.1-2-0"], 2.698)
        self.assertEqual(valori_sparsi["sp-2-0"], 2.698)

    def test_determinismo_e_indipendenza_dal_futuro(self) -> None:
        eventi = self._eventi([1, 2, 5, 1, 1])
        config = dict(CONFIG)
        valori = hybrid._valori_rate(eventi, 60, config)
        self.assertEqual(valori, hybrid._valori_rate(list(reversed(eventi)), 60, config))

        prefisso = [e for e in eventi if e["timestamp_utc"] < BASE + timedelta(seconds=240)]
        valori_prefisso = hybrid._valori_rate(prefisso, 60, config)
        for request_id, valore in valori_prefisso.items():
            self.assertEqual(valore, valori[request_id])

    def test_storia_limitata_a_rate_history_windows(self) -> None:
        # Con storia di 2 finestre il picco confronta solo le due precedenti.
        corta = self._valori([1, 2, 1, 2, 1, 6], RATE_HISTORY_WINDOWS="2")
        lunga = self._valori([1, 2, 1, 2, 1, 6], RATE_HISTORY_WINDOWS="12")
        self.assertNotEqual(corta["10.0.0.1-5-0"], lunga["10.0.0.1-5-0"])


class PersistenzaRateTest(unittest.TestCase):
    """Persistenza K su M finestre attive del rate di 03_hybrid: storia causale."""

    def _voce(
        self, minuto: int, rate: float, ip: str = "10.0.0.1"
    ) -> dict[str, Any]:
        fine = BASE + timedelta(seconds=60 * minuto)
        evento = {
            "timestamp_utc": fine - timedelta(seconds=1),
            "ip": ip,
            "request_id": f"r-{minuto}-{ip}",
        }
        payload = Allarme(
            tentativo="02_char_distribution",
            granularita="richiesta",
            timestamp_utc=evento["timestamp_utc"],
            ip=ip,
            request_id=evento["request_id"],
            score=0.0,
            features={"parametri": []},
            valori_normali={},
        )
        return {
            "evento": evento,
            "payload": payload,
            "progressione": 0.0,
            "rate": rate,
            "finestra": (fine, ip),
        }

    def _campioni(self) -> dict[str, list[float]]:
        return {
            "payload": [0.0] * 100,
            "progressione": [0.0] * 100,
            "rate": [0.0] * 100,
        }

    def _config(self, **extra: str) -> dict[str, str]:
        # p(rate=10) = 1/101 < 0.02 = 1 - 98/100.
        return {**CONFIG, "CHAR_DISTRIBUTION_VAL_PERCENTILE": "98", **extra}

    def test_raffica_singola_punteggia_comunque_col_tasso_grezzo(self) -> None:
        config = self._config()
        voci = [self._voce(0, 0.0), self._voce(1, 0.0), self._voce(2, 10.0)]
        mappa = hybrid._p_rate_effettivi(voci, self._campioni(), config)
        chiave = (BASE + timedelta(seconds=120), "10.0.0.1")
        grezzo, persistente = mappa[chiave]
        self.assertAlmostEqual(grezzo, 1.0 / 101.0)
        self.assertFalse(persistente)

        allarmi = hybrid._candidati_eventi(voci, self._campioni(), config)
        finestra = [a for a in allarmi if a.timestamp_utc == BASE + timedelta(seconds=119)]
        self.assertEqual(len(finestra), 1)
        # Il flag diagnostico resta falso, ma il candidato rate non viene azzerato.
        self.assertEqual(finestra[0].features["score_rate"], 10.0)
        self.assertAlmostEqual(finestra[0].features["p_rate_grezzo"], 1.0 / 101.0)
        self.assertFalse(finestra[0].features["rate_persistente"])

    def test_due_anomale_entro_tre_attive_persistono(self) -> None:
        config = self._config()
        # Gap ampio tra finestre attive: non conta come zero sintetico.
        voci = [self._voce(0, 0.0), self._voce(10, 10.0), self._voce(200, 10.0)]
        mappa = hybrid._p_rate_effettivi(voci, self._campioni(), config)
        prima = mappa[(BASE + timedelta(seconds=600), "10.0.0.1")]
        seconda = mappa[(BASE + timedelta(seconds=12000), "10.0.0.1")]
        self.assertFalse(prima[1])
        self.assertTrue(seconda[1])
        self.assertAlmostEqual(seconda[0], 1.0 / 101.0)

        allarmi = hybrid._candidati_eventi(voci, self._campioni(), config)
        finestra = [
            a
            for a in allarmi
            if a.granularita == "finestra" and a.features["componente"] == "rate"
        ][-1]
        self.assertAlmostEqual(finestra.features["p_rate_grezzo"], seconda[0])
        self.assertEqual(finestra.features["score_rate"], 10.0)
        self.assertTrue(finestra.features["rate_persistente"])
        self.assertEqual(finestra.features["componente"], "rate")

    def test_k1_m1_disattiva_persistenza(self) -> None:
        config = self._config(RATE_PERSISTENCE_K="1", RATE_PERSISTENCE_M="1")
        voci = [self._voce(0, 0.0), self._voce(1, 0.0), self._voce(2, 10.0)]
        mappa = hybrid._p_rate_effettivi(voci, self._campioni(), config)
        grezzo, persistente = mappa[
            (BASE + timedelta(seconds=120), "10.0.0.1")
        ]
        self.assertAlmostEqual(grezzo, 1.0 / 101.0)
        self.assertTrue(persistente)

    def test_validazione_parametri(self) -> None:
        campioni = self._campioni()
        for extra in (
            {"RATE_PERSISTENCE_K": "0"},
            {"RATE_PERSISTENCE_K": "4", "RATE_PERSISTENCE_M": "3"},
            {"RATE_PERSISTENCE_K": "x"},
            {"RATE_PERSISTENCE_M": "x"},
        ):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                hybrid._p_rate_effettivi([], campioni, self._config(**extra))

    def test_causalita_e_determinismo(self) -> None:
        config = self._config()
        campioni = self._campioni()
        voci = [
            self._voce(0, 0.0, "A"),
            self._voce(1, 10.0, "B"),
            self._voce(2, 10.0, "A"),
            self._voce(3, 10.0, "B"),
            self._voce(4, 10.0, "A"),
        ]
        riferimento = hybrid._p_rate_effettivi(voci, campioni, config)
        self.assertEqual(
            riferimento, hybrid._p_rate_effettivi(list(reversed(voci)), campioni, config)
        )
        prefisso = [
            voce
            for voce in voci
            if voce["finestra"][0] <= BASE + timedelta(seconds=180)
        ]
        mappa_prefisso = hybrid._p_rate_effettivi(prefisso, campioni, config)
        for chiave, valori in mappa_prefisso.items():
            self.assertEqual(valori, riferimento[chiave])


if __name__ == "__main__":
    unittest.main()
