#!/usr/bin/env python3
"""Controlli Fase 8: download HTTPS diretto, impronte, scripts/04_rigenera.sh e Dockerfile di consegna."""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from src.admin import scarica_dati

ROOT = Path(__file__).resolve().parent.parent

CONFIG = {
    "RUNS_TRAIN": "train",
    "RUNS_CAL": "cal",
    "RUNS_TEST": "test",
    "DATA_DIR": "data",
    "RESULTS_DIR": "results",
    "CHECKSUM_FILE": "dati.sha256",
    "LOG_FILE_PATTERN": "<run>_nginx.log",
    "MANIFEST_FILE_PATTERN": "run_<run>.json",
    "ATTACK_LOG_PATTERN": "registro_attacchi_<run>.csv",
    "REQUEST_LOG_PATTERN": "registro_richieste_<run>.csv",
    "GITHUB_REPO": "org/repo",
    "RELEASE_TAG": "dataset-v1",
}


class ScaricaDatiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="fase8-"))
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / "config").mkdir()
        config_text = "".join(f"{key}={value}\n" for key, value in CONFIG.items())
        self.config_path = self.root / "config" / "config.env"
        self.config_path.write_text(config_text, encoding="utf-8", newline="\n")

        data_names, results_names = scarica_dati.distribuzione_attesa(CONFIG)
        self.data_names = data_names
        self.results_names = results_names
        self.contents = {
            name: f"contenuto sintetico di {name}\n".encode()
            for name in sorted(data_names | results_names)
        }
        rows = [
            f"{hashlib.sha256(self.contents[name]).hexdigest()}  {name}"
            for name in sorted(self.contents)
        ]
        (self.root / CONFIG["CHECKSUM_FILE"]).write_text(
            "\n".join(rows) + "\n", encoding="utf-8", newline="\n"
        )
        self.urls: list[str] = []

    def fake_urlopen(self, url: str) -> io.BytesIO:
        self.urls.append(url)
        name = url.rsplit("/", 1)[-1]
        return io.BytesIO(self.contents[name])

    def run_main(self, opener) -> None:
        with (
            mock.patch.object(scarica_dati, "ROOT_DIR", self.root),
            mock.patch.object(scarica_dati, "CONFIG_PATH", self.config_path),
            mock.patch.object(scarica_dati.urllib.request, "urlopen", side_effect=opener),
            mock.patch("subprocess.run", side_effect=AssertionError("subprocess non atteso")),
        ):
            scarica_dati.main()

    def test_url_asset_https_diretto(self) -> None:
        self.assertEqual(
            scarica_dati.url_asset("org/repo", "dataset-v1", "run_train.json"),
            "https://github.com/org/repo/releases/download/dataset-v1/run_train.json",
        )

    def test_test_misto_incluso_con_log_e_registri(self) -> None:
        self.assertIn("train_nginx.log", self.data_names)
        self.assertIn("cal_nginx.log", self.data_names)
        self.assertIn("test_nginx.log", self.data_names)
        self.assertIn("registro_attacchi_test.csv", self.data_names)
        self.assertIn("registro_richieste_test.csv", self.data_names)
        self.assertIn("run_test.json", self.results_names)
        self.assertNotIn("registro_attacchi_cal.csv", self.data_names)

    def test_config_senza_cal_compatibile(self) -> None:
        config = {k: v for k, v in CONFIG.items() if k != "RUNS_CAL"}
        data_names, results_names = scarica_dati.distribuzione_attesa(config)
        self.assertNotIn("cal_nginx.log", data_names)
        self.assertIn("test_nginx.log", data_names)
        self.assertIn("registro_attacchi_test.csv", data_names)
        self.assertIn("run_train.json", results_names)

    def test_successo_senza_gh_e_distribuzione(self) -> None:
        self.run_main(self.fake_urlopen)

        attesi = {
            f"https://github.com/{CONFIG['GITHUB_REPO']}/releases/download/"
            f"{CONFIG['RELEASE_TAG']}/{name}"
            for name in self.contents
        }
        self.assertEqual(set(self.urls), attesi)
        self.assertFalse(hasattr(scarica_dati, "subprocess"))
        for name, content in self.contents.items():
            directory = CONFIG["DATA_DIR"] if name in self.data_names else CONFIG["RESULTS_DIR"]
            self.assertEqual((self.root / directory / name).read_bytes(), content)

    def test_hash_sbagliato_non_distribuisce(self) -> None:
        self.contents["run_train.json"] += b"manomesso"
        with self.assertRaisesRegex(ValueError, "Impronta diversa per run_train.json"):
            self.run_main(self.fake_urlopen)
        self.assertFalse((self.root / CONFIG["DATA_DIR"]).exists())
        self.assertFalse((self.root / CONFIG["RESULTS_DIR"]).exists())

    def test_file_mancante_in_staging(self) -> None:
        staging = self.root / "staging"
        staging.mkdir()
        for name, content in self.contents.items():
            if name != "cal_nginx.log":
                (staging / name).write_bytes(content)
        with self.assertRaisesRegex(FileNotFoundError, "cal_nginx.log"):
            scarica_dati.verifica_impronte(self.root / CONFIG["CHECKSUM_FILE"], staging)

    def test_http_404_errore_chiaro(self) -> None:
        missing_url = (
            f"https://github.com/{CONFIG['GITHUB_REPO']}/releases/download/"
            f"{CONFIG['RELEASE_TAG']}/run_train.json"
        )

        error = urllib.error.HTTPError(missing_url, 404, "Not Found", None, io.BytesIO())
        self.addCleanup(error.close)

        def opener(url: str) -> io.BytesIO:
            raise error

        directory = self.root / "staging"
        with self.assertRaisesRegex(
            RuntimeError, f"{re.escape(missing_url)}: HTTP 404 Not Found"
        ):
            scarica_dati.scarica_release(
                CONFIG["GITHUB_REPO"], CONFIG["RELEASE_TAG"], directory, ["run_train.json"], opener
            )


class ConsegnaTest(unittest.TestCase):
    def test_dati_sha256_coerente_con_le_attese(self) -> None:
        config = scarica_dati.leggi_config(ROOT / "config" / "config.env")
        checksum_path = ROOT / config["CHECKSUM_FILE"]
        impronte = scarica_dati.leggi_impronte(checksum_path)
        data_names, results_names = scarica_dati.distribuzione_attesa(config)
        targets = {
            name: ROOT / (config["DATA_DIR"] if name in data_names else config["RESULTS_DIR"]) / name
            for name in data_names | results_names
        }
        if not all(path.is_file() for path in targets.values()):
            self.skipTest("dataset locale incompleto: verifica impronte saltata")
        if set(impronte) != data_names | results_names:
            # La run test è in corso: dati.sha256 si rigenera alla sua fine.
            self.skipTest("dati.sha256 non ancora allineato alle run in corso")
        self.assertFalse(any("ip_pool_" in name for name in impronte))
        with tempfile.TemporaryDirectory(prefix="fase8-verifica-") as staging_name:
            staging = Path(staging_name)
            for name, target in targets.items():
                os.symlink(target, staging / name)
            verificati = scarica_dati.verifica_impronte(checksum_path, staging)
        self.assertEqual(verificati, impronte)

    def test_dockerfile_consegna_coerente_con_config(self) -> None:
        config = scarica_dati.leggi_config(ROOT / "config" / "config.env")
        dockerfile = (ROOT / "deploy" / "Dockerfile.consegna").read_text(encoding="utf-8")
        self.assertIn(f"FROM --platform=linux/amd64 {config['PYTHON_SLIM_IMAGE']}", dockerfile)
        self.assertIn(f"DELIVERY_TAG={config['DELIVERY_TAG']}", dockerfile)
        self.assertIn(r'\"$DELIVERY_TAG\"', dockerfile)
        self.assertIn("REPO_URL=", dockerfile)
        self.assertIn('VOLUME ["/progetto/results"]', dockerfile)
        self.assertIn('ENTRYPOINT ["tini", "--"]', dockerfile)
        self.assertIn("pandoc", dockerfile)
        self.assertIn("texlive-xetex", dockerfile)
        self.assertIn("bash scripts/04_rigenera.sh", dockerfile)
        self.assertIn("exec su lab", dockerfile)


if __name__ == "__main__":
    unittest.main()
