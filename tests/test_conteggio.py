#!/usr/bin/env python3
"""Controlli del conteggio parole della relazione (`src/admin/conteggio.py`)."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from src.admin import conteggio


class ConteggioRelazioneTest(unittest.TestCase):
    def _conteggio(
        self, testo: str, *, argomenti: list[str] | None = None, config: dict | None = None
    ) -> tuple[int, str, str]:
        cartella = tempfile.TemporaryDirectory()
        self.addCleanup(cartella.cleanup)
        percorso = Path(cartella.name) / "relazione.md"
        percorso.write_text(testo, encoding="utf-8")
        argv = ["conteggio", *(argomenti if argomenti is not None else [str(percorso)])]
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(conteggio, "REPORT", percorso),
            mock.patch.object(conteggio, "SOURCE", percorso),
            mock.patch.object(
                conteggio, "load_config", return_value=config or {"MAX_REPORT_WORDS": "4000"}
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            esito = conteggio.main()
        return esito, stdout.getvalue(), stderr.getvalue()

    def test_default_conta_il_sorgente(self) -> None:
        esito, stdout, stderr = self._conteggio("quattro parole nel corpo\n", argomenti=[])
        self.assertEqual(esito, 0)
        self.assertEqual(stderr, "")
        self.assertIn("file: ", stdout)
        self.assertTrue(stdout.strip().endswith("/4000"))
        self.assertEqual(stdout.strip().splitlines()[-1], "4/4000")

    def test_compilata_mantiene_vecchio_comportamento(self) -> None:
        esito, stdout, stderr = self._conteggio(
            "quattro parole nel corpo\n",
            argomenti=["--compilata"],
            config={"MAX_REPORT_WORDS": "4000"},
        )
        self.assertEqual(esito, 0)
        self.assertEqual(stderr, "")
        self.assertRegex(stdout, r"^\d+/4000\n$")
        self.assertNotIn("file:", stdout)

    def test_appendice_a_esclusa_dal_conteggio(self) -> None:
        corpo = "# Corpo\n\nquattro parole nel corpo\n"
        esito_corpo, conteggio_corpo, _ = self._conteggio(corpo)
        esito_appendice, conteggio_appendice, _ = self._conteggio(
            corpo + "\n# Appendice A\n\n" + "parola " * 5000
        )
        self.assertEqual(esito_corpo, 0)
        self.assertEqual(esito_appendice, 0)
        self.assertGreater(int(conteggio_corpo.splitlines()[-1].split("/")[0]), 0)
        self.assertEqual(
            conteggio_appendice.splitlines()[-1], conteggio_corpo.splitlines()[-1]
        )

    def test_sorgente_esclude_commenti_e_appendice(self) -> None:
        corpo = "# Corpo\n\n<!-- " + "marcatore " * 5000 + "-->\nquattro parole nel corpo\n"
        esito, stdout, _ = self._conteggio(
            corpo + "\n# Riferimenti\n\n" + "parola " * 5000,
            argomenti=["--sorgente"],
        )
        self.assertEqual(esito, 0)
        self.assertIn("file: ", stdout)
        self.assertIn("relazione.md", stdout)
        parole = int(stdout.strip().splitlines()[-1].split("/")[0])
        self.assertEqual(parole, 6)

    def test_percorso_posizionale(self) -> None:
        esito, stdout, stderr = self._conteggio("due parole\n")
        self.assertEqual(esito, 0)
        self.assertEqual(stderr, "")
        self.assertEqual(stdout, "2/4000\n")

    def test_superamento_limite(self) -> None:
        esito, stdout, stderr = self._conteggio(
            "uno due tre\n",
            argomenti=[],
            config={"MAX_REPORT_WORDS": "1"},
        )
        self.assertEqual(esito, 1)
        self.assertTrue(stdout.strip().endswith("3/1"))
        self.assertIn("ERRORE", stderr)


if __name__ == "__main__":
    unittest.main()
