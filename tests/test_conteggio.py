#!/usr/bin/env python3
"""Controlli del conteggio parole della relazione (`src/admin/conteggio.py`)."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from src.admin import conteggio


class ConteggioRelazioneTest(unittest.TestCase):
    def _conteggio(self, testo: str) -> tuple[int, str]:
        cartella = tempfile.TemporaryDirectory()
        self.addCleanup(cartella.cleanup)
        percorso = Path(cartella.name) / "relazione.md"
        percorso.write_text(testo, encoding="utf-8")
        stdout = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["conteggio", str(percorso)]),
            redirect_stdout(stdout),
        ):
            esito = conteggio.main()
        return esito, stdout.getvalue()

    def test_appendice_a_esclusa_dal_conteggio(self) -> None:
        corpo = "# Corpo\n\nquattro parole nel corpo\n"
        esito_corpo, conteggio_corpo = self._conteggio(corpo)
        esito_appendice, conteggio_appendice = self._conteggio(
            corpo + "\n# Appendice A\n\n" + "parola " * 5000
        )
        self.assertEqual(esito_corpo, 0)
        self.assertEqual(esito_appendice, 0)
        self.assertGreater(int(conteggio_corpo.split("/")[0]), 0)
        self.assertEqual(conteggio_appendice, conteggio_corpo)


if __name__ == "__main__":
    unittest.main()
