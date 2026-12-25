#!/usr/bin/env python3
"""Controlli della compilazione dei marcatori di `docs/relazione.md`."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.admin.compila_relazione import compila


class CompilaRelazioneTest(unittest.TestCase):
    def _prepara(self, sorgente: str) -> tuple[tempfile.TemporaryDirectory[str], Path, Path]:
        cartella = tempfile.TemporaryDirectory()
        self.addCleanup(cartella.cleanup)
        root = Path(cartella.name)
        (root / "docs").mkdir()
        (root / "results").mkdir()
        (root / "results" / "tabella.md").write_text("## Tabella\n\n| a | b |\n", encoding="utf-8")
        sorgente_path = root / "docs" / "relazione.md"
        sorgente_path.write_text(sorgente, encoding="utf-8")
        return cartella, root, sorgente_path

    def test_tabella_semplice_sostituita_senza_wrapper(self) -> None:
        _, root, sorgente = self._prepara("Prima\n\n<!-- TABELLA: results/tabella.md -->\n")
        destinazione = root / "results" / "relazione_compilata.md"
        self.assertEqual(compila(sorgente, destinazione, root=root), 1)
        testo = destinazione.read_text(encoding="utf-8")
        self.assertIn("## Tabella\n\n| a | b |\n", testo)
        self.assertNotIn("TABELLA", testo)
        self.assertNotIn("landscape", testo)

    def test_tabella_orizzontale_avvolta_in_landscape(self) -> None:
        _, root, sorgente = self._prepara(
            "Prima\n\n<!-- TABELLA_ORIZZONTALE: results/tabella.md -->\n\nDopo\n"
        )
        destinazione = root / "results" / "relazione_compilata.md"
        self.assertEqual(compila(sorgente, destinazione, root=root), 1)
        atteso = (
            "Prima\n\n"
            "```{=latex}\n"
            "\\clearpage\n"
            "\\begin{landscape}\n"
            "\\begingroup\\scriptsize\\setlength{\\tabcolsep}{4pt}\n"
            "```\n\n"
            "## Tabella\n\n| a | b |\n\n"
            "```{=latex}\n"
            "\\endgroup\n"
            "\\end{landscape}\n"
            "\\clearpage\n"
            "```\n\n"
            "Dopo\n"
        )
        self.assertEqual(destinazione.read_text(encoding="utf-8"), atteso)
        self.assertEqual(atteso.count("```{=latex}"), 2)

    def test_entrambi_i_marcatori_e_file_mancante(self) -> None:
        _, root, sorgente = self._prepara(
            "<!-- TABELLA: results/tabella.md -->\n"
            "<!-- TABELLA_ORIZZONTALE: results/tabella.md -->\n"
        )
        destinazione = root / "results" / "relazione_compilata.md"
        self.assertEqual(compila(sorgente, destinazione, root=root), 2)
        mancante = root / "manca.md"
        mancante.write_text("<!-- TABELLA_ORIZZONTALE: results/assente.md -->\n", encoding="utf-8")
        with self.assertRaises(FileNotFoundError):
            compila(mancante, destinazione, root=root)


if __name__ == "__main__":
    unittest.main()
