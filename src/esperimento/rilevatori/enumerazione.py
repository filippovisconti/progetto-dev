"""Componente di enumerazione: path numerici ripetuti e template nuovi.

Per ogni (finestra, IP) normalizza i path sostituendo i segmenti numerici con
`{n}` e calcola un punteggio grezzo deterministico: il massimo numero di path
distinti sullo stesso template più il numero di template mai visti in train.
La soglia operativa è calibrata solo su validazione dal framework di 03_hybrid;
nessun registro attacchi, `ip` è solo chiave di raggruppamento.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from src.esperimento.rilevatori.comuni import arrotonda_score, finestre_per_ip


def normalizza_path(path: str) -> str:
    """Sostituisce i segmenti numerici del path con il segnaposto `{n}`."""
    return "/".join(
        "{n}" if segmento.isdigit() else segmento for segmento in path.split("/")
    )


def impara_template(train: list[dict[str, Any]]) -> set[str]:
    """Template di path normali appresi SOLO da train."""
    return {normalizza_path(str(evento.get("path", ""))) for evento in train}


def punteggi_finestra(
    events: list[dict[str, Any]],
    template_train: set[str],
    config: dict[str, str],
) -> dict[tuple[datetime, str], dict[str, Any]]:
    """Punteggio grezzo di enumerazione per ciascuna (finestra, IP) attiva."""
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    risultati: dict[tuple[datetime, str], dict[str, Any]] = {}
    for fine, ip, eventi_finestra in finestre_per_ip(events, finestra_sec):
        per_template: dict[str, set[str]] = {}
        for evento in eventi_finestra:
            path = str(evento.get("path", ""))
            template = normalizza_path(path)
            per_template.setdefault(template, set()).add(path)
        if not per_template:
            continue
        # A parità di valori distinti vince il template lessicografico minore.
        template, valori = min(
            per_template.items(), key=lambda voce: (-len(voce[1]), voce[0])
        )
        sconosciuti = sum(
            1 for nome in per_template if nome not in template_train
        )
        punteggio = float(len(valori) + sconosciuti)
        risultati[(fine, ip)] = {
            "punteggio": arrotonda_score(punteggio, config),
            "template_piu_enumerato": template,
            "valori_distinti_template": len(valori),
            "template_sconosciuti": sconosciuti,
            "path_esempio": min(valori),
        }
    return risultati
