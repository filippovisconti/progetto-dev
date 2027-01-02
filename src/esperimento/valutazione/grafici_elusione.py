"""Grafici radar vettoriali dell'esperimento di elusione."""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from src.esperimento.formattazione import formatta_metrica

from .grafici import STILE_GRAFICI

NOME_FILE_RADAR_RECALL = "elusione_recall.pdf"
NOME_FILE_RADAR_FALSI = "elusione_falsi_incidenti.pdf"

SCENARI = ("originale", "rotazione_ip", "diluizione_temporale")
ETICHETTE_SCENARIO = {
    "originale": "originale",
    "rotazione_ip": "rotazione IP",
    "diluizione_temporale": "diluizione temporale",
}
COLORI_SCENARIO = {
    "originale": "#374151",
    "rotazione_ip": "#2F6F9F",
    "diluizione_temporale": "#E07A3F",
}
MARCATORI_SCENARIO = {
    "originale": "o",
    "rotazione_ip": "s",
    "diluizione_temporale": "^",
}


def _etichetta_identificativo(rilevatore: str, componente: str) -> str:
    numero = rilevatore.split("_", 1)[0]
    return numero if componente in ("-", "") else f"{numero} {componente}"


def _assi_radar(
    figura: Any,
    metriche: dict[tuple[str, str, str], dict[str, Any]],
    identificativi: list[tuple[str, str]],
    campo: str,
    titolo: str,
    normalizza: bool,
    mostre_valori_originali: bool,
) -> Any:
    import matplotlib.pyplot as plt

    assi = figura.add_subplot(1, 1, 1, projection="polar")
    etichette = [_etichetta_identificativo(nome, comp) for nome, comp in identificativi]
    angoli = [2.0 * math.pi * indice / len(identificativi) for indice in range(len(identificativi))]
    assi.set_theta_offset(math.pi / 2.0)
    assi.set_theta_direction(-1)
    assi.set_xticks(angoli)
    assi.set_xticklabels(etichette, fontsize=7.5)
    assi.grid(True, color="#D1D5DB", linewidth=0.6)
    assi.spines["polar"].set_color("#D1D5DB")

    valori = {
        scenario: [
            float(metriche[(scenario, nome, comp)][campo])
            for nome, comp in identificativi
        ]
        for scenario in SCENARI
    }
    if normalizza:
        massimi = [
            max(valori[scenario][indice] for scenario in SCENARI)
            for indice in range(len(identificativi))
        ]
        valori_plot = {
            scenario: [
                (valore / massimi[indice] if massimi[indice] > 0 else 0.0)
                for indice, valore in enumerate(valori[scenario])
            ]
            for scenario in SCENARI
        }
        assi.set_ylim(0.0, 1.0)
        assi.set_yticks([0.25, 0.5, 0.75, 1.0])
        assi.set_yticklabels(["25%", "50%", "75%", "100%"], fontsize=7, color="#6B7280")
        if mostre_valori_originali:
            etichette_con_valori = []
            for indice, etichetta in enumerate(etichette):
                base = float(metriche[("originale", *identificativi[indice])][campo])
                etichette_con_valori.append(f"{etichetta}\n({formatta_metrica(base)})")
            assi.set_xticklabels(etichette_con_valori, fontsize=7.2)
    else:
        valori_plot = valori
        assi.set_ylim(0.0, 1.0)
        assi.set_yticks([0.25, 0.5, 0.75, 1.0])
        assi.set_yticklabels(["25%", "50%", "75%", "100%"], fontsize=7, color="#6B7280")

    for scenario in SCENARI:
        punti = valori_plot[scenario] + [valori_plot[scenario][0]]
        angoli_chiusi = angoli + [angoli[0]]
        assi.plot(
            angoli_chiusi,
            punti,
            color=COLORI_SCENARIO[scenario],
            linewidth=1.6,
            marker=MARCATORI_SCENARIO[scenario],
            markersize=4,
            label=ETICHETTE_SCENARIO[scenario],
            zorder=3,
        )
        assi.fill(
            angoli_chiusi,
            punti,
            color=COLORI_SCENARIO[scenario],
            alpha=0.08,
            zorder=1,
        )
    assi.set_title(titolo, pad=17, fontsize=10, fontweight="bold", color="#111827")
    return assi


def disegna_radar_elusione(
    righe: list[dict[str, Any]], cartella: Path
) -> tuple[Path, Path]:
    """Scrive i due PDF radar di elusione (recall e falsi incidenti/ora)."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    cartella.mkdir(parents=True, exist_ok=True)
    metriche = {
        (
            str(riga["scenario"]),
            str(riga["rilevatore"]),
            str(riga["componente"]),
        ): riga["metriche"]
        for riga in righe
    }
    identificativi = list(
        dict.fromkeys(
            (str(riga["rilevatore"]), str(riga["componente"])) for riga in righe
        )
    )
    if not identificativi:
        raise ValueError("elusione: nessuna riga per i radar")

    percorsi: list[Path] = []
    for nome_file, campo, titolo, normalizza, mostra_valori in (
        (
            NOME_FILE_RADAR_RECALL,
            "recall_episodio",
            "Recall per rilevatore e componente",
            False,
            False,
        ),
        (
            NOME_FILE_RADAR_FALSI,
            "falsi_incidenti_ora",
            "Falsi incidenti/ora per rilevatore e componente",
            True,
            True,
        ),
    ):
        with plt.rc_context(STILE_GRAFICI):
            figura = plt.figure(figsize=(6.8, 6.0), layout="constrained")
            _assi_radar(
                figura,
                metriche,
                identificativi,
                campo,
                titolo,
                normalizza,
                mostra_valori,
            )
            legenda = figura.legend(
                loc="outside lower center",
                ncol=3,
                prop={"size": 8},
            )
            _ = legenda
            percorso = cartella / nome_file
            figura.savefig(percorso, metadata={"Title": titolo})
            plt.close(figura)
            percorsi.append(percorso)
    return percorsi[0], percorsi[1]
