"""Grafici vettoriali delle prestazioni della valutazione."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .caricamento import _base
from .dati import ORDINE_DIFFICOLTA, RILEVATORI_MATRICE

NOME_FILE_RECALL = "confronto_recall.pdf"
NOME_FILE_FALSI = "confronto_falsi_incidenti.pdf"
NOME_FILE_MANCATI = "confronto_mancati.pdf"
NOME_FILE_RITARDO = "confronto_ritardo.pdf"
NOME_FILE_FAMIGLIE = "confronto_famiglie.pdf"
NOME_OPACO = "04_isolation_forest"
TRATTEGGIO_OPACO = "///"
COLORI = {
    "01_base": "#8C8C8C",
    "02_char_distribution": "#2F6F9F",
    "03_hybrid": "#E07A3F",
    NOME_OPACO: "#7E57C2",
}
STILE_GRAFICI = {
    "font.family": "DejaVu Sans",
    "font.size": 9,
    "axes.titlesize": 10,
    "axes.labelsize": 9,
    "axes.axisbelow": True,
    "axes.facecolor": "#FFFFFF",
    "figure.facecolor": "#FFFFFF",
    "axes.edgecolor": "#D1D5DB",
    "axes.linewidth": 0.8,
    "axes.labelcolor": "#4B5563",
    "xtick.color": "#4B5563",
    "ytick.color": "#4B5563",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "grid.color": "#E5E7EB",
    "grid.linewidth": 0.7,
    "grid.linestyle": "-",
    "legend.frameon": False,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
}


def _serie_metriche(
    risultati: dict[str, Any]
) -> tuple[dict[str, Any], list[str]]:
    """Metriche dei quattro rilevatori della matrice in ordine fisso."""
    metriche = dict(risultati["metriche_test"])
    nomi = [nome for nome, _modulo, _ in RILEVATORI_MATRICE]
    for nome in nomi:
        if nome not in metriche:
            raise KeyError(f"grafici: metriche mancanti per {nome}")
    return metriche, nomi


def _percentuale(valore: float) -> str:
    return f"{valore * 100:.0f}%"


def _tasso(valore: float) -> str:
    return f"{valore:.2f}".replace(".", ",") + "/h"


def _secondi(valore: float) -> str:
    return f"{valore:.2f}".replace(".", ",") + " s"


def _errori_asimmetrici(
    valore: float,
    inf: float | None,
    sup: float | None,
    limite_sup: float | None = None,
) -> tuple[float, float] | None:
    """Barra d'errore (sotto, sopra) da un IC; estremi ritagliati in [0, limite_sup]."""
    if inf is None or sup is None:
        return None
    massimo = float("inf") if limite_sup is None else limite_sup
    inf_ic = min(max(0.0, float(inf)), massimo)
    sup_ic = min(max(0.0, float(sup)), massimo)
    return max(0.0, valore - inf_ic), max(0.0, sup_ic - valore)


def _figura_e_assi(plt: Any, altezza: float) -> tuple[Any, Any]:
    figura, assi = plt.subplots(figsize=(7.2, altezza), layout="constrained")
    figura.get_layout_engine().set(rect=(0.02, 0.01, 0.96, 0.98))
    return figura, assi


def _maniglie_rilevatori(Patch: Any, nomi: list[str]) -> list[Any]:
    return [
        Patch(
            facecolor=COLORI[nome],
            edgecolor="white",
            hatch=TRATTEGGIO_OPACO if nome == NOME_OPACO else None,
            label=nome,
        )
        for nome in nomi
    ]


def disegna_confronto_recall(
    risultati: dict[str, Any],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Disegna il recall per difficoltà con intervalli di confidenza."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch

    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / NOME_FILE_RECALL
    metriche, nomi = _serie_metriche(risultati)
    with plt.rc_context(STILE_GRAFICI):
        figura, assi = _figura_e_assi(plt, 3.7)
        figura.legend(
            handles=_maniglie_rilevatori(Patch, nomi),
            loc="outside upper center",
            ncol=2,
            prop={"family": "monospace", "size": 8.5},
            handlelength=1.2,
            handletextpad=0.6,
            columnspacing=1.6,
        )
        larghezza = 0.82 / len(nomi)
        centro = (len(nomi) - 1) / 2.0
        for indice, nome in enumerate(nomi):
            ascisse = [
                posizione + (indice - centro) * larghezza
                for posizione in range(len(ORDINE_DIFFICOLTA))
            ]
            valori = [
                float(metriche[nome]["recall_tier"].get(tier, 0.0))
                for tier in ORDINE_DIFFICOLTA
            ]
            ic_tier = metriche[nome].get("recall_tier_ic") or {}
            errori = []
            for tier, valore in zip(ORDINE_DIFFICOLTA, valori):
                ic = ic_tier.get(tier) or {}
                errori.append(
                    _errori_asimmetrici(valore, ic.get("inf"), ic.get("sup"), 1.0)
                )
            assi.bar(
                ascisse,
                valori,
                width=larghezza,
                color=COLORI[nome],
                edgecolor="white",
                linewidth=1.2,
                hatch=TRATTEGGIO_OPACO if nome == NOME_OPACO else None,
                zorder=2,
            )
            validi = [
                (x, valore, errore)
                for x, valore, errore in zip(ascisse, valori, errori)
                if errore is not None
            ]
            if validi:
                assi.errorbar(
                    [x for x, _valore, _errore in validi],
                    [valore for _x, valore, _errore in validi],
                    yerr=[
                        [errore[0] for _x, _valore, errore in validi],
                        [errore[1] for _x, _valore, errore in validi],
                    ],
                    fmt="none",
                    ecolor="#111827",
                    elinewidth=1.0,
                    capsize=2.5,
                    capthick=1.0,
                    zorder=5,
                )
            for x, valore, errore in zip(ascisse, valori, errori):
                tetto = valore + (errore[1] if errore else 0.0)
                assi.annotate(
                    _percentuale(valore),
                    (x, tetto),
                    xytext=(0, 3),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    fontsize=8.2,
                    fontweight="bold",
                    color="#1F2937",
                    zorder=6,
                )
        assi.set_xticks(range(len(ORDINE_DIFFICOLTA)))
        assi.set_xticklabels(
            [tier.capitalize() for tier in ORDINE_DIFFICOLTA], fontsize=8.5
        )
        assi.set_ylim(0.0, 1.18)
        assi.set_yticks([0.0, 0.25, 0.5, 0.75, 1.0])
        assi.set_yticklabels(["0%", "25%", "50%", "75%", "100%"], fontsize=8)
        assi.set_ylabel("Recall per episodio")
        assi.set_xlabel(
            "Più alto è meglio",
            fontsize=8,
            style="italic",
            color="#6B7280",
            labelpad=6,
        )
        assi.set_title(
            "Recall per difficoltà con le soglie adottate",
            loc="left",
            fontweight="bold",
            fontsize=10,
            color="#111827",
            pad=8,
        )
        assi.grid(True, axis="y")
        assi.tick_params(axis="both", length=0, pad=4)
        figura.savefig(
            percorso,
            metadata={"Title": "Recall per difficoltà con le soglie adottate"},
        )
        plt.close(figura)
    return percorso


def disegna_confronto_falsi_incidenti(
    risultati: dict[str, Any],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Disegna i falsi incidenti/ora con intervalli di confidenza."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import FixedLocator, NullLocator

    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / NOME_FILE_FALSI
    metriche, nomi = _serie_metriche(risultati)
    with plt.rc_context(STILE_GRAFICI):
        figura, assi = _figura_e_assi(plt, 3.4)
        valori = [float(metriche[nome]["falsi_incidenti_ora"]) for nome in nomi]
        errori = [
            _errori_asimmetrici(
                float(metriche[nome]["falsi_incidenti_ora"]),
                metriche[nome].get("falsi_incidenti_ora_ic_inf"),
                metriche[nome].get("falsi_incidenti_ora_ic_sup"),
            )
            for nome in nomi
        ]
        massimo = max(
            valori
            + [
                valore + (errore[1] if errore else 0.0)
                for valore, errore in zip(valori, errori)
            ]
            + [1.0]
        )
        for posizione, (nome, valore, errore) in enumerate(zip(nomi, valori, errori)):
            colore = COLORI[nome]
            opaco = nome == NOME_OPACO
            if posizione % 2 == 0:
                assi.axhspan(
                    posizione - 0.5,
                    posizione + 0.5,
                    color="#F8FAFC",
                    zorder=0,
                )
            assi.hlines(
                posizione,
                0.0,
                valore,
                color=colore,
                linewidth=2.6,
                linestyles="dashed" if opaco else "solid",
                zorder=2,
            )
            assi.plot(
                valore,
                posizione,
                marker="D" if opaco else "o",
                markersize=7.2 if opaco else 8.0,
                markerfacecolor=colore,
                markeredgecolor="white",
                markeredgewidth=1.4,
                linestyle="none",
                zorder=3,
                clip_on=False,
            )
            if errore is not None:
                assi.errorbar(
                    valore,
                    posizione,
                    xerr=[[errore[0]], [errore[1]]],
                    fmt="none",
                    ecolor="#111827",
                    elinewidth=1.0,
                    capsize=2.5,
                    capthick=1.0,
                    zorder=5,
                )
            assi.text(
                1.03,
                posizione,
                _tasso(valore),
                transform=assi.get_yaxis_transform(),
                ha="left",
                va="center",
                fontsize=8.2,
                fontweight="bold",
                color="#111827",
                clip_on=False,
            )
        assi.set_yticks(list(range(len(nomi))))
        assi.set_yticklabels(nomi, fontfamily="monospace", fontsize=8)
        assi.set_xscale("symlog", linthresh=1.0, linscale=0.8)
        assi.xaxis.set_major_locator(FixedLocator([0, 1, 10, 100]))
        assi.xaxis.set_minor_locator(NullLocator())
        assi.set_xticklabels(["0", "1", "10", "100"], fontsize=8)
        assi.set_xlim(0.0, massimo * 1.12)
        assi.set_ylim(-0.6, len(nomi) - 0.4)
        assi.invert_yaxis()
        assi.set_xlabel(
            "Più basso è meglio · scala symlog",
            fontsize=8,
            style="italic",
            color="#6B7280",
            labelpad=6,
        )
        assi.set_title(
            "Falsi incidenti/ora",
            loc="left",
            fontweight="bold",
            fontsize=10,
            color="#111827",
            pad=8,
        )
        assi.grid(True, axis="x")
        assi.tick_params(axis="both", length=0, pad=4)
        figura.savefig(percorso, metadata={"Title": "Falsi incidenti/ora"})
        plt.close(figura)
    return percorso


def disegna_confronto_mancati(
    risultati: dict[str, Any],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Disegna i mancati rilevamenti per difficoltà."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch

    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / NOME_FILE_MANCATI
    metriche, nomi = _serie_metriche(risultati)
    with plt.rc_context(STILE_GRAFICI):
        figura, assi = _figura_e_assi(plt, 3.7)
        figura.legend(
            handles=_maniglie_rilevatori(Patch, nomi),
            loc="outside upper center",
            ncol=2,
            prop={"family": "monospace", "size": 8.5},
            handlelength=1.2,
            handletextpad=0.6,
            columnspacing=1.6,
        )
        larghezza = 0.82 / len(nomi)
        centro = (len(nomi) - 1) / 2.0
        valori_mancati = {
            nome: [
                float(metriche[nome].get("episodi_mancati_tier", {}).get(tier, 0))
                for tier in ORDINE_DIFFICOLTA
            ]
            for nome in nomi
        }
        errori_mancati: dict[str, list[tuple[float, float] | None]] = {}
        for nome in nomi:
            ic_tier = metriche[nome].get("recall_tier_ic") or {}
            totali_nome = metriche[nome].get("episodi_totali_tier") or {}
            errori = []
            for tier, valore in zip(ORDINE_DIFFICOLTA, valori_mancati[nome]):
                ic = ic_tier.get(tier) or {}
                totali = totali_nome.get(tier)
                if totali and ic.get("inf") is not None and ic.get("sup") is not None:
                    totale = float(totali)
                    errore = _errori_asimmetrici(
                        valore,
                        totale * (1.0 - float(ic["sup"])),
                        totale * (1.0 - float(ic["inf"])),
                        totale,
                    )
                else:
                    errore = None
                errori.append(errore)
            errori_mancati[nome] = errori
        massimo = max(
            [
                valore + (errore[1] if errore else 0.0)
                for nome in nomi
                for valore, errore in zip(
                    valori_mancati[nome], errori_mancati[nome]
                )
            ]
            + [1.0]
        )
        for indice, nome in enumerate(nomi):
            ascisse = [
                posizione + (indice - centro) * larghezza
                for posizione in range(len(ORDINE_DIFFICOLTA))
            ]
            valori_nome = valori_mancati[nome]
            errori_nome = errori_mancati[nome]
            assi.bar(
                ascisse,
                valori_nome,
                width=larghezza,
                color=COLORI[nome],
                edgecolor="white",
                linewidth=1.2,
                hatch=TRATTEGGIO_OPACO if nome == NOME_OPACO else None,
                zorder=2,
            )
            validi = [
                (x, valore, errore)
                for x, valore, errore in zip(ascisse, valori_nome, errori_nome)
                if errore is not None
            ]
            if validi:
                assi.errorbar(
                    [x for x, _valore, _errore in validi],
                    [valore for _x, valore, _errore in validi],
                    yerr=[
                        [errore[0] for _x, _valore, errore in validi],
                        [errore[1] for _x, _valore, errore in validi],
                    ],
                    fmt="none",
                    ecolor="#111827",
                    elinewidth=1.0,
                    capsize=2.5,
                    capthick=1.0,
                    zorder=5,
                )
            for x, valore, errore in zip(ascisse, valori_nome, errori_nome):
                tetto = valore + (errore[1] if errore else 0.0)
                assi.annotate(
                    f"{valore:.0f}",
                    (x, tetto),
                    xytext=(0, 3),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    fontsize=8.2,
                    fontweight="bold",
                    color="#1F2937",
                    zorder=6,
                )
        totali_tier = metriche[nomi[0]].get("episodi_totali_tier", {})
        assi.set_xticks(range(len(ORDINE_DIFFICOLTA)))
        assi.set_xticklabels(
            [
                f"{tier.capitalize()}\n(n={totali_tier.get(tier, 0)})"
                for tier in ORDINE_DIFFICOLTA
            ],
            fontsize=8.5,
        )
        assi.set_ylim(0.0, massimo * 1.22)
        assi.set_ylabel("Episodi mancati")
        assi.set_xlabel(
            "Più basso è meglio",
            fontsize=8,
            style="italic",
            color="#6B7280",
            labelpad=6,
        )
        assi.set_title(
            "Mancati rilevamenti per difficoltà",
            loc="left",
            fontweight="bold",
            fontsize=10,
            color="#111827",
            pad=8,
        )
        assi.grid(True, axis="y")
        assi.tick_params(axis="both", length=0, pad=4)
        figura.savefig(
            percorso, metadata={"Title": "Mancati rilevamenti per difficoltà"}
        )
        plt.close(figura)
    return percorso


def disegna_confronto_ritardo(
    risultati: dict[str, Any],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Disegna mediana, media e p95 del ritardo per rilevatore."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D

    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / NOME_FILE_RITARDO
    metriche, nomi = _serie_metriche(risultati)
    with plt.rc_context(STILE_GRAFICI):
        figura, assi = _figura_e_assi(plt, 3.2)
        massimo = 0.0
        for posizione, nome in enumerate(nomi):
            mediana = float(metriche[nome].get("ritardo_mediano", 0.0))
            media = float(metriche[nome].get("ritardo_medio", 0.0))
            p95 = float(metriche[nome].get("ritardo_p95", 0.0))
            rilevati = int(metriche[nome].get("episodi_rilevati", 0))
            colore = COLORI[nome]
            if rilevati <= 0:
                assi.text(
                    1.03,
                    posizione,
                    "nessun episodio rilevato",
                    transform=assi.get_yaxis_transform(),
                    ha="left",
                    va="center",
                    fontsize=8,
                    style="italic",
                    color="#6B7280",
                    clip_on=False,
                )
                continue
            massimo = max(massimo, media, mediana, p95)
            assi.hlines(
                posizione,
                min(mediana, p95),
                max(mediana, p95),
                color=colore,
                linewidth=3.0,
                alpha=0.55,
                zorder=2,
            )
            assi.plot(
                mediana,
                posizione,
                marker="o",
                markersize=7.5,
                markerfacecolor=colore,
                markeredgecolor="white",
                markeredgewidth=1.2,
                linestyle="none",
                zorder=4,
            )
            assi.plot(
                media,
                posizione,
                marker="D",
                markersize=6.0,
                markerfacecolor="white",
                markeredgecolor=colore,
                markeredgewidth=1.6,
                linestyle="none",
                zorder=5,
            )
            assi.plot(
                [p95, p95],
                [posizione - 0.16, posizione + 0.16],
                color=colore,
                linewidth=1.8,
                zorder=3,
            )
            assi.text(
                1.03,
                posizione,
                (
                    f"mediana {_secondi(mediana)} · media {_secondi(media)} · "
                    f"p95 {_secondi(p95)}"
                ),
                transform=assi.get_yaxis_transform(),
                ha="left",
                va="center",
                fontsize=7.8,
                color="#111827",
                clip_on=False,
            )
        assi.set_yticks(list(range(len(nomi))))
        assi.set_yticklabels(nomi, fontfamily="monospace", fontsize=8)
        assi.set_ylim(-0.6, len(nomi) - 0.4)
        assi.invert_yaxis()
        assi.set_xlim(0.0, max(massimo * 1.08, 1.0))
        assi.set_xlabel(
            "Secondi · più basso è meglio",
            fontsize=8,
            style="italic",
            color="#6B7280",
            labelpad=6,
        )
        assi.set_title(
            "Ritardo di rilevamento per episodio: mediana, media e p95",
            loc="left",
            fontweight="bold",
            fontsize=10,
            color="#111827",
            pad=8,
        )
        assi.grid(True, axis="x")
        assi.tick_params(axis="both", length=0, pad=4)
        figura.legend(
            handles=[
                Line2D([], [], marker="o", color="#6B7280", linestyle="none", label="mediana"),
                Line2D([], [], marker="D", markerfacecolor="white", markeredgecolor="#6B7280", linestyle="none", label="media"),
                Line2D([], [], color="#6B7280", linewidth=1.8, label="p95"),
            ],
            loc="outside lower center",
            ncol=3,
            prop={"size": 7.8},
        )
        figura.savefig(
            percorso,
            metadata={"Title": "Ritardo di rilevamento per episodio"},
        )
        plt.close(figura)
    return percorso


def disegna_confronto_famiglie(
    risultati: dict[str, Any],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Disegna il recall per famiglia di attacco dei quattro rilevatori."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch

    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / NOME_FILE_FAMIGLIE
    metriche, nomi = _serie_metriche(risultati)
    famiglie = sorted(
        {famiglia for nome in nomi for famiglia in metriche[nome]["recall_famiglia"]}
    )
    if not famiglie:
        raise ValueError("grafici: nessuna famiglia di attacco da disegnare")
    with plt.rc_context(STILE_GRAFICI):
        figura, assi = _figura_e_assi(plt, 3.7)
        larghezza = 0.8 / len(nomi)
        posizioni = list(range(len(famiglie)))
        for indice, nome in enumerate(nomi):
            valori = [
                float(metriche[nome]["recall_famiglia"].get(famiglia, 0.0))
                for famiglia in famiglie
            ]
            spostamento = (indice - (len(nomi) - 1) / 2.0) * larghezza
            barre = assi.bar(
                [posizione + spostamento for posizione in posizioni],
                valori,
                width=larghezza,
                color=COLORI[nome],
                edgecolor="#FFFFFF",
                linewidth=0.7,
                hatch=TRATTEGGIO_OPACO if nome == NOME_OPACO else None,
                label=nome,
                zorder=3,
            )
            for barra, valore in zip(barre, valori):
                assi.text(
                    barra.get_x() + barra.get_width() / 2.0,
                    valore + 0.025,
                    _percentuale(valore),
                    ha="center",
                    va="bottom",
                    fontsize=7.2,
                    color="#374151",
                )
        assi.set_xticks(posizioni)
        assi.set_xticklabels(famiglie)
        assi.set_ylim(0.0, 1.16)
        assi.set_yticks([0.0, 0.25, 0.5, 0.75, 1.0])
        assi.set_yticklabels(["0%", "25%", "50%", "75%", "100%"])
        assi.set_ylabel("Recall per episodio")
        assi.set_title(
            "Recall per famiglia di attacco",
            loc="left",
            fontweight="bold",
            fontsize=10,
            color="#111827",
            pad=8,
        )
        assi.grid(True, axis="y")
        assi.tick_params(axis="both", length=0, pad=4)
        figura.legend(
            handles=_maniglie_rilevatori(Patch, nomi),
            loc="outside upper center",
            ncol=2,
            prop={"family": "monospace", "size": 8},
        )
        figura.savefig(percorso, metadata={"Title": "Recall per famiglia di attacco"})
        plt.close(figura)
    return percorso
