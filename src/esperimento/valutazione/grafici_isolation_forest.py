"""Visualizzazione diagnostica di 04_isolation_forest sul test."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from src.esperimento.rilevatori.comuni import finestre_per_ip
from src.esperimento.rilevatori.rilevatore_04_isolation_forest import (
    FEATURE_ISOLATION,
    vettore_finestra,
)

from .caricamento import ContestoRun, _richieste_per_episodio
from .dati import tipo_episodio
from .grafici import STILE_GRAFICI
from .incidenti import _allarme_copre_episodio, _allarme_e_attacco

NOME_FILE_ISOLATION = "isolation_forest_analisi.pdf"
COLORE_NORMALI = "#2F6F9F"
COLORE_ATTACCO = "#E07A3F"
COLORE_SOGLIA = "#B91C1C"
ETICHETTE_FEATURE = (
    "richieste",
    "quota 4xx",
    "quota 5xx",
    "lunghezza\nparametri",
    "caratteri\nspeciali",
    "entropia\npath",
    "path\ndistinti",
)
COLORI_GRUPPI = (
    "#2F6F9F",
    "#E07A3F",
    "#7E57C2",
    "#16A34A",
    "#DC2626",
    "#64748B",
)


def _famiglia_allarme(
    allarme: Any, contesto: ContestoRun, richieste_per_ep: Any
) -> str | None:
    for episodio in contesto.episodi:
        if _allarme_copre_episodio(
            allarme,
            episodio,
            richieste_per_ep.get(str(episodio["id_episodio"])),
        ):
            if tipo_episodio(episodio) == "matrice":
                return str(episodio.get("famiglia") or "altri attacchi")
            return "altri attacchi"
    return None


def disegna_analisi_isolation_forest(
    risultati: dict[str, Any],
    train: list[dict[str, Any]],
    contesti_test: list[ContestoRun],
    config: dict[str, str],
    cartella: Path,
) -> Path:
    """Disegna punteggi di anomalia e profili multidimensionali delle finestre."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    from sklearn.preprocessing import StandardScaler

    rilevatore = risultati["rilevatori"]["04_isolation_forest"]
    punto = rilevatore["punto_operativo"]
    soglia = float(punto["soglia"])
    candidati_per_contesto = rilevatore["candidati_test"]
    finestra_sec = int(config["WINDOW_SIZE_SEC"])

    punteggi_normali: list[float] = []
    punteggi_attacco: list[float] = []
    features_per_gruppo: dict[str, list[list[float]]] = {"finestre normali": []}
    for contesto, candidati in zip(contesti_test, candidati_per_contesto):
        richieste_per_ep = _richieste_per_episodio(contesto.richieste)
        for allarme in candidati:
            vettore = [float(allarme.features[nome]) for nome in FEATURE_ISOLATION]
            famiglia = _famiglia_allarme(allarme, contesto, richieste_per_ep)
            if famiglia is None:
                punteggi_normali.append(float(allarme.score))
                features_per_gruppo["finestre normali"].append(vettore)
            else:
                punteggi_attacco.append(float(allarme.score))
                features_per_gruppo.setdefault(famiglia, []).append(vettore)

    gruppi_train = finestre_per_ip(train, finestra_sec)
    features_train = np.asarray(
        [vettore_finestra(eventi) for _fine, _ip, eventi in gruppi_train],
        dtype=float,
    )
    scaler = StandardScaler().fit(features_train)

    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / NOME_FILE_ISOLATION
    with plt.rc_context(STILE_GRAFICI):
        figura, assi = plt.subplots(1, 2, figsize=(11.5, 4.4), layout="constrained")
        figura.get_layout_engine().set(rect=(0.02, 0.03, 0.96, 0.90))

        assi[0].hist(
            punteggi_normali,
            bins=40,
            density=True,
            color=COLORE_NORMALI,
            alpha=0.50,
            label=f"finestre normali (n={len(punteggi_normali)})",
        )
        assi[0].hist(
            punteggi_attacco,
            bins=40,
            density=True,
            color=COLORE_ATTACCO,
            alpha=0.62,
            label=f"finestre con attacco (n={len(punteggi_attacco)})",
        )
        assi[0].axvline(
            soglia,
            color=COLORE_SOGLIA,
            linestyle="--",
            linewidth=1.4,
            label=f"soglia={soglia:.2f}",
        )
        assi[0].set_title(
            "Distribuzione dei punteggi di anomalia",
            loc="left",
            fontweight="bold",
            fontsize=10,
            pad=8,
        )
        assi[0].set_xlabel("Punteggio di anomalia (-score_samples)")
        assi[0].set_ylabel("Densità")
        assi[0].legend(fontsize=8)
        assi[0].grid(True, axis="y")

        posizioni = np.arange(len(FEATURE_ISOLATION))
        for indice, (gruppo, righe) in enumerate(features_per_gruppo.items()):
            if not righe:
                continue
            matrice = scaler.transform(np.asarray(righe, dtype=float))
            matrice = np.clip(matrice, -3.0, 3.0)
            colore = COLORI_GRUPPI[indice % len(COLORI_GRUPPI)]
            mediana = np.median(matrice, axis=0)
            assi[1].plot(
                posizioni,
                mediana,
                color=colore,
                marker="o",
                markersize=4.5,
                linewidth=2.0,
                label=f"{gruppo} (n={len(righe)})",
                zorder=3,
            )
            if gruppo == "finestre normali":
                q25 = np.percentile(matrice, 25, axis=0)
                q75 = np.percentile(matrice, 75, axis=0)
                assi[1].fill_between(
                    posizioni,
                    q25,
                    q75,
                    color=colore,
                    alpha=0.16,
                    zorder=1,
                )
        assi[1].axhline(0.0, color="#9CA3AF", linewidth=0.9, linestyle=":")
        assi[1].set_xticks(posizioni)
        assi[1].set_xticklabels(ETICHETTE_FEATURE, fontsize=7.8)
        assi[1].set_ylim(-3.2, 3.3)
        assi[1].set_ylabel("Valore standardizzato (z-score su train)")
        assi[1].set_title(
            "Profili mediani delle sette caratteristiche",
            loc="left",
            fontweight="bold",
            fontsize=10,
            pad=8,
        )
        assi[1].legend(fontsize=7.5, loc="best")
        assi[1].grid(True, axis="y")

        figura.suptitle(
            "04_isolation_forest: punteggi e caratteristiche delle finestre del test",
            fontsize=11,
            fontweight="bold",
            color="#111827",
        )
        figura.savefig(
            percorso,
            metadata={"Title": "04_isolation_forest: analisi sul test"},
        )
        plt.close(figura)
    return percorso
