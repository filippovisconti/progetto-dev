"""Valutazione separata del riferimento `04_isolation_forest`.

È un riferimento di confronto: non entra in `RILEVATORI_MATRICE`, nei criteri né
nelle tabelle principali. Usa gli stessi train/val, la stessa calibrazione su
validazione e le stesse metriche, scrivendo un report dedicato
`results/baseline_04.md`.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from src.admin.formattazione import formatta_metrica
from src.esperimento.dataset import lista_run, load_config
from src.esperimento.rilevatori import rilevatore_04_isolation_forest as modulo
from src.esperimento.rilevatori.comuni import filtra_candidati

from .caricamento import _base, carica_contesto
from .dati import ORDINE_DIFFICOLTA, ROOT
from .esecuzione import (
    prepara_rilevatore,
    prepara_train_val,
    punteggi_test,
    soglie_punto,
)
from .metriche import aggrega_run, valuta_run
from .tabelle import (
    _cella_challenge_categoria,
    _cella_challenge_totale,
    _cella_episodi_con_ic,
    _cella_falsi_incidenti,
    _cella_recall,
    _cella_ritardi,
    _formatta_ic,
    _formatta_soglie,
    _livello_ic,
    _tabella_latex,
)

NOME_FILE = "baseline_04.md"
NOME_RILEVATORE = modulo.NOME_RILEVATORE


def valuta_baseline(cfg: dict[str, str], base: Path) -> dict[str, Any]:
    """Addestra/calibra 04 su train/val e valuta test e challenge come riferimento."""
    train_events, val_events, val_context = prepara_train_val(cfg, base)
    stato, punto = prepara_rilevatore(
        modulo, train_events, val_events, val_context, cfg
    )
    challenge_runs = (
        lista_run(cfg, "RUNS_CHALLENGE") if "RUNS_CHALLENGE" in cfg else []
    )
    metriche: dict[str, list[dict[str, Any]]] = {}
    for chiave, runs in (
        ("test", lista_run(cfg, "RUNS_TEST")),
        ("challenge", challenge_runs),
    ):
        righe = []
        for run in runs:
            contesto = carica_contesto(run, base, cfg)
            candidati = punteggi_test(
                modulo, stato, train_events, val_events, contesto.eventi, cfg
            )
            allarmi = filtra_candidati(candidati, soglie_punto(punto))
            righe.append(valuta_run(allarmi, contesto, cfg))
        metriche[chiave] = righe
    metriche_challenge = (
        aggrega_run(metriche["challenge"], cfg) if metriche["challenge"] else None
    )
    return {
        "punto": punto,
        "metriche_test": aggrega_run(metriche["test"], cfg),
        "metriche_challenge": metriche_challenge,
    }


def _tabella_difficolta(metriche: dict[str, Any]) -> list[str]:
    righe = [
        "| difficoltà | recall [IC] (mancati/totale) |",
        "| --- | --- |",
    ]
    for nome in ORDINE_DIFFICOLTA:
        ic = metriche["recall_tier_ic"].get(nome, {})
        totale = int(metriche["episodi_totali_tier"].get(nome, 0))
        mancati = int(metriche["episodi_mancati_tier"].get(nome, 0))
        righe.append(
            f"| {nome} | "
            f"{_cella_episodi_con_ic(float(metriche['recall_tier'].get(nome, 0.0)), ic, {'rilevati': totale - mancati, 'totali': totale})} |"
        )
    return righe


def scrivi_report_baseline(
    risultati: dict[str, Any], config: dict[str, str], base: Path
) -> Path:
    """Scrive il report separato del baseline con tabelle e sintesi dai numeri."""
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / NOME_FILE
    livello = _livello_ic(config)
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    punto = risultati["punto"]
    test = risultati["metriche_test"]
    challenge = risultati["metriche_challenge"]
    compatibile = float(test["falsi_incidenti_ora"]) <= budget

    tabella_rilevamento = _tabella_latex(
        [
            "rilevatore",
            "soglie adottate",
            "ore esposte",
            f"falsi incidenti/ora [IC {livello}]",
            "falsi incidenti/ora val",
            "compatibile con il budget",
            f"recall episodi (mancati/totale) [IC {livello}]",
            "ritardo (s) media/mediana/p95",
        ],
        [[
            "04",
            f"calibrato su validazione `soglia={_formatta_soglie(punto)}`",
            formatta_metrica(float(test["ore"])),
            _cella_falsi_incidenti(test),
            formatta_metrica(float(punto["falsi_incidenti_ora_val"])),
            "sì" if compatibile else "no",
            _cella_recall(test),
            _cella_ritardi(test),
        ]],
        "Riferimento 04_isolation_forest sul test.",
    )

    allarmi = int(test["allarmi"])
    falsi_allarmi = int(test["allarmi_falsi"])
    normali = int(test["richieste_normali"])
    righe_precisione = [[
        "04",
        (
            f"{formatta_metrica(float(test['precision_incidenti']))} "
            f"{_formatta_ic(test.get('precision_incidenti_ic_inf'), test.get('precision_incidenti_ic_sup'))} "
            f"({test['incidenti_veri']}/{test['incidenti']})"
        ),
        (
            f"{formatta_metrica(float(test['precision_allarmi']))} "
            f"({allarmi - falsi_allarmi}/{allarmi})"
        ),
        (
            f"{formatta_metrica(float(test['falsi_allarmi_per_1000_richieste_normali']))} "
            f"({falsi_allarmi}/{normali})"
        ),
        (
            f"{formatta_metrica(float(test['falsi_allarmi_ora']))} "
            f"{_formatta_ic(test.get('falsi_allarmi_ora_ic_inf'), test.get('falsi_allarmi_ora_ic_sup'))} "
            f"(n={falsi_allarmi})"
        ),
    ]]
    tabella_precisione = _tabella_latex(
        [
            "rilevatore",
            "precision incidenti",
            "precision allarmi",
            "falsi allarmi/1000 richieste normali",
            f"falsi allarmi/ora [IC {livello}]",
        ],
        righe_precisione,
        "Precisione e falsi allarmi del riferimento 04_isolation_forest sul test.",
    )

    sezione_challenge: list[str] = []
    testo_challenge = ""
    if challenge is not None:
        categorie = sorted(challenge["recall_categoria"])
        righe_challenge = [
            f"| categoria OWASP | {NOME_RILEVATORE} |",
            "| --- | --- |",
        ]
        for categoria in categorie:
            righe_challenge.append(
                f"| {categoria} | {_cella_challenge_categoria(challenge, categoria)} |"
            )
        righe_challenge.append(
            f"| *tutti* | {_cella_challenge_totale(challenge)} |"
        )
        coperte = [
            c for c in categorie if challenge["recall_categoria"].get(c, 0.0) > 0.0
        ]
        testo_challenge = (
            f"Sulle challenge recall "
            f"{formatta_metrica(float(challenge['recall_episodio']))} "
            f"({challenge['episodi_non_rilevati']}/{challenge['episodi_totali']} "
            f"mancati), categorie coperte: {', '.join(coperte) or 'nessuna'}. "
        )
        sezione_challenge = [
            "\n".join(righe_challenge),
            "",
            "Table: Recall del riferimento 04_isolation_forest per categoria OWASP.",
            "",
        ]

    esito_budget = "rispetta" if compatibile else "supera"
    testo = (
        f"Addestrato solo sul normale di train e calibrato su validazione come il "
        f"nucleo, {NOME_RILEVATORE} {esito_budget} il budget di falsi incidenti/ora "
        f"({formatta_metrica(budget)}): sul test {_cella_falsi_incidenti(test)}, "
        f"recall {formatta_metrica(float(test['recall_episodio']))} "
        f"({test['episodi_non_rilevati']}/{test['episodi_totali']} mancati), "
        f"ritardo medio {formatta_metrica(float(test['ritardo_medio']))} s. "
        f"{testo_challenge}Resta fuori dalle tabelle principali come riferimento "
        f"di confronto."
    )

    contenuto = "\n".join(
        [
            "## Riferimento 04_isolation_forest",
            "",
            (
                "Addestramento solo sul normale di `train`, senza registro attacchi e "
                "senza `ip`/`user_agent` come feature; stesse metriche di confronto."
            ),
            "",
            "\n".join(tabella_rilevamento),
            "",
            "\n".join(tabella_precisione),
            "",
            "\n".join(_tabella_difficolta(test)),
            "",
            "Table: Recall del riferimento 04_isolation_forest per difficoltà sui test.",
            "",
            *sezione_challenge,
            testo,
            "",
        ]
    )
    percorso.write_text(contenuto, encoding="utf-8")
    return percorso


def esegui_valutazione_baseline(
    config: dict[str, str] | None = None, root: Path | None = None
) -> dict[str, Any]:
    """Entrypoint: valuta il baseline e scrive `results/baseline_04.md`."""
    base = _base(root)
    cfg = config if config is not None else load_config(base / "config" / "config.env")
    risultati = valuta_baseline(cfg, base)
    percorso = scrivi_report_baseline(risultati, cfg, base)
    risultati["report"] = str(percorso)
    return risultati


__all__ = [
    "NOME_FILE",
    "NOME_RILEVATORE",
    "ROOT",
    "esegui_valutazione_baseline",
    "scrivi_report_baseline",
    "valuta_baseline",
]
