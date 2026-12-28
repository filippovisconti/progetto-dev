"""Valutazione della run di conferma con modelli e soglie congelati (nessun ritaramento).

Riusa la stessa pipeline di `esecuzione.py`: train/val caricano solo il normale,
la calibrazione avviene su `val`, e la run di conferma (`RUNS_CONFERMA`) viene
usata solo come test. Aggiunge il confronto cumulativo con le run di test e il
recall specifico sugli episodi `gobuster` (famiglia tenuta fuori dalla matrice).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from src.admin.formattazione import formatta_metrica
from src.esperimento.dataset import lista_run, load_manifest, parse_utc

from .caricamento import _base, _config, carica_contesto
from .dati import RILEVATORI_MATRICE, ContestoRun
from .esecuzione import (
    allarmi_per_contesti,
    prepara_rilevatore,
    prepara_train_val,
)
from .metriche import _riepilogo_episodi, aggrega_run, valuta_run
from .tabelle import (
    _cella_episodi_con_ic,
    _cella_falsi_incidenti,
    _cella_recall,
    _cella_ritardi,
    _formatta_ic,
    _formatta_soglie,
    _livello_ic,
    _tabella_latex,
)

STRUMENTO_GOBUSTER = "gobuster"
# Margine per lo sfasamento tra fine prevista e chiusura dello script; oltre
# questa tolleranza la run è considerata interrotta prima della durata piena.
TOLLERANZA_FINE_RUN_SEC = 30.0


def _verifica_manifest_conferma(run: str, manifest: dict[str, Any]) -> None:
    """Rifiuta manifest incompleti o run chiuse prima della fine pianificata."""
    campi = ("profile", "start_run_utc", "planned_end_utc", "end_run_utc")
    mancanti = [
        campo for campo in campi if not str(manifest.get(campo, "")).strip()
    ]
    if mancanti:
        if "end_run_utc" in mancanti:
            raise ValueError(
                f"generalizzazione: run `{run}` incompleta (manifest senza "
                "end_run_utc): attendere la fine della run"
            )
        raise ValueError(
            f"generalizzazione: manifest della run `{run}` incompleto, "
            f"campi mancanti: {', '.join(mancanti)}"
        )
    try:
        inizio = parse_utc(manifest["start_run_utc"])
        fine_pianificata = parse_utc(manifest["planned_end_utc"])
        fine = parse_utc(manifest["end_run_utc"])
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"generalizzazione: manifest della run `{run}` con timestamp non valido: {exc}"
        ) from exc
    if fine_pianificata <= inizio:
        raise ValueError(
            f"generalizzazione: manifest della run `{run}` con finestra pianificata non positiva"
        )
    if fine < inizio:
        raise ValueError(
            f"generalizzazione: manifest della run `{run}` con end_run_utc precedente a start_run_utc"
        )
    scarto = (fine - fine_pianificata).total_seconds()
    if scarto < -TOLLERANZA_FINE_RUN_SEC:
        raise ValueError(
            f"generalizzazione: run `{run}` incompleta o interrotta "
            f"({-scarto:.0f}s prima della fine pianificata, oltre la tolleranza "
            f"di {TOLLERANZA_FINE_RUN_SEC:.0f}s)"
        )


def carica_contesto_conferma(
    run: str, base: Path, config: dict[str, str]
) -> ContestoRun:
    """Carica la run di conferma fallendo con messaggi chiari se incompleta."""
    try:
        manifest = load_manifest(run, base, config)
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"generalizzazione: manifest della run `{run}` mancante o non ancora scritto: {exc}"
        ) from exc
    _verifica_manifest_conferma(run, manifest)
    try:
        return carica_contesto(run, base, config, con_attacchi=True)
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"generalizzazione: log o registro della run `{run}` mancante "
            f"o non ancora scritto: {exc}"
        ) from exc


def _riepilogo_gobuster(
    riga_run: dict[str, Any], contesto: ContestoRun, config: dict[str, str]
) -> dict[str, Any]:
    """Recall e ritardi sui soli episodi il cui strumento e' `gobuster`."""
    ids = {
        str(episodio["id_episodio"])
        for episodio in contesto.episodi
        if str(episodio.get("strumento", "")) == STRUMENTO_GOBUSTER
    }
    episodi = [
        episodio
        for episodio in riga_run["episodi_valutati"]
        if str(episodio["id_episodio"]) in ids
    ]
    return _riepilogo_episodi(episodi, float(config["BOOTSTRAP_ALPHA"]))


def valuta_generalizzazione(
    config: dict[str, str] | None = None, root: Path | None = None
) -> dict[str, Any]:
    """Valuta la run di conferma senza ritarare nulla; restituisce i numeri."""
    base = _base(root)
    cfg = _config(config, base)
    runs = lista_run(cfg, "RUNS_CONFERMA")
    if len(runs) != 1:
        raise ValueError(
            f"generalizzazione: RUNS_CONFERMA deve elencare una sola run, trovate {runs}"
        )
    run = runs[0]
    contesto_lunga = carica_contesto_conferma(run, base, cfg)
    test_runs = lista_run(cfg, "RUNS_TEST")
    test_contexts = [carica_contesto(nome, base, cfg) for nome in test_runs]
    train_events, val_events, val_context = prepara_train_val(cfg, base)

    rilevatori: dict[str, Any] = {}
    for nome, _nome_modulo, modulo in RILEVATORI_MATRICE:
        stato, punto = prepara_rilevatore(
            modulo, train_events, val_events, val_context, cfg
        )
        _, allarmi_lunga_lista = allarmi_per_contesti(
            modulo,
            stato,
            punto,
            train_events,
            val_events,
            [contesto_lunga],
            cfg,
        )
        allarmi_lunga = allarmi_lunga_lista[0]
        riga_lunga = valuta_run(allarmi_lunga, contesto_lunga, cfg)
        _, allarmi_test = allarmi_per_contesti(
            modulo,
            stato,
            punto,
            train_events,
            val_events,
            test_contexts,
            cfg,
        )
        righe_cumulative = [riga_lunga]
        for allarmi, contesto in zip(allarmi_test, test_contexts):
            righe_cumulative.append(valuta_run(allarmi, contesto, cfg))
        rilevatori[nome] = {
            "punto": punto,
            "metriche": aggrega_run([riga_lunga], cfg),
            "gobuster": _riepilogo_gobuster(riga_lunga, contesto_lunga, cfg),
            "metriche_cumulative": aggrega_run(righe_cumulative, cfg),
        }
    return {
        "run": run,
        "run_test": list(test_runs),
        "esposizione_ore": contesto_lunga.ore,
        "rilevatori": rilevatori,
    }


def _cella_gobuster(riepilogo: dict[str, Any]) -> str:
    """Recall gobuster con IC esatto e rilevati/totali."""
    ic = {
        "inf": riepilogo.get("recall_episodio_ic_inf"),
        "sup": riepilogo.get("recall_episodio_ic_sup"),
    }
    conteggio = {
        "rilevati": int(riepilogo["episodi_rilevati"]),
        "totali": int(riepilogo["episodi_totali"]),
    }
    return _cella_episodi_con_ic(float(riepilogo["recall_episodio"]), ic, conteggio)


def scrivi_report_generalizzazione(
    risultati: dict[str, Any],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Scrive `results/generalizzazione_<run>.md` in modo deterministico."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    livello = _livello_ic(config)
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    righe_rilevamento: list[list[str]] = []
    righe_precisione: list[list[str]] = []
    righe_cumulative: list[list[str]] = []
    for nome, dati in risultati["rilevatori"].items():
        metriche = dati["metriche"]
        gobuster = dati["gobuster"]
        cumulative = dati["metriche_cumulative"]
        righe_rilevamento.append([
            nome,
            _formatta_soglie(dati["punto"]),
            formatta_metrica(float(metriche["ore"])),
            _cella_falsi_incidenti(metriche),
            _cella_gobuster(gobuster),
            _cella_ritardi(gobuster),
            "sì" if float(metriche["falsi_incidenti_ora"]) <= budget else "no",
        ])
        righe_precisione.append([
            nome,
            str(int(metriche["richieste_normali"])),
            (
                f"{formatta_metrica(float(metriche['precision_incidenti']))} "
                f"{_formatta_ic(metriche.get('precision_incidenti_ic_inf'), metriche.get('precision_incidenti_ic_sup'))}"
            ),
            formatta_metrica(float(metriche["precision_allarmi"])),
            (
                f"{formatta_metrica(float(metriche['falsi_allarmi_ora']))} "
                f"{_formatta_ic(metriche.get('falsi_allarmi_ora_ic_inf'), metriche.get('falsi_allarmi_ora_ic_sup'))}"
            ),
            formatta_metrica(
                float(metriche["falsi_allarmi_per_1000_richieste_normali"])
            ),
        ])
        righe_cumulative.append([
            nome,
            formatta_metrica(float(cumulative["ore"])),
            _cella_falsi_incidenti(cumulative),
            (
                f"{formatta_metrica(float(cumulative['falsi_allarmi_ora']))} "
                f"{_formatta_ic(cumulative.get('falsi_allarmi_ora_ic_inf'), cumulative.get('falsi_allarmi_ora_ic_sup'))}"
            ),
            _cella_recall(cumulative),
            _cella_ritardi(cumulative),
        ])

    run = risultati["run"]
    run_test = ", ".join(risultati["run_test"])
    tabella_rilevamento = _tabella_latex(
        [
            "rilevatore",
            "soglie adottate",
            "ore esposte (manifest)",
            f"falsi incidenti/ora [IC {livello}]",
            f"recall gobuster (rilevati/totale) [IC {livello}]",
            "ritardo gobuster (s) media/mediana/p95",
            "rispetta budget",
        ],
        righe_rilevamento,
        f"Rilevamento sulla run di conferma `{run}` con modelli e soglie congelati.",
    )
    tabella_precisione = _tabella_latex(
        [
            "rilevatore",
            "richieste normali",
            f"precision incidenti [IC {livello}]",
            "precision allarmi",
            f"falsi allarmi/ora [IC {livello}]",
            "falsi allarmi/1000 richieste normali",
        ],
        righe_precisione,
        f"Precisione e falsi allarmi sulla run di conferma `{run}`.",
    )
    tabella_cumulativa = _tabella_latex(
        [
            "rilevatore",
            "ore esposte cumulative",
            f"falsi incidenti/ora [IC {livello}]",
            f"falsi allarmi/ora [IC {livello}]",
            f"recall episodi (mancati/totale) [IC {livello}]",
            "ritardo (s) media/mediana/p95",
        ],
        righe_cumulative,
        f"Confronto cumulativo {run_test} + `{run}` (stesse soglie, IC aggiornati).",
    )
    contenuto = "\n".join([
        f"# Generalizzazione: run di conferma `{run}`",
        "",
        (
            "Valutazione con gli stessi modelli e le stesse soglie del D28: "
            "addestramento solo sul normale di `train`, calibrazione su `val`, "
            "nessun ritaramento o tuning sulla run di conferma. `ip` e `user_agent` "
            "restano metadati per il matching, mai feature. IC esatti al livello "
            f"{livello}: Clopper–Pearson per proporzioni/recall, Garwood per tassi."
        ),
        (
            f"Esposizione normale aggiuntiva dalla manifest: "
            f"{formatta_metrica(float(risultati['esposizione_ore']))} ore."
        ),
        "",
        "\n".join(tabella_rilevamento),
        "",
        "\n".join(tabella_precisione),
        "",
        "\n".join(tabella_cumulativa),
        "",
    ])
    percorso = cartella / f"generalizzazione_{run}.md"
    percorso.write_text(contenuto, encoding="utf-8")
    # Sintesi per la relazione: solo le colonne richieste, per restare nel limite di parole.
    ore_cumulative = formatta_metrica(
        float(next(iter(risultati["rilevatori"].values()))["metriche_cumulative"]["ore"])
    )
    tabella_sintesi_lunga = _tabella_latex(
        [
            "rilevatore",
            f"falsi incidenti/ora [IC {livello}]",
            f"recall gobuster (rilevati/totale) [IC {livello}]",
            "rispetta budget",
        ],
        [[riga[0], riga[3], riga[4], riga[6]] for riga in righe_rilevamento],
        (
            f"Run di conferma `{run}` (modelli e soglie congelati; "
            f"esposizione aggiuntiva {formatta_metrica(float(risultati['esposizione_ore']))} ore)."
        ),
    )
    tabella_sintesi_cumulativa = _tabella_latex(
        [
            "rilevatore",
            f"falsi incidenti/ora [IC {livello}]",
            f"recall episodi (mancati/totale) [IC {livello}]",
        ],
        [[riga[0], riga[2], riga[4]] for riga in righe_cumulative],
        (
            f"Cumulativo {run_test} + `{run}` ({ore_cumulative} ore esposte; "
            "stesse soglie, IC aggiornati)."
        ),
    )
    contenuto_sintesi = "\n".join([
        "\n".join(tabella_sintesi_lunga),
        "",
        "\n".join(tabella_sintesi_cumulativa),
        "",
    ])
    percorso_sintesi = cartella / f"generalizzazione_{run}_sintesi.md"
    percorso_sintesi.write_text(contenuto_sintesi, encoding="utf-8")
    return percorso


def esegui_valutazione_generalizzazione(
    config: dict[str, str] | None = None, root: Path | None = None
) -> dict[str, Any]:
    """Entrypoint: valuta la run di conferma e scrive il report."""
    base = _base(root)
    cfg = _config(config, base)
    risultati = valuta_generalizzazione(cfg, base)
    risultati["report"] = str(scrivi_report_generalizzazione(risultati, cfg, base))
    return risultati
