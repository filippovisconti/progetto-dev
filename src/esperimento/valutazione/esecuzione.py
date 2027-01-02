"""Orchestrazione della valutazione D28 e entrypoint CLI."""
from __future__ import annotations

from pathlib import Path
from types import ModuleType
from typing import Any

from src.esperimento.dataset import (
    lista_run,
    load_config,
    load_events,
    load_manifest,
    ore_normali,
)
from src.esperimento.rilevatori.comuni import Allarme

from .bootstrap import (
    _episodi_appaiati,
    bootstrap_appaiato,
)
from .caricamento import (
    ContestoRun,
    _base,
    _config,
    carica_contesto,
)
from .compatibilita import spiegabilita
from .dati import RILEVATORI_MATRICE, ROOT
from .esempi import genera_esempi_allarmi
from .grafici import (
    disegna_confronto_falsi_incidenti,
    disegna_confronto_famiglie,
    disegna_confronto_mancati,
    disegna_confronto_recall,
    disegna_confronto_ritardo,
)
from .grafici_isolation_forest import disegna_analisi_isolation_forest
from .metriche import aggrega_run, metriche_per_tipo, valuta_run
from .qualita_run import scrivi_qualita_run
from .soglie import (
    filtra_candidati,
    punto_operativo_regola_fissa,
    scegli_punto_operativo,
)
from .tabelle_confronto import scrivi_tabelle_confronto
from .tabelle_valutazione import (
    scrivi_bootstrap_appaiato,
    scrivi_tabelle_valutazione,
    stampa_bootstrap,
)


def _prepara_punteggi(
    modulo: ModuleType,
    train: list[dict[str, Any]],
    cal: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], Any]:
    """Addestra/calibra una sola volta per rilevatore e riusa lo stato su ogni run."""
    prepara = getattr(modulo, "prepara_punteggi", None)
    if prepara is not None:
        return prepara(train, cal, config)
    candidati_cal, _ = modulo.punteggi(train, cal, [], config)
    return candidati_cal, None


def punteggi_test(
    modulo: ModuleType,
    stato: Any,
    train: list[dict[str, Any]],
    cal: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Candidati grezzi di test (senza soglia), riusando lo stato calibrato su train/cal."""
    if stato is not None:
        return modulo.punteggi_test(stato, test, config)
    _, candidati = modulo.punteggi(train, cal, test, config)
    return candidati


def soglie_punto(punto: dict[str, Any]) -> float | dict[str, float]:
    """Soglie del punto operativo (scalare o mappa per componente)."""
    return punto["soglie"] if "soglie" in punto else punto["soglia"]


def prepara_train_cal(
    cfg: dict[str, str], base: Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], ContestoRun]:
    """Carica train/cal aggregati e contesto cal senza richiedere registri attacchi."""
    train_events: list[dict[str, Any]] = []
    for run in lista_run(cfg, "RUNS_TRAIN"):
        train_events.extend(load_events(run, base, cfg).events)
    cal_events: list[dict[str, Any]] = []
    cal_ore = 0.0
    cal_runs = lista_run(cfg, "RUNS_CAL")
    for run in cal_runs:
        cal_events.extend(load_events(run, base, cfg).events)
        cal_ore += ore_normali(load_manifest(run, base, cfg), cfg)
    cal_context = ContestoRun(
        run=",".join(cal_runs),
        eventi=cal_events,
        manifest={},
        ore=cal_ore,
        episodi=[],
        richieste=[],
    )
    return train_events, cal_events, cal_context


def prepara_rilevatore(
    modulo: ModuleType,
    train: list[dict[str, Any]],
    cal: list[dict[str, Any]],
    cal_context: ContestoRun,
    config: dict[str, str],
) -> tuple[Any, dict[str, Any]]:
    """Calibra il rilevatore su train/cal e restituisce (stato punteggi, punto operativo)."""
    if hasattr(modulo, "punteggi"):
        candidati_cal, stato = _prepara_punteggi(modulo, train, cal, config)
        punto = scegli_punto_operativo(candidati_cal, cal_context, config)
        return stato, punto
    allarmi_cal = modulo.rileva(train, cal, cal, config)
    punto = punto_operativo_regola_fissa(
        allarmi_cal,
        cal_context,
        config,
        "regola fissa >K MAD: non regolabile su cal",
    )
    return None, punto


def allarmi_per_contesti(
    modulo: ModuleType,
    stato: Any,
    punto: dict[str, Any],
    train: list[dict[str, Any]],
    cal: list[dict[str, Any]],
    contesti: list[ContestoRun],
    config: dict[str, str],
) -> tuple[list[list[Allarme]], list[list[Allarme]]]:
    """Candidati grezzi e allarmi filtrati per contesti con stato/punto congelati.

    I rilevatori senza `punteggi` non hanno candidati (lista vuota) e usano `rileva`.
    """
    if not hasattr(modulo, "punteggi"):
        allarmi = [
            modulo.rileva(train, cal, contesto.eventi, config)
            for contesto in contesti
        ]
        return [], allarmi
    candidati_tutti = [
        punteggi_test(modulo, stato, train, cal, contesto.eventi, config)
        for contesto in contesti
    ]
    allarmi = [
        filtra_candidati(candidati, soglie_punto(punto))
        for candidati in candidati_tutti
    ]
    return candidati_tutti, allarmi


def _voce_curva_senza_candidati(
    punto: dict[str, Any], metriche_test: dict[str, Any]
) -> dict[str, Any]:
    """Voce di curva per rilevatori senza candidati test (regola fissa)."""
    voce: dict[str, Any] = {
        "percentile": None,
        "falsi_incidenti_ora": metriche_test["falsi_incidenti_ora"],
        "recall_tier": metriche_test["recall_tier"],
        "regola_fissa": True,
    }
    soglie = soglie_punto(punto)
    if isinstance(soglie, dict):
        voce["soglie"] = soglie
    else:
        voce["soglia"] = soglie
    return voce


def esegui_valutazione(
    config: dict[str, str] | None = None, root: Path | None = None
) -> dict[str, Any]:
    """Esegue la valutazione D28 sulla run di test mista e genera le tabelle."""
    base = _base(root)
    cfg = _config(config, base)

    train_events, cal_events, cal_context = prepara_train_cal(cfg, base)
    test_contexts = [
        carica_contesto(run, base, cfg) for run in lista_run(cfg, "RUNS_TEST")
    ]

    risultati: dict[str, Any] = {
        "rilevatori": {},
        "metriche_run": {},
        "metriche_test": {},
        "metriche_challenge": {},
        "metriche_gobuster": {},
        "bootstrap": {},
    }

    for nome, nome_modulo, modulo in RILEVATORI_MATRICE:
        stato_punteggi, punto = prepara_rilevatore(
            modulo, train_events, cal_events, cal_context, cfg
        )
        candidati_test, allarmi_test = allarmi_per_contesti(
            modulo,
            stato_punteggi,
            punto,
            train_events,
            cal_events,
            test_contexts,
            cfg,
        )
        metriche_run = aggrega_run(
            [
                valuta_run(allarmi, contesto, cfg)
                for allarmi, contesto in zip(allarmi_test, test_contexts)
            ],
            cfg,
        )
        risultati["rilevatori"][nome] = {
            "modulo": nome_modulo,
            "punto_operativo": punto,
            "spiegabilita": spiegabilita(nome_modulo),
            "allarmi_test": allarmi_test,
            "candidati_test": candidati_test,
        }
        risultati["metriche_run"][nome] = metriche_run
        risultati["metriche_test"][nome] = metriche_per_tipo(
            metriche_run, "matrice", cfg
        )
        risultati["metriche_challenge"][nome] = metriche_per_tipo(
            metriche_run, "challenge", cfg
        )
        risultati["metriche_gobuster"][nome] = metriche_per_tipo(
            metriche_run, "gobuster", cfg
        )

    episodi_appaiati = _episodi_appaiati(risultati["metriche_test"])
    risultati["episodi_appaiati"] = episodi_appaiati
    bootstrap_hard = bootstrap_appaiato(episodi_appaiati, cfg, "hard")
    risultati["bootstrap"] = {"hard": bootstrap_hard}
    tabella_valutazione, tabella_precisione = scrivi_tabelle_valutazione(
        risultati, cfg, base
    )
    risultati["tabella_valutazione"] = str(tabella_valutazione)
    risultati["tabella_precisione"] = str(tabella_precisione)
    risultati["bootstrap_appaiato"] = str(
        scrivi_bootstrap_appaiato(risultati, cfg, base)
    )
    (
        confronto_difficolta,
        confronto_famiglie,
        confronto_challenge,
        confronto_gobuster,
        confronto_figura,
    ) = scrivi_tabelle_confronto(risultati, cfg, base)
    risultati["confronto_difficolta"] = str(confronto_difficolta)
    risultati["confronto_famiglie"] = str(confronto_famiglie)
    risultati["confronto_challenge"] = str(confronto_challenge)
    risultati["confronto_gobuster"] = str(confronto_gobuster)
    risultati["confronto_figura"] = str(confronto_figura)
    risultati["qualita_run"] = str(
        scrivi_qualita_run(test_contexts, cfg, base)
    )
    risultati["allarmi_esempi"] = str(
        genera_esempi_allarmi(risultati, test_contexts, cfg, base)
    )
    risultati["figura_isolation_forest"] = str(
        disegna_analisi_isolation_forest(
            risultati,
            train_events,
            test_contexts,
            cfg,
            base / cfg["RESULTS_DIR"],
        )
    )
    return risultati


def main() -> int:
    """Entrypoint: esegue la valutazione D28 e stampa tabelle e bootstrap."""
    base = ROOT
    config = load_config(base / "config" / "config.env")
    risultati = esegui_valutazione(config, base)
    risultati["figura_famiglie"] = str(
        disegna_confronto_famiglie(risultati, config, base)
    )
    risultati["figura_recall"] = str(
        disegna_confronto_recall(risultati, config, base)
    )
    risultati["figura_falsi_incidenti"] = str(
        disegna_confronto_falsi_incidenti(risultati, config, base)
    )
    risultati["figura_mancati"] = str(
        disegna_confronto_mancati(risultati, config, base)
    )
    risultati["figura_ritardo"] = str(
        disegna_confronto_ritardo(risultati, config, base)
    )
    stampa_bootstrap(risultati)
    print(risultati["tabella_valutazione"])
    print(risultati["tabella_precisione"])
    print(risultati["bootstrap_appaiato"])
    print(risultati["confronto_difficolta"])
    print(risultati["confronto_famiglie"])
    print(risultati["confronto_challenge"])
    print(risultati["confronto_gobuster"])
    print(risultati["confronto_figura"])
    for chiave in (
        "figura_recall",
        "figura_falsi_incidenti",
        "figura_mancati",
        "figura_ritardo",
        "figura_famiglie",
        "figura_isolation_forest",
    ):
        print(risultati[chiave])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
