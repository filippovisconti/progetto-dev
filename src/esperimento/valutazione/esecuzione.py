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
    verifica_criteri,
)
from .caricamento import (
    ContestoRun,
    _base,
    _config,
    carica_contesto,
)
from .compatibilita import spiegabilita
from .dati import RILEVATORI_MATRICE, ROOT
from .esempi import scrivi_esempi_allarmi
from .grafici import disegna_confronto_punti_operativi
from .metriche import aggrega_run, valuta_run
from .soglie import (
    filtra_candidati,
    punto_operativo_regola_fissa,
    scegli_punto_operativo,
)
from .tabelle import (
    scrivi_bootstrap_appaiato,
    scrivi_criteri_accettazione,
    scrivi_tabelle_confronto,
    scrivi_tabelle_valutazione,
    stampa_criteri,
)


def _prepara_punteggi(
    modulo: ModuleType,
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], Any]:
    """Addestra/calibra una sola volta per rilevatore e riusa lo stato su ogni run."""
    prepara = getattr(modulo, "prepara_punteggi", None)
    if prepara is not None:
        return prepara(train, val, config)
    candidati_val, _ = modulo.punteggi(train, val, [], config)
    return candidati_val, None


def punteggi_test(
    modulo: ModuleType,
    stato: Any,
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Candidati grezzi di test (senza soglia), riusando lo stato calibrato su train/val."""
    if stato is not None:
        return modulo.punteggi_test(stato, test, config)
    _, candidati = modulo.punteggi(train, val, test, config)
    return candidati


def soglie_punto(punto: dict[str, Any]) -> float | dict[str, float]:
    """Soglie del punto operativo (scalare o mappa per componente)."""
    return punto["soglie"] if "soglie" in punto else punto["soglia"]


def prepara_train_val(
    cfg: dict[str, str], base: Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], ContestoRun]:
    """Carica train/val aggregati e contesto val senza richiedere registri attacchi."""
    train_events: list[dict[str, Any]] = []
    for run in lista_run(cfg, "RUNS_TRAIN"):
        train_events.extend(load_events(run, base, cfg).events)
    val_events: list[dict[str, Any]] = []
    val_ore = 0.0
    val_runs = lista_run(cfg, "RUNS_VAL")
    for run in val_runs:
        val_events.extend(load_events(run, base, cfg).events)
        val_ore += ore_normali(load_manifest(run, base, cfg), cfg)
    val_context = ContestoRun(
        run=",".join(val_runs),
        eventi=val_events,
        manifest={},
        ore=val_ore,
        episodi=[],
        richieste=[],
    )
    return train_events, val_events, val_context


def prepara_rilevatore(
    modulo: ModuleType,
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    val_context: ContestoRun,
    config: dict[str, str],
) -> tuple[Any, dict[str, Any]]:
    """Calibra il rilevatore su train/val e restituisce (stato punteggi, punto operativo)."""
    if hasattr(modulo, "punteggi"):
        candidati_val, stato = _prepara_punteggi(modulo, train, val, config)
        punto = scegli_punto_operativo(candidati_val, val_context, config)
        return stato, punto
    allarmi_val = modulo.rileva(train, val, val, config)
    punto = punto_operativo_regola_fissa(
        allarmi_val,
        val_context,
        config,
        "regola fissa >K MAD: non regolabile su val",
    )
    return None, punto


def allarmi_per_contesti(
    modulo: ModuleType,
    stato: Any,
    punto: dict[str, Any],
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    contesti: list[ContestoRun],
    config: dict[str, str],
) -> tuple[list[list[Allarme]], list[list[Allarme]]]:
    """Candidati grezzi e allarmi filtrati per contesti con stato/punto congelati.

    I rilevatori senza `punteggi` non hanno candidati (lista vuota) e usano `rileva`.
    """
    if not hasattr(modulo, "punteggi"):
        allarmi = [
            modulo.rileva(train, val, contesto.eventi, config)
            for contesto in contesti
        ]
        return [], allarmi
    candidati_tutti = [
        punteggi_test(modulo, stato, train, val, contesto.eventi, config)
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
    """Esegue la valutazione D28 su test1..3 (polati) e challenge; genera tabelle."""
    base = _base(root)
    cfg = _config(config, base)

    train_events, val_events, val_context = prepara_train_val(cfg, base)
    test_contexts = [
        carica_contesto(run, base, cfg) for run in lista_run(cfg, "RUNS_TEST")
    ]
    challenge_runs = (
        lista_run(cfg, "RUNS_CHALLENGE") if "RUNS_CHALLENGE" in cfg else []
    )
    challenge_contexts = [
        carica_contesto(run, base, cfg) for run in challenge_runs
    ]

    risultati: dict[str, Any] = {
        "rilevatori": {},
        "metriche_test": {},
        "metriche_challenge": {},
        "bootstrap": {},
        "criteri": {},
    }

    for nome, nome_modulo, modulo in RILEVATORI_MATRICE:
        stato_punteggi, punto = prepara_rilevatore(
            modulo, train_events, val_events, val_context, cfg
        )
        candidati_test, allarmi_test = allarmi_per_contesti(
            modulo, stato_punteggi, punto, train_events, val_events, test_contexts, cfg
        )
        _candidati_challenge, allarmi_challenge = allarmi_per_contesti(
            modulo,
            stato_punteggi,
            punto,
            train_events,
            val_events,
            challenge_contexts,
            cfg,
        )

        metriche_test = aggrega_run(
            [
                valuta_run(allarmi, contesto, cfg)
                for allarmi, contesto in zip(allarmi_test, test_contexts)
            ],
            cfg,
        )
        metriche_challenge = (
            aggrega_run(
                [
                    valuta_run(allarmi, contesto, cfg)
                    for allarmi, contesto in zip(
                        allarmi_challenge, challenge_contexts
                    )
                ],
                cfg,
            )
            if challenge_contexts
            else None
        )
        risultati["rilevatori"][nome] = {
            "modulo": nome_modulo,
            "punto_operativo": punto,
            "spiegabilita": spiegabilita(nome_modulo),
            "allarmi_test": allarmi_test,
            "candidati_test": candidati_test,
        }
        risultati["metriche_test"][nome] = metriche_test
        risultati["metriche_challenge"][nome] = metriche_challenge

    # Import locale: baseline importa funzioni da questo modulo (evita ciclo).
    from .baseline import esegui_valutazione_baseline

    risultati["baseline"] = esegui_valutazione_baseline(cfg, base)
    episodi_appaiati = _episodi_appaiati(risultati["metriche_test"])
    risultati["episodi_appaiati"] = episodi_appaiati
    bootstrap_hard = bootstrap_appaiato(episodi_appaiati, cfg, "hard")
    bootstrap_macro = bootstrap_appaiato(episodi_appaiati, cfg, "macro")
    risultati["bootstrap"] = {"hard": bootstrap_hard, "macro": bootstrap_macro}
    risultati["criteri"] = verifica_criteri(
        risultati["metriche_test"], bootstrap_hard, bootstrap_macro, cfg
    )
    tabella_valutazione, tabella_precisione = scrivi_tabelle_valutazione(
        risultati, cfg, base
    )
    risultati["tabella_valutazione"] = str(tabella_valutazione)
    risultati["tabella_precisione"] = str(tabella_precisione)
    risultati["criteri_accettazione"] = str(
        scrivi_criteri_accettazione(risultati, cfg, base)
    )
    risultati["bootstrap_appaiato"] = str(
        scrivi_bootstrap_appaiato(risultati, cfg, base)
    )
    (
        confronto_difficolta,
        confronto_famiglie,
        confronto_challenge,
        confronto_figura,
    ) = scrivi_tabelle_confronto(risultati, cfg, base)
    risultati["confronto_difficolta"] = str(confronto_difficolta)
    risultati["confronto_famiglie"] = str(confronto_famiglie)
    risultati["confronto_challenge"] = str(confronto_challenge)
    risultati["confronto_figura"] = str(confronto_figura)
    risultati["allarmi_esempi"] = str(
        scrivi_esempi_allarmi(risultati, test_contexts, cfg, base)
    )
    return risultati


def main() -> int:
    """Entrypoint: esegue la valutazione D28 e stampa tabelle e criteri."""
    base = ROOT
    config = load_config(base / "config" / "config.env")
    risultati = esegui_valutazione(config, base)
    risultati["figura_confronto"] = str(
        disegna_confronto_punti_operativi(
            risultati,
            config,
            base,
            metriche_baseline=risultati["baseline"]["metriche_test"],
        )
    )
    stampa_criteri(risultati)
    print(risultati["tabella_valutazione"])
    print(risultati["tabella_precisione"])
    print(risultati["criteri_accettazione"])
    print(risultati["bootstrap_appaiato"])
    print(risultati["confronto_difficolta"])
    print(risultati["confronto_famiglie"])
    print(risultati["confronto_challenge"])
    print(risultati["confronto_figura"])
    print(risultati["figura_confronto"])
    return 0
