#!/usr/bin/env python3
"""Fusione degli allarmi a finestra dei Tentativi B e C (politiche AND e OR).

B e C allarmano per (IP, finestra): la chiave comune è
(ip, finestra_start, finestra_end). La fusione non riaddestra né ricalibra i
rilevatori: AND tiene solo le finestre segnalate da entrambi (riduce i falsi
allarmi chiedendo accordo), OR unisce le segnalazioni (privilegia il recall).
Lo score fuso è binario perché gli score di B e C vivono su scale diverse e
sommarli non avrebbe significato; restano nelle feature i punteggi originali.
Essendo B un modello opaco, la fusione non è completamente spiegabile.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Callable

from esperimenti import ordine
from src import tentativo_b_iforest, tentativo_c_sequenze
from src.rilevatori_comuni import Allarme, arrotonda_score

ChiaveFinestra = tuple[str, datetime, datetime]


def _chiave(allarme: Allarme) -> ChiaveFinestra:
    """Chiave di confronto tra finestre; un allarme senza estremi è un errore."""
    if allarme.finestra_start is None or allarme.finestra_end is None:
        raise ValueError("fusione: allarme senza estremi di finestra")
    return (allarme.ip, allarme.finestra_start, allarme.finestra_end)


def _indice(allarmi: list[Allarme]) -> dict[ChiaveFinestra, Allarme]:
    """Indice deterministico per chiave finestra; l'ultimo vince se duplicata."""
    return {_chiave(allarme): allarme for allarme in allarmi}


def combina(
    allarmi_b: list[Allarme],
    allarmi_c: list[Allarme],
    politica: str,
    tentativo: str,
    config: dict[str, str],
) -> list[Allarme]:
    """Fonde due liste di allarmi a finestra con politica "and" o "or".

    - "and": mantiene solo le chiavi presenti in entrambe le liste.
    - "or": unisce le chiavi, deduplicando quelle presenti in entrambe.
    L'ordine di uscita è quello delle chiavi ordinate, mai l'ordine di input.
    """
    if politica not in ("and", "or"):
        raise ValueError(
            f"fusione: politica sconosciuta {politica!r} (attese: 'and', 'or')"
        )
    indice_b = _indice(allarmi_b)
    indice_c = _indice(allarmi_c)
    if politica == "and":
        chiavi = sorted(chiave for chiave in indice_b if chiave in indice_c)
    else:
        # Unione ordinata: le chiavi comuni compaiono una sola volta.
        chiavi = sorted({**indice_b, **indice_c})

    # Score binario: la finestra allarma se la politica lo decide, non per
    # quanto alto fosse lo score di un singolo rilevatore (scale non confrontabili).
    score_binario = arrotonda_score(1.0, config)

    fusi: list[Allarme] = []
    for chiave in chiavi:
        ip, inizio, fine = chiave
        allarme_b = indice_b.get(chiave)
        allarme_c = indice_c.get(chiave)
        features: dict[str, Any] = {}
        valori_normali: dict[str, Any] = {}
        if allarme_b is not None:
            features["b_score"] = allarme_b.score
            features["b_features"] = dict(allarme_b.features)
            valori_normali["b_valori_normali"] = dict(allarme_b.valori_normali)
        if allarme_c is not None:
            features["c_score"] = allarme_c.score
            features["c_features"] = dict(allarme_c.features)
            valori_normali["c_valori_normali"] = dict(allarme_c.valori_normali)
        features["n_componenti"] = int(allarme_b is not None) + int(
            allarme_c is not None
        )
        fusi.append(
            Allarme(
                tentativo=tentativo,
                granularita="finestra",
                # Come B e C: il timestamp dell'allarme di finestra è la fine.
                timestamp_utc=fine,
                ip=ip,
                request_id="",
                score=score_binario,
                features=features,
                valori_normali=valori_normali,
                finestra_start=inizio,
                finestra_end=fine,
            )
        )
    return fusi


def _rileva_fusione(
    rileva_c: Callable[..., list[Allarme]],
    politica: str,
    tentativo: str,
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Esegue B e il rilevatore C scelto, poi fonde i rispettivi allarmi."""
    allarmi_b = tentativo_b_iforest.rileva(train, val, test, config)
    allarmi_c = rileva_c(train, val, test, config)
    return combina(allarmi_b, allarmi_c, politica, tentativo, config)


def rileva_bc_and(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Fusione AND tra B e C ufficiale."""
    return _rileva_fusione(
        tentativo_c_sequenze.rileva, "and", "BC-AND", train, val, test, config
    )


def rileva_bc_or(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Fusione OR tra B e C ufficiale."""
    return _rileva_fusione(
        tentativo_c_sequenze.rileva, "or", "BC-OR", train, val, test, config
    )


def rileva_bc_prog_and(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Fusione AND tra B e la progressione d'ingresso di ordine."""
    return _rileva_fusione(
        ordine.rileva_progressione, "and", "BC-prog-AND", train, val, test, config
    )


def rileva_bc_prog_or(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Fusione OR tra B e la progressione d'ingresso di ordine."""
    return _rileva_fusione(
        ordine.rileva_progressione, "or", "BC-prog-OR", train, val, test, config
    )
