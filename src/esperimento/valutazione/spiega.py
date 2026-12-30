"""Spiegazione su richiesta di un singolo allarme di una run (CLI)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

from src.esperimento.rilevatori import spiegazione
from src.esperimento.rilevatori.comuni import Allarme, filtra_candidati, ordina_eventi

from .caricamento import _base, _config, carica_contesto
from .dati import RILEVATORI_MATRICE
from .esecuzione import (
    prepara_rilevatore,
    prepara_train_cal,
    punteggi_test,
    soglie_punto,
)
from .esempi import _testo_richiesta_allarme


def _modulo_rilevatore(nome: str) -> ModuleType:
    for nome_voce, _, modulo in RILEVATORI_MATRICE:
        if nome_voce == nome:
            return modulo
    raise ValueError(f"spiega: rilevatore sconosciuto {nome!r}")


def carica_allarmi(
    run: str,
    rilevatore: str,
    config: dict[str, str] | None = None,
    root: Path | None = None,
) -> tuple[list[Allarme], list[dict[str, Any]]]:
    """Ricalcola gli allarmi della run con lo stesso punto operativo della valutazione.

    Non legge il registro attacchi: serve solo a spiegare un allarme, non a classificarlo.
    Restituisce allarmi ordinati in modo deterministico e gli eventi della run.
    """
    base = _base(root)
    cfg = _config(config, base)
    modulo = _modulo_rilevatore(rilevatore)
    train, cal, contesto_cal = prepara_train_cal(cfg, base)
    contesto = carica_contesto(run, base, cfg, con_attacchi=False)
    stato, punto = prepara_rilevatore(modulo, train, cal, contesto_cal, cfg)
    if hasattr(modulo, "punteggi"):
        candidati = punteggi_test(
            modulo, stato, train, cal, contesto.eventi, cfg
        )
        allarmi = filtra_candidati(candidati, soglie_punto(punto))
    else:
        allarmi = modulo.rileva(train, cal, contesto.eventi, cfg)
    return spiegazione.ordina_allarmi(allarmi), contesto.eventi


def seleziona_per_indice(allarmi: list[Allarme], indice: int) -> tuple[int, Allarme]:
    """Selezione 1-based sull'ordine deterministico di `spiegazione.ordina_allarmi`."""
    if not 1 <= indice <= len(allarmi):
        raise ValueError(
            f"spiega: indice {indice} fuori dall'intervallo 1..{len(allarmi)}"
        )
    return indice, allarmi[indice - 1]


def seleziona_per_request_id(
    allarmi: list[Allarme], request_id: str
) -> tuple[int, Allarme]:
    trovati = [
        (posizione, allarme)
        for posizione, allarme in enumerate(allarmi, start=1)
        if allarme.request_id == request_id
    ]
    if not trovati:
        raise ValueError(f"spiega: nessun allarme con request_id {request_id!r}")
    if len(trovati) > 1:
        raise ValueError(
            f"spiega: request_id {request_id!r} ambiguo ({len(trovati)} allarmi), usa --indice"
        )
    return trovati[0]


def _eventi_indicizzati(
    eventi: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    ordinati = ordina_eventi(eventi)
    per_id = {str(evento["request_id"]): evento for evento in ordinati}
    per_ip: dict[str, list[dict[str, Any]]] = {}
    for evento in ordinati:
        per_ip.setdefault(str(evento["ip"]), []).append(evento)
    return per_id, per_ip


def formatta_allarme(
    run: str,
    allarme: Allarme,
    eventi: list[dict[str, Any]],
    posizione: int,
    totale: int,
) -> str:
    """Testo leggibile di un singolo allarme, prodotto con `src/esperimento/rilevatori/spiegazione.py`."""
    per_id, per_ip = _eventi_indicizzati(eventi)
    richiesta = _testo_richiesta_allarme(allarme, per_id, per_ip)
    campi = spiegazione.spiega_allarme(allarme, richiesta)
    righe = [
        f"Run: {run}",
        f"Rilevatore: {allarme.tentativo}",
        f"Allarme: {posizione}/{totale}",
        f"Timestamp UTC: {campi['timestamp_utc']}",
        f"IP: {campi['ip']}",
        f"Richiesta: {campi['richiesta']}",
        f"Segnale dominante: {campi['feature']}",
        f"Valori normali/soglia: {campi['riferimento_normale']}",
        f"Punteggio: {campi['punteggio']}",
        f"Spiegazione: {campi['frase']}",
    ]
    return "\n".join(righe)


def formatta_elenco(run: str, rilevatore: str, allarmi: list[Allarme]) -> str:
    """Elenco compatto con l'indice da passare a `--indice`; niente spiegazioni."""
    righe = [f"Run: {run} — rilevatore: {rilevatore} — allarmi: {len(allarmi)}"]
    for posizione, allarme in enumerate(allarmi, start=1):
        identificativo = (
            allarme.request_id
            if allarme.granularita == "richiesta"
            else (
                f"finestra {allarme.finestra_start.isoformat()}–{allarme.finestra_end.isoformat()}"
                if allarme.finestra_start is not None and allarme.finestra_end is not None
                else "finestra"
            )
        )
        righe.append(
            f"{posizione}. {allarme.timestamp_utc.isoformat()} {allarme.ip} "
            f"{identificativo} score={spiegazione.formatta_metrica(allarme.score)}"
        )
    return "\n".join(righe)


def esegui(
    args: argparse.Namespace,
    config: dict[str, str] | None = None,
    root: Path | None = None,
) -> str:
    allarmi, eventi = carica_allarmi(args.run, args.rilevatore, config, root)
    if args.elenco:
        return formatta_elenco(args.run, args.rilevatore, allarmi)
    if args.indice is not None:
        posizione, allarme = seleziona_per_indice(allarmi, args.indice)
    else:
        posizione, allarme = seleziona_per_request_id(allarmi, args.request_id)
    return formatta_allarme(args.run, allarme, eventi, posizione, len(allarmi))


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python3 -m src.esperimento.valutazione.spiega",
        description="Spiega un singolo allarme di una run (senza esportare tutti gli allarmi).",
    )
    parser.add_argument(
        "--run", required=True, help="run caricata (train, cal o test)"
    )
    parser.add_argument(
        "--rilevatore",
        required=True,
        choices=[nome for nome, _, _ in RILEVATORI_MATRICE],
        help="rilevatore che ha prodotto l'allarme",
    )
    scelta = parser.add_mutually_exclusive_group(required=True)
    scelta.add_argument(
        "--indice",
        type=int,
        help="posizione 1-based nell'ordine deterministico degli allarmi della run",
    )
    scelta.add_argument(
        "--request-id",
        dest="request_id",
        help="request_id dell'allarme richiesta (solo per allarmi a richiesta)",
    )
    scelta.add_argument(
        "--elenco",
        action="store_true",
        help="elenca timestamp, IP, identificativo e punteggio di tutti gli allarmi",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        testo = esegui(args)
    except (KeyError, ValueError, FileNotFoundError) as errore:
        print(f"spiega: {errore}", file=sys.stderr)
        return 1
    print(testo)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
