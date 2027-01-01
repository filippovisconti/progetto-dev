"""Controllo qualità della run di test: copertura episodi, errori e warmup."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from src.esperimento.attacchi.challenges_lib.gruppi import GROUPS as CHALLENGE_GROUPS
from src.esperimento.attacchi.varianti_lib.dati import DIFFICOLTA, FAMIGLIE
from src.esperimento.dataset import parse_duration, parse_utc

from .caricamento import _base
from .dati import ContestoRun, tipo_episodio

NOME_FILE_QUALITA = "qualita_run.md"
_CICLO_MATRICE = re.compile(r"-c(\d+)$")
_STATUS_TIMEOUT = (408, 504)


def _conteggio_episodi(
    contesti: list[ContestoRun], config: dict[str, str]
) -> dict[str, Any]:
    """Confronta gli episodi eseguiti (registri) con quelli attesi dal protocollo."""
    categorie = ("matrice", "challenge", "gobuster")
    eseguiti = {categoria: set() for categoria in categorie}
    cicli = 0
    for contesto in contesti:
        for episodio in contesto.episodi:
            categoria = tipo_episodio(episodio)
            identificativo = str(episodio.get("id_episodio", ""))
            eseguiti[categoria].add(identificativo)
            if categoria == "matrice":
                match = _CICLO_MATRICE.search(identificativo)
                cicli = max(cicli, int(match.group(1)) if match else 1)
    # Il primo ciclo della matrice è sempre pianificato; i successivi si
    # riconoscono dal suffisso -cN degli identificativi già presenti.
    cicli = max(1, cicli)
    per_ciclo = (
        len(FAMIGLIE) * len(DIFFICOLTA) * int(config["EPISODI_PER_CELLA"])
    )
    attesi = {
        "matrice": per_ciclo * cicli,
        "challenge": sum(len(gruppo) for gruppo in CHALLENGE_GROUPS.values()),
        "gobuster": int(config["GENERALIZZAZIONE_EPISODI"]),
    }
    return {
        "categorie": categorie,
        "attesi": attesi,
        "eseguiti": {categoria: len(ids) for categoria, ids in eseguiti.items()},
        "mancanti": {
            categoria: max(0, attesi[categoria] - len(eseguiti[categoria]))
            for categoria in categorie
        },
        "cicli": cicli,
        "per_ciclo": per_ciclo,
    }


def _conteggio_richieste(contesti: list[ContestoRun]) -> dict[str, int]:
    """Conta richieste e risposte 5xx/timeout nella finestra usata dai rilevatori."""
    totale = errori = cinquecento = timeout = 0
    for contesto in contesti:
        for evento in contesto.eventi:
            status = int(evento.get("status", 0) or 0)
            totale += 1
            if status >= 500 or status == 408:
                errori += 1
            # Categorie disgiunte: il 504 (timeout) non entra nei 5xx, così
            # "di cui" somma esattamente al totale degli errori.
            if status in _STATUS_TIMEOUT:
                timeout += 1
            elif status >= 500:
                cinquecento += 1
    return {
        "totale": totale,
        "errori": errori,
        "cinquecento": cinquecento,
        "timeout": timeout,
    }


def _secondi(valore: float) -> str:
    return f"{valore:.1f} s"


def _testo_tempo(contesti: list[ContestoRun], config: dict[str, str]) -> str:
    """Durata della run e finestra di warmup, se manifest e config le espongono."""
    durate: list[float] = []
    warmup: list[tuple[str, int]] = []
    for contesto in contesti:
        manifest = contesto.manifest or {}
        inizio_raw = manifest.get("start_run_utc")
        fine_raw = manifest.get("end_run_utc")
        if inizio_raw and fine_raw:
            try:
                durata = (
                    parse_utc(fine_raw) - parse_utc(inizio_raw)
                ).total_seconds()
            except (TypeError, ValueError):
                pass
            else:
                durate.append(max(0.0, durata))
        profilo = manifest.get("profile")
        chiave = f"WARMUP_DURATION_{str(profilo).upper()}" if profilo else ""
        if inizio_raw and chiave in config:
            try:
                secondi = parse_duration(config[chiave])
            except (TypeError, ValueError):
                pass
            else:
                warmup.append((str(profilo), secondi))
    parti: list[str] = []
    if durate:
        parti.append(f"Durata run: {_secondi(sum(durate))}.")
    else:
        parti.append("Durata run: non disponibile.")
    if warmup:
        elenco = ", ".join(
            dict.fromkeys(f"{profilo} ({_secondi(secondi)})" for profilo, secondi in warmup)
        )
        parti.append(
            f"Finestra warmup: {elenco}, esclusa dalle richieste conteggiate sopra."
        )
    else:
        parti.append("Finestra warmup: non disponibile.")
    return " ".join(parti)


def genera_testo_qualita_run(
    contesti: list[ContestoRun], config: dict[str, str]
) -> str:
    """Costruisce il Markdown di `qualita_run.md` senza valori cablati."""
    episodi = _conteggio_episodi(contesti, config)
    richieste = _conteggio_richieste(contesti)
    attesi = episodi["attesi"]
    eseguiti = episodi["eseguiti"]
    mancanti = episodi["mancanti"]
    righe = [
        "| categoria | episodi attesi | episodi eseguiti | episodi mancanti |",
        "| --- | ---: | ---: | ---: |",
    ]
    for categoria in episodi["categorie"]:
        righe.append(
            f"| {categoria} | {attesi[categoria]} | {eseguiti[categoria]} | "
            f"{mancanti[categoria]} |"
        )
    totale_attesi = sum(attesi.values())
    totale_eseguiti = sum(eseguiti.values())
    totale_mancanti = sum(mancanti.values())
    righe.append(
        f"| **totale** | **{totale_attesi}** | **{totale_eseguiti}** | "
        f"**{totale_mancanti}** |"
    )
    nota_episodi = (
        "Episodi attesi: matrice = "
        f"{len(FAMIGLIE)} famiglie e {len(DIFFICOLTA)} difficoltà "
        "(`varianti_lib/dati.py`) × "
        f"`EPISODI_PER_CELLA` ({config['EPISODI_PER_CELLA']}) per cella per "
        f"ciascuno dei {episodi['cicli']} cicli rilevati nel registro attacchi; "
        f"challenge = {attesi['challenge']} da `CHALLENGE_GROUPS` in "
        "`challenges_lib/gruppi.py`; gobuster = "
        f"`GENERALIZZAZIONE_EPISODI` ({attesi['gobuster']}) da config. "
        "Episodi eseguiti: "
        "`id_episodio` distinti nel registro attacchi; mancanti = max(0, attesi − "
        "eseguiti)."
    )
    if richieste["totale"]:
        quota = 100.0 * richieste["errori"] / richieste["totale"]
        nota_richieste = (
            f"Richieste della run dopo il warmup: {richieste['totale']}; risposte "
            f"5xx o timeout (status >= 500 o 408): {richieste['errori']} "
            f"({quota:.1f}%), di cui 5xx {richieste['cinquecento']} e timeout "
            f"408/504 {richieste['timeout']}."
        )
    else:
        nota_richieste = "Richieste della run: non disponibili."
    righe.extend(
        [
            "",
            (
                "Table: Controllo qualità della run di test: copertura degli "
                "episodi e stato delle richieste."
            ),
            "",
            nota_episodi,
            "",
            nota_richieste,
            "",
            _testo_tempo(contesti, config),
        ]
    )
    return "\n".join(righe) + "\n"


def scrivi_qualita_run(
    contesti: list[ContestoRun],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Scrive `results/qualita_run.md`; è informativo e non blocca la valutazione."""
    cartella = _base(root) / config["RESULTS_DIR"]
    percorso = cartella / NOME_FILE_QUALITA
    percorso.write_text(
        genera_testo_qualita_run(contesti, config), encoding="utf-8"
    )
    return percorso
