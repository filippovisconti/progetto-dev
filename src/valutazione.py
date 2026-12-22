#!/usr/bin/env python3
"""Metriche D28: unico modulo autorizzato a leggere i registri attacchi/richieste.

L'attribuzione non usa prefissi IP: ogni richiesta d'attacco è riconosciuta
dall'User-Agent `cyberai-attack/<run>/<id_episodio>` nel log e/o dalle righe
di `registro_richieste_<run>.csv`. L'IP serve solo a raggruppare gli incidenti
e a verificare il matching per singolo episodio.
"""
from __future__ import annotations

import csv
import json
import random
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src import spiegazione, tentativo0_soglia, tentativo_a_caratteri, tentativo_ibrido
from src.dataset import (
    lista_run,
    load_config,
    load_events,
    load_manifest,
    ore_normali,
    parse_utc,
)
from src.rilevatori_comuni import Allarme, arrotonda_score, calibra_soglia, ordina_eventi

ROOT = Path(__file__).resolve().parent.parent

COLONNE_ATTACCO = (
    "id_episodio",
    "inizio_utc",
    "fine_utc",
    "ip_attaccante",
    "strumento",
    "tipo_attacco",
    "categoria_owasp",
    "bersaglio",
    "famiglia",
    "difficolta",
    "user_agent",
)
COLONNE_RICHIESTE = ("timestamp_utc", "ip", "metodo", "path", "user_agent")
ORDINE_DIFFICOLTA = ("facile", "media", "difficile")

# Motivazioni di spiegabilità: costanti testuali, nessun parametro di config.env.
_SPIEGABILITA: dict[str, tuple[bool, str]] = {
    "tentativo0_soglia": (True, "soglia MAD sulla lunghezza URI"),
    "tentativo_a_caratteri": (True, "contributo dei caratteri per parametro"),
    "tentativo_b_iforest": (
        False,
        "score di Isolation Forest senza contributo per feature",
    ),
    "tentativo_c_sequenze": (True, "conteggio endpoint interni e path mai visti"),
    "tentativo_ibrido": (
        True,
        "min-p di payload (A), C-progressione e tasso deviante",
    ),
}

# Ordine fisso dei tre rilevatori della matrice D25 (niente set iterati).
RILEVATORI_MATRICE: tuple[tuple[str, str, Any], ...] = (
    ("T0", "tentativo0_soglia", tentativo0_soglia),
    ("A", "tentativo_a_caratteri", tentativo_a_caratteri),
    ("ibrido", "tentativo_ibrido", tentativo_ibrido),
)


@dataclass(frozen=True)
class RichiestaAttacco:
    """Una richiesta attribuita a un episodio (dal log o dal registro richieste)."""

    id_episodio: str
    timestamp_utc: datetime
    ip: str
    path: str
    request_id: str | None = None


@dataclass
class ContestoRun:
    """Eventi, manifest e verità di una singola run."""

    run: str
    eventi: list[dict[str, Any]]
    manifest: dict[str, Any]
    ore: float
    episodi: list[dict[str, str]]
    richieste: list[RichiestaAttacco]


def _base(root: Path | None) -> Path:
    return root if root is not None else ROOT


def _config(config: dict[str, str] | None, base: Path) -> dict[str, str]:
    return config if config is not None else load_config(base / "config.env")


def _percorso_pattern(
    config: dict[str, str], chiave: str, run: str, base: Path
) -> Path:
    if chiave not in config:
        raise KeyError(f"valutazione: chiave di configurazione mancante: {chiave}")
    filename = config[chiave].replace("<run>", run)
    return base / config["DATA_DIR"] / filename


def _leggi_csv(percorso: Path, colonne_attese: tuple[str, ...], descrizione: str) -> list[dict[str, str]]:
    if not percorso.exists():
        raise FileNotFoundError(f"valutazione: {descrizione} mancante: {percorso}")
    with percorso.open("r", encoding="utf-8", newline="") as handle:
        lettore = csv.DictReader(handle)
        if lettore.fieldnames is None:
            raise ValueError(f"valutazione: {descrizione} senza intestazione: {percorso}")
        mancanti = [colonna for colonna in colonne_attese if colonna not in lettore.fieldnames]
        if mancanti:
            raise ValueError(
                f"valutazione: {descrizione} priva delle colonne {mancanti}: {percorso}"
            )
        return [dict(riga) for riga in lettore]


def carica_registro_attacchi(
    run: str,
    root: Path | None = None,
    config: dict[str, str] | None = None,
) -> list[dict[str, str]]:
    """Legge `registro_attacchi_<run>.csv` risolvendo ATTACK_LOG_PATTERN."""
    base = _base(root)
    cfg = _config(config, base)
    percorso = _percorso_pattern(cfg, "ATTACK_LOG_PATTERN", run, base)
    return _leggi_csv(percorso, COLONNE_ATTACCO, "registro attacchi")


def carica_registro_richieste(
    run: str,
    root: Path | None = None,
    config: dict[str, str] | None = None,
) -> list[dict[str, str]]:
    """Legge `registro_richieste_<run>.csv` risolvendo REQUEST_LOG_PATTERN."""
    base = _base(root)
    cfg = _config(config, base)
    percorso = _percorso_pattern(cfg, "REQUEST_LOG_PATTERN", run, base)
    return _leggi_csv(percorso, COLONNE_RICHIESTE, "registro richieste")


def _ua_episodio(run: str, episodio: dict[str, str]) -> str:
    """UA univoco dell'episodio; fallback al formato D27 se la colonna è vuota."""
    user_agent = str(episodio.get("user_agent", "")).strip()
    if user_agent:
        return user_agent
    return f"cyberai-attack/{run}/{episodio['id_episodio']}"


def _costruisci_richieste_attacco(
    run: str,
    eventi: list[dict[str, Any]],
    episodi: list[dict[str, str]],
    righe_richieste: list[dict[str, str]],
) -> list[RichiestaAttacco]:
    """Unisce log e registro richieste: UA identifica l'episodio, l'IP lo conferma."""
    per_ua: dict[str, dict[str, str]] = {}
    for episodio in episodi:
        user_agent = _ua_episodio(run, episodio)
        if user_agent in per_ua:
            raise ValueError(f"valutazione: UA duplicato {user_agent!r} nella run {run}")
        per_ua[user_agent] = episodio

    richieste: list[RichiestaAttacco] = []
    per_chiave_registro: dict[tuple[datetime, str, str], dict[str, str]] = {}
    for riga in righe_richieste:
        user_agent = str(riga["user_agent"])
        if user_agent not in per_ua:
            raise ValueError(
                f"valutazione: UA {user_agent!r} assente dal registro attacchi della run {run}"
            )
        episodio = per_ua[user_agent]
        timestamp = parse_utc(riga["timestamp_utc"])
        ip = str(riga["ip"])
        if ip != str(episodio["ip_attaccante"]):
            raise ValueError(
                f"valutazione: IP {ip!r} diverso da {episodio['ip_attaccante']!r} "
                f"per l'episodio {episodio['id_episodio']!r}"
            )
        path = str(riga.get("path", ""))
        richieste.append(
            RichiestaAttacco(
                id_episodio=str(episodio["id_episodio"]),
                timestamp_utc=timestamp,
                ip=ip,
                path=path,
            )
        )
        per_chiave_registro[(timestamp, ip, path)] = episodio

    for evento in sorted(
        eventi, key=lambda item: (item["timestamp_utc"], item["request_id"])
    ):
        user_agent = str(evento.get("user_agent", ""))
        episodio = per_ua.get(user_agent)
        timestamp = evento["timestamp_utc"]
        ip = str(evento["ip"])
        path = str(evento.get("path", ""))
        if episodio is None:
            episodio = per_chiave_registro.get((timestamp, ip, path))
            if episodio is None:
                continue
        if ip != str(episodio["ip_attaccante"]):
            raise ValueError(
                f"valutazione: richiesta d'attacco con IP {ip!r} diverso da "
                f"{episodio['ip_attaccante']!r} per {episodio['id_episodio']!r}"
            )
        richieste.append(
            RichiestaAttacco(
                id_episodio=str(episodio["id_episodio"]),
                timestamp_utc=timestamp,
                ip=ip,
                path=path,
                request_id=str(evento["request_id"]),
            )
        )

    richieste.sort(
        key=lambda richiesta: (
            richiesta.id_episodio,
            richiesta.timestamp_utc,
            richiesta.ip,
            richiesta.request_id or "",
            richiesta.path,
        )
    )
    return richieste


def carica_contesto(
    run: str,
    root: Path | None = None,
    config: dict[str, str] | None = None,
    *,
    con_attacchi: bool = True,
) -> ContestoRun:
    """Carica eventi (stessa pipeline di dataset.py), manifest e verità della run."""
    base = _base(root)
    cfg = _config(config, base)
    risultato = load_events(run, base, cfg)
    manifest = load_manifest(run, base, cfg)
    if not con_attacchi:
        return ContestoRun(
            run=run,
            eventi=risultato.events,
            manifest=manifest,
            ore=ore_normali(manifest, cfg),
            episodi=[],
            richieste=[],
        )
    episodi = carica_registro_attacchi(run, base, cfg)
    righe_richieste = carica_registro_richieste(run, base, cfg)
    richieste = _costruisci_richieste_attacco(
        run, risultato.events, episodi, righe_richieste
    )
    return ContestoRun(
        run=run,
        eventi=risultato.events,
        manifest=manifest,
        ore=ore_normali(manifest, cfg),
        episodi=episodi,
        richieste=richieste,
    )


def _richieste_per_episodio(
    richieste: list[RichiestaAttacco],
) -> dict[str, list[RichiestaAttacco]]:
    per_episodio: dict[str, list[RichiestaAttacco]] = {}
    for richiesta in richieste:
        per_episodio.setdefault(richiesta.id_episodio, []).append(richiesta)
    return per_episodio


def _chiave_allarme(allarme: Allarme) -> tuple[Any, ...]:
    return (
        allarme.timestamp_utc,
        allarme.ip,
        allarme.request_id,
        allarme.finestra_start or allarme.timestamp_utc,
        allarme.finestra_end or allarme.timestamp_utc,
        allarme.score,
    )


def raggruppa_incidenti(allarmi: list[Allarme], gap_sec: int) -> list[list[Allarme]]:
    """Gruppi massimali per IP con distanza tra allarmi consecutivi <= gap_sec."""
    if gap_sec < 0:
        raise ValueError(f"raggruppa_incidenti: gap negativo {gap_sec!r}")
    per_ip: dict[str, list[Allarme]] = {}
    for allarme in allarmi:
        per_ip.setdefault(allarme.ip, []).append(allarme)
    gruppi: list[list[Allarme]] = []
    for ip in sorted(per_ip):
        ordinati = sorted(per_ip[ip], key=_chiave_allarme)
        corrente = [ordinati[0]]
        for allarme in ordinati[1:]:
            distanza = (allarme.timestamp_utc - corrente[-1].timestamp_utc).total_seconds()
            if distanza <= gap_sec:
                corrente.append(allarme)
            else:
                gruppi.append(corrente)
                corrente = [allarme]
        gruppi.append(corrente)
    gruppi.sort(key=lambda gruppo: _chiave_allarme(gruppo[0]))
    return gruppi


def _allarme_copre_episodio(
    allarme: Allarme,
    episodio: dict[str, str],
    richieste_ep: list[RichiestaAttacco] | None = None,
) -> bool:
    """Vero se l'allarme copre una richiesta d'attacco dell'episodio (stesso IP)."""
    ip_attaccante = str(episodio["ip_attaccante"])
    if allarme.ip != ip_attaccante:
        return False
    inizio = parse_utc(episodio["inizio_utc"])
    fine = parse_utc(episodio["fine_utc"])
    finestra = allarme.finestra_start is not None and allarme.finestra_end is not None
    if richieste_ep:
        if finestra:
            return any(
                richiesta.ip == ip_attaccante
                and allarme.finestra_start <= richiesta.timestamp_utc <= allarme.finestra_end
                for richiesta in richieste_ep
            )
        return any(
            richiesta.ip == ip_attaccante
            and (
                (
                    allarme.request_id
                    and richiesta.request_id is not None
                    and allarme.request_id == richiesta.request_id
                )
                # Uguaglianza di timestamp solo se almeno un request_id manca:
                # con entrambi noti, due richieste nello stesso secondo sono distinte.
                or (
                    (not allarme.request_id or richiesta.request_id is None)
                    and allarme.timestamp_utc == richiesta.timestamp_utc
                )
            )
            for richiesta in richieste_ep
        )
    # Fallback senza registro richieste: l'intervallo dell'episodio è la copertura.
    if finestra:
        return allarme.finestra_start <= fine and allarme.finestra_end >= inizio
    return inizio <= allarme.timestamp_utc <= fine


def _allarme_e_attacco(
    allarme: Allarme,
    episodi: list[dict[str, str]],
    richieste_per_ep: dict[str, list[RichiestaAttacco]],
) -> bool:
    return any(
        _allarme_copre_episodio(
            allarme, episodio, richieste_per_ep.get(str(episodio["id_episodio"]))
        )
        for episodio in episodi
    )


def _evento_e_attacco(
    evento: dict[str, Any],
    ua_episodi: set[str],
    chiavi_registro: set[tuple[datetime, str, str]],
) -> bool:
    if str(evento.get("user_agent", "")) in ua_episodi:
        return True
    return (
        evento["timestamp_utc"],
        str(evento["ip"]),
        str(evento.get("path", "")),
    ) in chiavi_registro


def _episodio_rilevato(
    allarmi: list[Allarme],
    episodio: dict[str, str],
    richieste_ep: list[RichiestaAttacco] | None,
) -> tuple[bool, float | None]:
    coprenti = [
        allarme
        for allarme in allarmi
        if _allarme_copre_episodio(allarme, episodio, richieste_ep)
    ]
    if not coprenti:
        return False, None
    primo = min(allarme.timestamp_utc for allarme in coprenti)
    inizio = parse_utc(episodio["inizio_utc"])
    return True, (primo - inizio).total_seconds()


def valuta_run(
    allarmi: list[Allarme], contesto: ContestoRun, config: dict[str, str]
) -> dict[str, Any]:
    """Metriche D28 di una singola run: incidenti, recall per episodio, ritardo."""
    gap_sec = int(config["INCIDENT_GAP_SEC"])
    richieste_per_ep = _richieste_per_episodio(contesto.richieste)
    episodi_valutati: list[dict[str, Any]] = []
    for episodio in contesto.episodi:
        id_episodio = str(episodio["id_episodio"])
        rilevato, ritardo = _episodio_rilevato(
            allarmi, episodio, richieste_per_ep.get(id_episodio)
        )
        episodi_valutati.append(
            {
                "run": contesto.run,
                "id_episodio": id_episodio,
                "difficolta": str(episodio.get("difficolta", "")),
                "famiglia": str(episodio.get("famiglia", "")),
                "categoria_owasp": str(episodio.get("categoria_owasp", "")),
                "rilevato": rilevato,
                "ritardo": ritardo,
            }
        )

    gruppi = raggruppa_incidenti(allarmi, gap_sec)
    incidenti_veri = sum(
        1
        for gruppo in gruppi
        if any(_allarme_e_attacco(a, contesto.episodi, richieste_per_ep) for a in gruppo)
    )
    falsi_allarmi = sum(
        1
        for allarme in allarmi
        if not _allarme_e_attacco(allarme, contesto.episodi, richieste_per_ep)
    )

    ua_episodi = {_ua_episodio(contesto.run, ep) for ep in contesto.episodi}
    chiavi_registro = {
        (richiesta.timestamp_utc, richiesta.ip, richiesta.path)
        for richiesta in contesto.richieste
    }
    richieste_attacco_log = sum(
        1
        for evento in contesto.eventi
        if _evento_e_attacco(evento, ua_episodi, chiavi_registro)
    )
    richieste_normali = max(0, len(contesto.eventi) - richieste_attacco_log)

    return {
        "run": contesto.run,
        "ore": contesto.ore,
        "allarmi": len(allarmi),
        "incidenti": len(gruppi),
        "incidenti_veri": incidenti_veri,
        "incidenti_falsi": len(gruppi) - incidenti_veri,
        "allarmi_falsi": falsi_allarmi,
        "richieste_normali": richieste_normali,
        "episodi_valutati": episodi_valutati,
    }


def _riepilogo_episodi(episodi: list[dict[str, Any]]) -> dict[str, Any]:
    if not episodi:
        return {
            "recall_episodio": 0.0,
            "recall_tier": {},
            "recall_famiglia": {},
            "recall_categoria": {},
            "ritardo_medio": 0.0,
        }
    rilevati = [episodio for episodio in episodi if episodio["rilevato"]]
    ritardi = [float(episodio["ritardo"]) for episodio in rilevati]
    tier: dict[str, list[bool]] = {}
    famiglia: dict[str, list[bool]] = {}
    categoria: dict[str, list[bool]] = {}
    for episodio in episodi:
        tier.setdefault(episodio["difficolta"], []).append(bool(episodio["rilevato"]))
        famiglia.setdefault(episodio["famiglia"], []).append(bool(episodio["rilevato"]))
        categoria.setdefault(episodio["categoria_owasp"], []).append(
            bool(episodio["rilevato"])
        )
    ordine_tier = sorted(
        tier,
        key=lambda nome: (
            ORDINE_DIFFICOLTA.index(nome) if nome in ORDINE_DIFFICOLTA else len(ORDINE_DIFFICOLTA),
            nome,
        ),
    )
    return {
        "recall_episodio": len(rilevati) / len(episodi),
        "recall_tier": {nome: sum(tier[nome]) / len(tier[nome]) for nome in ordine_tier},
        "recall_famiglia": {
            nome: sum(famiglia[nome]) / len(famiglia[nome]) for nome in sorted(famiglia)
        },
        "recall_categoria": {
            nome: sum(categoria[nome]) / len(categoria[nome])
            for nome in sorted(categoria)
        },
        "ritardo_medio": sum(ritardi) / len(ritardi) if ritardi else 0.0,
    }


def aggrega_run(risultati_run: list[dict[str, Any]], config: dict[str, str]) -> dict[str, Any]:
    """Metriche polate su più run (es. test1..3): ore e incidenti si sommano."""
    if not risultati_run:
        raise ValueError("aggrega_run: nessuna run da aggregare")
    ore = sum(float(riga["ore"]) for riga in risultati_run)
    if ore <= 0:
        raise ValueError("aggrega_run: ore normali non positive")
    allarmi = sum(int(riga["allarmi"]) for riga in risultati_run)
    incidenti = sum(int(riga["incidenti"]) for riga in risultati_run)
    incidenti_veri = sum(int(riga["incidenti_veri"]) for riga in risultati_run)
    incidenti_falsi = sum(int(riga["incidenti_falsi"]) for riga in risultati_run)
    allarmi_falsi = sum(int(riga["allarmi_falsi"]) for riga in risultati_run)
    normali = sum(int(riga["richieste_normali"]) for riga in risultati_run)
    episodi = [
        episodio
        for riga in risultati_run
        for episodio in riga["episodi_valutati"]
    ]
    episodi.sort(key=lambda episodio: (episodio["run"], episodio["id_episodio"]))
    riepilogo = _riepilogo_episodi(episodi)
    return {
        "ore": ore,
        "allarmi": allarmi,
        "incidenti": incidenti,
        "incidenti_veri": incidenti_veri,
        "incidenti_falsi": incidenti_falsi,
        "allarmi_falsi": allarmi_falsi,
        "richieste_normali": normali,
        "falsi_incidenti_ora": incidenti_falsi / ore,
        "falsi_allarmi_ora": allarmi_falsi / ore,
        "precision_incidenti": (
            incidenti_veri / incidenti if incidenti else 1.0
        ),
        "allarmi_per_1000_richieste_normali": (
            allarmi / normali * 1000.0 if normali else 0.0
        ),
        "episodi_valutati": episodi,
        **riepilogo,
    }


def filtra_candidati(candidati: list[Allarme], soglia: float) -> list[Allarme]:
    """Applica una soglia (score > soglia) a candidati già calcolati."""
    return [
        replace(
            allarme,
            valori_normali={**allarme.valori_normali, "soglia": soglia},
        )
        for allarme in candidati
        if allarme.score > soglia
    ]


def scegli_punto_operativo(
    candidati_val: list[Allarme],
    contesto_val: ContestoRun,
    config: dict[str, str],
) -> dict[str, Any]:
    """Soglia più sensibile su val normale che rispetta il budget di falsi incidenti/ora."""
    if not candidati_val:
        raise ValueError("scegli_punto_operativo: val senza candidati")
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    gap_sec = int(config["INCIDENT_GAP_SEC"])
    soglie = sorted({float(allarme.score) for allarme in candidati_val})
    for soglia in soglie:
        allarmi = [a for a in candidati_val if a.score > soglia]
        incidenti = raggruppa_incidenti(allarmi, gap_sec)
        falsi_ora = len(incidenti) / contesto_val.ore
        if falsi_ora <= budget:
            return {
                "tipo": "calibrato_su_val",
                "soglia": float(soglia),
                "falsi_incidenti_ora_val": falsi_ora,
                "allarmi_val": len(allarmi),
                "budget": budget,
            }
    # La soglia massima produce zero allarmi, quindi il ciclo trova sempre un punto.
    raise ValueError("scegli_punto_operativo: nessuna soglia entro budget")


def punto_operativo_regola_fissa(
    allarmi_val: list[Allarme],
    contesto_val: ContestoRun,
    config: dict[str, str],
    motivo: str,
) -> dict[str, Any]:
    """Punto operativo non regolabile (es. T0): dichiara la regola e misura il budget."""
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    gap_sec = int(config["INCIDENT_GAP_SEC"])
    incidenti = raggruppa_incidenti(allarmi_val, gap_sec)
    falsi_ora = len(incidenti) / contesto_val.ore
    return {
        "tipo": "regola_fissa",
        "motivo": motivo,
        "soglia": float(config["T0_MAD_K"]),
        "falsi_incidenti_ora_val": falsi_ora,
        "allarmi_val": len(allarmi_val),
        "budget": budget,
    }


def _valori_percentili(config: dict[str, str]) -> list[float]:
    """Griglia percentili già prevista da config.env: nessun numero cablato."""
    chiave = "SWEEP_TB_VAL_PERCENTILE"
    if chiave not in config:
        raise KeyError(f"valutazione: chiave di configurazione mancante: {chiave}")
    valori = [float(voce.strip()) for voce in config[chiave].split(",") if voce.strip()]
    if not valori:
        raise ValueError("valutazione: griglia percentili curva vuota")
    return sorted(set(valori))


def calcola_curva(
    candidati_val: list[Allarme],
    candidati_test_per_run: list[list[Allarme]],
    contesti_test: list[ContestoRun],
    config: dict[str, str],
) -> list[dict[str, Any]]:
    """Curva recall–falsi incidenti/ora per tier a soglie calibrate su val."""
    if len(candidati_test_per_run) != len(contesti_test):
        raise ValueError("calcola_curva: candidati e contesti test disallineati")
    punteggi_val = [float(allarme.score) for allarme in candidati_val]
    punti: list[dict[str, Any]] = []
    for percentile in _valori_percentili(config):
        soglia = arrotonda_score(calibra_soglia(punteggi_val, percentile), config)
        risultati_run = [
            valuta_run(filtra_candidati(candidati, soglia), contesto, config)
            for candidati, contesto in zip(candidati_test_per_run, contesti_test)
        ]
        metriche = aggrega_run(risultati_run, config)
        punti.append(
            {
                "percentile": percentile,
                "soglia": soglia,
                "falsi_incidenti_ora": metriche["falsi_incidenti_ora"],
                "recall_tier": metriche["recall_tier"],
            }
        )
    return punti


def bootstrap_appaiato(
    episodi: list[dict[str, Any]],
    config: dict[str, str],
    modalita: str,
) -> dict[str, Any]:
    """Bootstrap appaiato sugli episodi per hard o macro (seed e B da config.env)."""
    if modalita not in ("hard", "macro"):
        raise ValueError(f"bootstrap_appaiato: modalita non valida {modalita!r}")
    if not episodi:
        raise ValueError("bootstrap_appaiato: nessun episodio")
    if modalita == "hard":
        unita = [episodio for episodio in episodi if episodio["difficolta"] == "difficile"]
    else:
        unita = [episodio for episodio in episodi if episodio["difficolta"] in ORDINE_DIFFICOLTA]
    if not unita:
        raise ValueError(f"bootstrap_appaiato: nessun episodio per {modalita}")

    def statistica(campione: list[dict[str, Any]]) -> float:
        def recall(nome: str, filtro: list[dict[str, Any]]) -> float:
            if not filtro:
                return 0.0
            return sum(1.0 for ep in filtro if ep[nome]) / len(filtro)

        if modalita == "hard":
            ibrido = recall("ibrido", campione)
            baseline = max(recall("T0", campione), recall("A", campione))
            return ibrido - baseline
        # Macro: media delle recall per difficoltà; unica definizione usata anche
        # nel criterio, così test e bootstrap misurano la stessa cosa.
        tier_presenti = [
            nome
            for nome in ORDINE_DIFFICOLTA
            if any(ep["difficolta"] == nome for ep in campione)
        ]

        def macro(nome: str) -> float:
            valori = [
                recall(nome, [ep for ep in campione if ep["difficolta"] == nome_tier])
                for nome_tier in tier_presenti
            ]
            return sum(valori) / len(valori) if valori else 0.0

        return macro("ibrido") - max(macro("T0"), macro("A"))

    seed = int(config["SEED_BOOTSTRAP"])
    resamples = int(config["BOOTSTRAP_RESAMPLES"])
    alpha = float(config["BOOTSTRAP_ALPHA"])
    if resamples <= 0:
        raise ValueError("bootstrap_appaiato: BOOTSTRAP_RESAMPLES non positivo")
    rng = random.Random(seed)
    delta_osservato = statistica(unita)
    deltas: list[float] = []
    for _ in range(resamples):
        indici = [rng.randrange(len(unita)) for _ in unita]
        deltas.append(statistica([unita[indice] for indice in indici]))
    deltas_ordinati = sorted(deltas)
    ic_inf = calibra_soglia(deltas_ordinati, alpha / 2.0 * 100.0)
    ic_sup = calibra_soglia(deltas_ordinati, (1.0 - alpha / 2.0) * 100.0)
    p_value = sum(1 for delta in deltas if delta <= 0.0) / len(deltas)
    return {
        "modalita": modalita,
        "delta": delta_osservato,
        "ic_inf": ic_inf,
        "ic_sup": ic_sup,
        "p_value": p_value,
        "n_episodi": len(unita),
        "resamples": resamples,
        "seed": seed,
    }


def _recall_tier(metriche: dict[str, Any], tier: str) -> float:
    return float(metriche.get("recall_tier", {}).get(tier, 0.0))


def verifica_criteri(
    metriche: dict[str, dict[str, Any]],
    bootstrap_hard: dict[str, Any],
    bootstrap_macro: dict[str, Any],
    config: dict[str, str],
) -> dict[str, Any]:
    """Verifica e restituisce i criteri D28 sui rilevatori T0, A, ibrido."""
    ibrido = metriche["ibrido"]
    max_hard = max(
        _recall_tier(metriche["T0"], "difficile"),
        _recall_tier(metriche["A"], "difficile"),
    )
    delta_hard = _recall_tier(ibrido, "difficile") - max_hard
    margine_hard = float(config["MARGINE_HARD_MIN"])

    def macro(nome: str) -> float:
        valori = [
            _recall_tier(metriche[nome], tier)
            for tier in ORDINE_DIFFICOLTA
            if tier in metriche[nome].get("recall_tier", {})
        ]
        return sum(valori) / len(valori) if valori else 0.0

    delta_macro = macro("ibrido") - max(macro("T0"), macro("A"))
    margine_macro = float(config["MARGINE_MACRO_MIN"])
    degrado_max = float(config["DEGRADO_MAX"])
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])

    criteri: dict[str, Any] = {
        "hard": {
            "delta": delta_hard,
            "soglia": margine_hard,
            "esito": delta_hard >= margine_hard,
            "bootstrap": bootstrap_hard,
        },
        "macro": {
            "delta": delta_macro,
            "soglia": margine_macro,
            "esito": delta_macro >= margine_macro,
            "bootstrap": bootstrap_macro,
        },
        "easy": {
            "delta": _recall_tier(ibrido, "facile")
            - _recall_tier(metriche["A"], "facile"),
            "soglia": -degrado_max,
            "esito": _recall_tier(ibrido, "facile")
            >= _recall_tier(metriche["A"], "facile") - degrado_max,
        },
        "medium": {
            "delta": _recall_tier(ibrido, "media")
            - _recall_tier(metriche["A"], "media"),
            "soglia": -degrado_max,
            "esito": _recall_tier(ibrido, "media")
            >= _recall_tier(metriche["A"], "media") - degrado_max,
        },
        "budget": {
            "soglia": budget,
            "per_rilevatore": {
                nome: float(metriche[nome]["falsi_incidenti_ora"]) <= budget
                for nome in metriche
            },
            # D28: il budget vincola il rilevatore proposto ibrido (T0 ha regola fissa).
            "esito": float(ibrido["falsi_incidenti_ora"]) <= budget,
        },
    }
    return criteri


def _episodi_appaiati(
    metriche_per_rilevatore: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    base: dict[tuple[str, str], dict[str, Any]] = {}
    for nome, metriche in metriche_per_rilevatore.items():
        for episodio in metriche.get("episodi_valutati", []):
            chiave = (episodio["run"], episodio["id_episodio"])
            voce = base.setdefault(
                chiave,
                {
                    "run": episodio["run"],
                    "id_episodio": episodio["id_episodio"],
                    "difficolta": episodio["difficolta"],
                    "famiglia": episodio["famiglia"],
                    "categoria_owasp": episodio["categoria_owasp"],
                },
            )
            voce[nome] = bool(episodio["rilevato"])
    episodi = [base[chiave] for chiave in sorted(base)]
    for nome in metriche_per_rilevatore:
        for episodio in episodi:
            episodio.setdefault(nome, False)
    return episodi


def _testo_richiesta_evento(evento: dict[str, Any]) -> str:
    metodo = str(evento.get("method", "")).strip()
    uri = str(evento.get("raw_uri") or evento.get("path") or "").strip()
    testo = f"{metodo} {uri}".strip()
    return testo or str(evento.get("request_id", "richiesta sconosciuta"))


def _testo_richiesta_allarme(
    allarme: Allarme,
    eventi_per_id: dict[str, dict[str, Any]],
    eventi_per_ip: dict[str, list[dict[str, Any]]],
) -> str:
    if allarme.granularita == "richiesta":
        evento = eventi_per_id.get(allarme.request_id)
        if evento is not None:
            return _testo_richiesta_evento(evento)
        return f"request_id {allarme.request_id}" if allarme.request_id else "richiesta sconosciuta"
    eventi = eventi_per_ip.get(allarme.ip, [])
    if allarme.finestra_start is not None and allarme.finestra_end is not None:
        eventi = [
            evento
            for evento in eventi
            if allarme.finestra_start <= evento["timestamp_utc"] <= allarme.finestra_end
        ]
    distinte: list[str] = []
    for evento in eventi:
        testo = _testo_richiesta_evento(evento)
        if testo not in distinte:
            distinte.append(testo)
    if not distinte:
        return f"finestra dell'IP {allarme.ip} senza richieste nel log"
    prime = ", ".join(distinte[:3])
    if len(distinte) > 3:
        prime += f" (e altre {len(distinte) - 3} richieste distinte)"
    return f"{prime} — {len(eventi)} richieste nella finestra"


def scrivi_esempi_allarmi(
    risultati: dict[str, Any],
    test_contexts: list[ContestoRun],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Genera `results/allarmi_esempi.md` dagli allarmi e dagli episodi reali."""
    base = _base(root)
    rilevatori = risultati.get("rilevatori", {})
    esempi: list[dict[str, Any]] = []
    tipi: set[str] = set()
    for contesto in test_contexts:
        for episodio in contesto.episodi:
            tipo = str(episodio.get("tipo_attacco") or episodio.get("famiglia") or "")
            if tipo:
                tipi.add(tipo)
    nomi = sorted(rilevatori)
    for indice, contesto in enumerate(test_contexts):
        eventi = ordina_eventi(contesto.eventi)
        eventi_per_id = {str(evento["request_id"]): evento for evento in eventi}
        eventi_per_ip: dict[str, list[dict[str, Any]]] = {}
        for evento in eventi:
            eventi_per_ip.setdefault(str(evento["ip"]), []).append(evento)
        richieste_per_ep = _richieste_per_episodio(contesto.richieste)
        episodi_ordinati = sorted(
            contesto.episodi, key=lambda episodio: str(episodio["id_episodio"])
        )
        for nome in nomi:
            allarmi_per_run = rilevatori[nome].get("allarmi_test", [])
            if indice >= len(allarmi_per_run):
                continue
            for allarme in allarmi_per_run[indice]:
                coprenti = [
                    episodio
                    for episodio in episodi_ordinati
                    if _allarme_copre_episodio(
                        allarme,
                        episodio,
                        richieste_per_ep.get(str(episodio["id_episodio"])),
                    )
                ]
                if coprenti:
                    tipo = str(
                        coprenti[0].get("tipo_attacco")
                        or coprenti[0].get("famiglia")
                        or "non classificato"
                    )
                    attacco = True
                else:
                    tipo = ""
                    attacco = False
                esempi.append(
                    {
                        "allarme": allarme,
                        "richiesta": _testo_richiesta_allarme(
                            allarme, eventi_per_id, eventi_per_ip
                        ),
                        "attacco": attacco,
                        "tipo": tipo,
                        "run": contesto.run,
                        "rilevatore": nome,
                    }
                )
    percorso = base / config["RESULTS_DIR"] / spiegazione.NOME_FILE_ESEMPI
    return spiegazione.scrivi_esempi_allarmi(
        percorso, esempi, sorted(tipi), config
    )


def esegui_valutazione(
    config: dict[str, str] | None = None, root: Path | None = None
) -> dict[str, Any]:
    """Esegue la valutazione D28 su test1..3 (polati) e challenge; genera tabelle."""
    base = _base(root)
    cfg = _config(config, base)

    train_events: list[dict[str, Any]] = []
    for run in lista_run(cfg, "RUNS_TRAIN"):
        train_events.extend(load_events(run, base, cfg).events)
    val_events: list[dict[str, Any]] = []
    val_ore = 0.0
    for run in lista_run(cfg, "RUNS_VAL"):
        risultato_val = load_events(run, base, cfg)
        val_events.extend(risultato_val.events)
        val_ore += ore_normali(load_manifest(run, base, cfg), cfg)
    val_context = ContestoRun(
        run=",".join(lista_run(cfg, "RUNS_VAL")),
        eventi=val_events,
        manifest={},
        ore=val_ore,
        episodi=[],
        richieste=[],
    )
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
        "curve": {},
        "bootstrap": {},
        "criteri": {},
    }

    for nome, nome_modulo, modulo in RILEVATORI_MATRICE:
        if hasattr(modulo, "punteggi"):
            candidati_val, _ = modulo.punteggi(train_events, val_events, [], cfg)
            punto = scegli_punto_operativo(candidati_val, val_context, cfg)
            candidati_test: list[list[Allarme]] = []
            for contesto in test_contexts:
                _, candidati = modulo.punteggi(
                    train_events, val_events, contesto.eventi, cfg
                )
                candidati_test.append(candidati)
            allarmi_test = [
                filtra_candidati(candidati, punto["soglia"])
                for candidati in candidati_test
            ]
            candidati_challenge: list[list[Allarme]] = []
            for contesto in challenge_contexts:
                _, candidati = modulo.punteggi(
                    train_events, val_events, contesto.eventi, cfg
                )
                candidati_challenge.append(candidati)
            allarmi_challenge = [
                filtra_candidati(candidati, punto["soglia"])
                for candidati in candidati_challenge
            ]
        else:
            allarmi_val = modulo.rileva(train_events, val_events, val_events, cfg)
            punto = punto_operativo_regola_fissa(
                allarmi_val,
                val_context,
                cfg,
                "regola fissa >K MAD: non regolabile su val",
            )
            candidati_test = []
            allarmi_test = [
                modulo.rileva(train_events, val_events, contesto.eventi, cfg)
                for contesto in test_contexts
            ]
            candidati_challenge = []
            allarmi_challenge = [
                modulo.rileva(train_events, val_events, contesto.eventi, cfg)
                for contesto in challenge_contexts
            ]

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

        if candidati_test:
            risultati["curve"][nome] = calcola_curva(
                candidati_val, candidati_test, test_contexts, cfg
            )
        else:
            risultati["curve"][nome] = [
                {
                    "percentile": None,
                    "soglia": punto["soglia"],
                    "falsi_incidenti_ora": metriche_test["falsi_incidenti_ora"],
                    "recall_tier": metriche_test["recall_tier"],
                    "regola_fissa": True,
                }
            ]

    episodi_appaiati = _episodi_appaiati(risultati["metriche_test"])
    risultati["episodi_appaiati"] = episodi_appaiati
    bootstrap_hard = bootstrap_appaiato(episodi_appaiati, cfg, "hard")
    bootstrap_macro = bootstrap_appaiato(episodi_appaiati, cfg, "macro")
    risultati["bootstrap"] = {"hard": bootstrap_hard, "macro": bootstrap_macro}
    risultati["criteri"] = verifica_criteri(
        risultati["metriche_test"], bootstrap_hard, bootstrap_macro, cfg
    )
    risultati["tabella_valutazione"] = str(
        scrivi_tabella_valutazione(risultati, cfg, base)
    )
    risultati["tabella_confronto"] = str(
        scrivi_tabella_confronto(risultati, cfg, base)
    )
    risultati["allarmi_esempi"] = str(
        scrivi_esempi_allarmi(risultati, test_contexts, cfg, base)
    )
    return risultati


def _fmt(valore: Any, config: dict[str, str]) -> str:
    decimali = int(config.get("SCORE_DECIMAL_PLACES", "4"))
    if isinstance(valore, bool):
        return "sì" if valore else "no"
    if valore is None:
        return "—"
    if isinstance(valore, int):
        return str(valore)
    if isinstance(valore, float):
        return f"{valore:.{decimali}f}"
    return str(valore)


def _righe_criteri(criteri: dict[str, Any], config: dict[str, str]) -> list[str]:
    righe = ["| criterio | valore | soglia | esito |", "| --- | --- | --- | --- |"]
    for nome in ("hard", "macro", "easy", "medium"):
        voce = criteri[nome]
        righe.append(
            f"| {nome} | {_fmt(float(voce['delta']), config)} | "
            f"{_fmt(float(voce['soglia']), config)} | {_fmt(bool(voce['esito']), config)} |"
        )
    budget = criteri["budget"]
    dettaglio = ", ".join(
        f"{nome}={'ok' if esito else 'fuori'}"
        for nome, esito in sorted(budget["per_rilevatore"].items())
    )
    righe.append(
        f"| budget falsi incidenti/ora | {dettaglio} | "
        f"<= {_fmt(float(budget['soglia']), config)} | "
        f"{_fmt(bool(budget['esito']), config)} |"
    )
    return righe


def _righe_bootstrap(bootstrap: dict[str, Any], config: dict[str, str]) -> list[str]:
    righe = [
        "| modalità | delta | IC inf | IC sup | p-value | episodi |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for modalita in ("hard", "macro"):
        voce = bootstrap[modalita]
        righe.append(
            f"| {modalita} | {_fmt(float(voce['delta']), config)} | "
            f"{_fmt(float(voce['ic_inf']), config)} | "
            f"{_fmt(float(voce['ic_sup']), config)} | "
            f"{_fmt(float(voce['p_value']), config)} | {voce['n_episodi']} |"
        )
    return righe


def scrivi_tabella_valutazione(
    risultati: dict[str, Any], config: dict[str, str], root: Path | None = None
) -> Path:
    """Scrive `results/tabella_valutazione.md` da dati reali (nessun numero a mano)."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / "tabella_valutazione.md"
    righe = [
        "# Tabella di valutazione (D28)",
        "",
        "| rilevatore | punto operativo | falsi incidenti/ora | falsi incidenti/ora val | "
        "entro budget | precision incidenti | allarmi/1000 richieste normali | "
        "recall episodi | ritardo medio (s) | falsi allarmi/ora (D22) | spiegabilità |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    for nome, _modulo, _ in RILEVATORI_MATRICE:
        metriche = risultati["metriche_test"][nome]
        punto = risultati["rilevatori"][nome]["punto_operativo"]
        spiegabile, motivo = risultati["rilevatori"][nome]["spiegabilita"]
        descrizione = (
            f"{punto['tipo']} soglia={_fmt(float(punto['soglia']), config)}"
        )
        if punto["tipo"] == "regola_fissa":
            descrizione = f"regola fissa soglia={_fmt(float(punto['soglia']), config)} ({punto['motivo']})"
        righe.append(
            f"| {nome} | {descrizione} | "
            f"{_fmt(float(metriche['falsi_incidenti_ora']), config)} | "
            f"{_fmt(float(punto['falsi_incidenti_ora_val']), config)} | "
            f"{_fmt(bool(metriche['falsi_incidenti_ora'] <= budget), config)} | "
            f"{_fmt(float(metriche['precision_incidenti']), config)} | "
            f"{_fmt(float(metriche['allarmi_per_1000_richieste_normali']), config)} | "
            f"{_fmt(float(metriche['recall_episodio']), config)} | "
            f"{_fmt(float(metriche['ritardo_medio']), config)} | "
            f"{_fmt(float(metriche['falsi_allarmi_ora']), config)} | "
            f"{'sì' if spiegabile else 'no'} ({motivo}) |"
        )
    righe.extend(["", "## Criteri D28", ""])
    righe.extend(_righe_criteri(risultati["criteri"], config))
    righe.extend(["", "## Bootstrap appaiato sugli episodi", ""])
    righe.extend(_righe_bootstrap(risultati["bootstrap"], config))
    righe.append(
        f"\nSeed bootstrap={config['SEED_BOOTSTRAP']}, "
        f"resample={config['BOOTSTRAP_RESAMPLES']}, "
        f"alpha={config['BOOTSTRAP_ALPHA']}."
    )
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def scrivi_tabella_confronto(
    risultati: dict[str, Any], config: dict[str, str], root: Path | None = None
) -> Path:
    """Scrive `results/tabella_confronto.md`: matrice 3×3, famiglie, challenge, curva."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / "tabella_confronto.md"
    metriche = risultati["metriche_test"]
    righe = [
        "# Confronto 3×3 rilevatore × difficoltà (D25–D28)",
        "",
        "## Matrice principale",
        "",
        "| rilevatore | facile | media | difficile | macro | falsi allarmi/ora (D22) |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for nome, _modulo, _ in RILEVATORI_MATRICE:
        tier = metriche[nome]["recall_tier"]
        valori = [
            float(tier.get(t, 0.0)) for t in ORDINE_DIFFICOLTA if t in tier
        ]
        macro = sum(valori) / len(valori) if valori else 0.0
        righe.append(
            f"| {nome} | "
            + " | ".join(_fmt(float(tier.get(t, 0.0)), config) for t in ORDINE_DIFFICOLTA)
            + f" | {_fmt(macro, config)} | "
            f"{_fmt(float(metriche[nome]['falsi_allarmi_ora']), config)} |"
        )
    righe.extend(["", "## Per famiglia", ""])
    # Le famiglie si ricavano dalle righe episodio; ordine alfabetico stabile.
    famiglie = sorted(
        {
            voce
            for nome in metriche
            for voce in metriche[nome]["recall_famiglia"]
        }
    )
    righe.append("| famiglia | " + " | ".join(n for n, _, _ in RILEVATORI_MATRICE) + " |")
    righe.append("| --- |" + " --- |" * len(RILEVATORI_MATRICE))
    for famiglia in famiglie:
        righe.append(
            f"| {famiglia} | "
            + " | ".join(
                _fmt(float(metriche[nome]["recall_famiglia"].get(famiglia, 0.0)), config)
                for nome, _, _ in RILEVATORI_MATRICE
            )
            + " |"
        )
    righe.extend(["", "## Challenge (appendice)", ""])
    challenge = risultati["metriche_challenge"]
    if any(challenge[nome] is not None for nome, _, _ in RILEVATORI_MATRICE):
        righe.append("| categoria OWASP | " + " | ".join(n for n, _, _ in RILEVATORI_MATRICE) + " |")
        righe.append("| --- |" + " --- |" * len(RILEVATORI_MATRICE))
        categorie = sorted(
            {
                voce
                for nome, _, _ in RILEVATORI_MATRICE
                if challenge[nome] is not None
                for voce in challenge[nome]["recall_categoria"]
            }
        )
        for categoria in categorie:
            righe.append(
                f"| {categoria} | "
                + " | ".join(
                    _fmt(
                        float(challenge[nome]["recall_categoria"].get(categoria, 0.0))
                        if challenge[nome] is not None
                        else 0.0,
                        config,
                    )
                    for nome, _, _ in RILEVATORI_MATRICE
                )
                + " |"
            )
        righe.append(
            "| *tutti* | "
            + " | ".join(
                _fmt(
                    float(challenge[nome]["recall_episodio"])
                    if challenge[nome] is not None
                    else 0.0,
                    config,
                )
                for nome, _, _ in RILEVATORI_MATRICE
            )
            + " |"
        )
    else:
        righe.append("Nessuna run challenge configurata.")
    righe.extend(["", "## Curva recall–falsi incidenti/ora per tier", ""])
    righe.append(
        "| rilevatore | percentile | soglia | falsi incidenti/ora | "
        "recall facile | recall media | recall difficile |"
    )
    righe.append("| --- | --- | --- | --- | --- | --- | --- |")
    for nome, _modulo, _ in RILEVATORI_MATRICE:
        for punto in risultati["curve"][nome]:
            tier = punto["recall_tier"]
            percentile = (
                "regola fissa"
                if punto.get("regola_fissa")
                else _fmt(float(punto["percentile"]), config)
            )
            righe.append(
                f"| {nome} | {percentile} | {_fmt(float(punto['soglia']), config)} | "
                f"{_fmt(float(punto['falsi_incidenti_ora']), config)} | "
                + " | ".join(
                    _fmt(float(tier.get(t, 0.0)), config) for t in ORDINE_DIFFICOLTA
                )
                + " |"
            )
    # D22 resta colonna secondaria: il vincitore è calcolato solo su FA/ora e recall.
    risultati_d22 = {
        nome: {
            "falsi_allarmi_ora": metriche[nome]["falsi_allarmi_ora"],
            "recall_episodio": metriche[nome]["recall_episodio"],
            "entro_budget": metriche[nome]["falsi_allarmi_ora"]
            <= float(config["MAX_FA_PER_HOUR"]),
            "ritardo": metriche[nome]["ritardo_medio"],
            "spiegabilita": risultati["rilevatori"][nome]["spiegabilita"][0],
        }
        for nome, _, _ in RILEVATORI_MATRICE
    }
    vincitore_d22 = scegli_vincitore(risultati_d22, config)
    righe.extend(
        [
            "",
            f"Colonna secondaria D22: vincitore={vincitore_d22 or 'nessuno'} "
            f"(budget FA/ora={config['MAX_FA_PER_HOUR']}).",
        ]
    )
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def stampa_criteri(risultati: dict[str, Any], config: dict[str, str]) -> None:
    """Stampa i criteri D28 verificati (usato dalla CLI)."""
    for riga in _righe_criteri(risultati["criteri"], config):
        print(riga)
    for riga in _righe_bootstrap(risultati["bootstrap"], config):
        print(riga)


# ---------------------------------------------------------------------------
# Compatibilità D22: metriche storiche senza prefissi IP (usate da sweep e
# dall'harness degli esperimenti). Il contratto D28 resta nelle funzioni sopra.

def carica_registro(
    root: Path | None = None,
    config: dict[str, str] | None = None,
    run: str = "test",
) -> list[dict[str, str]]:
    """Compatibilità: legge il registro attacchi della run indicata (default test)."""
    return carica_registro_attacchi(run, root, config)


def falsi_allarmi_per_ora(
    allarmi: list[Allarme],
    config: dict[str, str],
    root: Path | None = None,
    run: str = "test",
) -> float:
    """Compatibilità D22: allarmi che non coprono alcun episodio / ore normali."""
    base = _base(root)
    manifest = load_manifest(run, base, config)
    try:
        ore = ore_normali(manifest, config)
    except ValueError as exc:
        raise ValueError("falsi_allarmi_per_ora: manifest con durata non positiva") from exc
    episodi = carica_registro_attacchi(run, base, config)
    falsi = sum(
        1
        for allarme in allarmi
        if not any(_allarme_copre_episodio(allarme, episodio) for episodio in episodi)
    )
    return falsi / ore


def recall_per_episodio(
    allarmi: list[Allarme],
    episodi: list[dict[str, str]],
    config: dict[str, str],
    richieste: list[RichiestaAttacco] | None = None,
) -> float:
    """Quota di episodi coperti da almeno un allarme (matching per singolo episodio)."""
    if not episodi:
        raise ValueError("recall_per_episodio: registro attacchi vuoto")
    richieste_per_ep = _richieste_per_episodio(richieste or [])
    rilevati = 0
    for episodio in episodi:
        id_episodio = str(episodio.get("id_episodio", ""))
        if any(
            _allarme_copre_episodio(
                allarme, episodio, richieste_per_ep.get(id_episodio)
            )
            for allarme in allarmi
        ):
            rilevati += 1
    return rilevati / len(episodi)


def ritardo_medio(
    allarmi: list[Allarme],
    episodi: list[dict[str, str]],
    config: dict[str, str],
    richieste: list[RichiestaAttacco] | None = None,
) -> float:
    """Ritardo medio sui soli episodi rilevati (per finestra vale w_end)."""
    del config  # la firma storica lo riceve ma il ritardo non usa soglie
    if not episodi:
        return 0.0
    richieste_per_ep = _richieste_per_episodio(richieste or [])
    ritardi: list[float] = []
    for episodio in episodi:
        id_episodio = str(episodio.get("id_episodio", ""))
        rilevato, ritardo = _episodio_rilevato(
            allarmi, episodio, richieste_per_ep.get(id_episodio)
        )
        if rilevato and ritardo is not None:
            ritardi.append(ritardo)
    return sum(ritardi) / len(ritardi) if ritardi else 0.0


def spiegabilita(tentativo: str) -> tuple[bool, str]:
    """Restituisce (spiegabile, motivo) per il nome modulo/tentativo."""
    if tentativo not in _SPIEGABILITA:
        raise ValueError(f"spiegabilita: tentativo sconosciuto {tentativo!r}")
    return _SPIEGABILITA[tentativo]


def valuta(
    allarmi: list[Allarme],
    config: dict[str, str],
    root: Path | None = None,
    ritardo: float | None = None,
    spiegabile: bool | None = None,
    run: str = "test",
) -> dict[str, float | bool]:
    """Compatibilità D22: riepilogo per sweep e harness storici."""
    episodi = carica_registro_attacchi(run, root, config)
    falsi = falsi_allarmi_per_ora(allarmi, config, root, run)
    risultato: dict[str, float | bool] = {
        "falsi_allarmi_ora": falsi,
        "recall_episodio": recall_per_episodio(allarmi, episodi, config),
        "entro_budget": falsi <= float(config["MAX_FA_PER_HOUR"]),
    }
    if spiegabile is not None:
        risultato["ritardo"] = (
            ritardo
            if ritardo is not None
            else ritardo_medio(allarmi, episodi, config)
        )
        risultato["spiegabilita"] = bool(spiegabile)
    return risultato


def scegli_vincitore(
    risultati: dict[str, dict[str, float]], config: dict[str, str]
) -> str | None:
    """D22: recall massimo tra chi è entro budget, altrimenti FA/ora minimo."""
    if not risultati:
        return None
    chiavi = sorted(risultati)
    budget = float(config["MAX_FA_PER_HOUR"])

    def entro(chiave: str) -> bool:
        riga = risultati[chiave]
        if "entro_budget" in riga:
            return bool(riga["entro_budget"])
        return riga["falsi_allarmi_ora"] <= budget

    idonei = [chiave for chiave in chiavi if entro(chiave)]
    if not idonei:
        return min(chiavi, key=lambda chiave: risultati[chiave]["falsi_allarmi_ora"])
    completo = all(
        "ritardo" in risultati[chiave] and "spiegabilita" in risultati[chiave]
        for chiave in idonei
    )

    def priorita(chiave: str) -> tuple[float, float, float]:
        riga = risultati[chiave]
        recall = -float(riga["recall_episodio"])
        if not completo:
            return (recall, 0.0, 0.0)
        spiegabile = 0.0 if riga["spiegabilita"] else 1.0
        return (recall, float(riga["ritardo"]), spiegabile)

    return min(idonei, key=priorita)


def main() -> int:
    base = ROOT
    config = load_config(base / "config.env")
    risultati = esegui_valutazione(config, base)
    stampa_criteri(risultati, config)
    print(risultati["tabella_valutazione"])
    print(risultati["tabella_confronto"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
