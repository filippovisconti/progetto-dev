#!/usr/bin/env python3
"""Metriche condivise: unico modulo autorizzato a leggere il registro attacchi."""
from __future__ import annotations

import csv
import json
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src import (
    tentativo0_soglia,
    tentativo_a_caratteri,
    tentativo_b_iforest,
    tentativo_c_sequenze,
)
from src.dataset import load_config, load_events, parse_duration, parse_utc
from src.rilevatori_comuni import Allarme

# Ordine fisso dei tentativi: nessun set iterato, tabelle e aggregazioni stabili.
# `tentativo_b_iforest` importa sklearn solo dentro `rileva`, quindi importare
# il modulo è sicuro anche negli ambienti locali senza sklearn installato.
_MODULI: tuple[tuple[str, Any], ...] = (
    ("tentativo0_soglia", tentativo0_soglia),
    ("tentativo_a_caratteri", tentativo_a_caratteri),
    ("tentativo_b_iforest", tentativo_b_iforest),
    ("tentativo_c_sequenze", tentativo_c_sequenze),
)

# Motivazioni di spiegabilità: costanti testuali, nessun numero e nessun
# parametro letto da config.env, così non variano tra PC o tra esecuzioni.
_SPIEGABILITA: dict[str, tuple[bool, str]] = {
    "tentativo0_soglia": (True, "soglia MAD sulla lunghezza URI"),
    "tentativo_a_caratteri": (True, "contributo dei caratteri per parametro"),
    "tentativo_b_iforest": (
        False,
        "score di Isolation Forest senza contributo per feature",
    ),
    "tentativo_c_sequenze": (True, "conteggio endpoint interni e path mai visti"),
}


def carica_registro(root: Path | None = None) -> list[dict[str, str]]:
    """Legge il registro degli episodi; solo questo modulo può accedervi."""
    base = root if root is not None else Path(__file__).resolve().parent.parent
    config = load_config(base / "config.env")
    percorso = base / config["DATA_DIR"] / config["ATTACK_LOG_FILE"]
    with percorso.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _e_ip_attaccante(ip: str, config: dict[str, str]) -> bool:
    """Riconosce l'IP d'attacco dal prefisso: copre il pool senza elencarne gli IP."""
    return ip.startswith(config["ATTACKER_IP_PREFIX"])


def falsi_allarmi_per_ora(
    allarmi: list[Allarme], config: dict[str, str], root: Path | None = None
) -> float:
    """Conta gli allarmi fuori dal pool d'attacco per ora di durata della run test."""
    base = root if root is not None else Path(__file__).resolve().parent.parent
    manifest = json.loads(
        (base / config["RESULTS_DIR"] / "run_test.json").read_text(encoding="utf-8")
    )
    # Il denominatore è il traffico normale; dataset.load_events scarta già
    # il warmup dagli eventi, quindi va scartato anche dalle ore della run.
    inizio = parse_utc(manifest["start_run_utc"]) + timedelta(
        seconds=parse_duration(config[f"WARMUP_DURATION_{manifest['profile'].upper()}"])
    )
    fine = parse_utc(manifest["end_run_utc"])
    ore = (fine - inizio) / timedelta(hours=1)
    if ore <= 0:
        raise ValueError("falsi_allarmi_per_ora: manifest con durata non positiva")
    falsi = sum(1 for allarme in allarmi if not _e_ip_attaccante(allarme.ip, config))
    return falsi / ore


def _allarme_copre_episodio(
    allarme: Allarme,
    inizio: datetime,
    fine: datetime,
    ip_attaccante: str,
    config: dict[str, str],
    ip_esatto: bool = False,
) -> bool:
    """Vero se l'allarme è d'attacco e copre l'episodio (finestra o richiesta puntuale)."""
    # Di default D22 accetta il prefisso d'attacco; in modalità esatta serve
    # l'IP identico: il prefisso da solo gonfierebbe il recall diagnostico.
    ip_corrisponde = allarme.ip == ip_attaccante or (
        not ip_esatto and _e_ip_attaccante(allarme.ip, config)
    )
    return ip_corrisponde and (
        (
            allarme.finestra_start is not None
            and allarme.finestra_end is not None
            and allarme.finestra_start <= fine
            and allarme.finestra_end >= inizio
        )
        or (
            allarme.finestra_start is None
            and allarme.finestra_end is None
            and inizio <= allarme.timestamp_utc <= fine
        )
    )


def recall_per_episodio(
    allarmi: list[Allarme],
    episodi: list[dict[str, str]],
    config: dict[str, str],
    ip_esatto: bool = False,
) -> float:
    """Frazione di episodi con un allarme d'attacco dentro il loro intervallo.

    Con `ip_esatto=True` l'IP dell'allarme deve essere identico a
    `ip_attaccante`; la regola di sovrapposizione temporale resta la stessa.
    """
    if not episodi:
        raise ValueError("recall_per_episodio: registro attacchi vuoto")
    rilevati = 0
    for episodio in episodi:
        inizio = parse_utc(episodio["inizio_utc"])
        fine = parse_utc(episodio["fine_utc"])
        ip_attaccante = episodio["ip_attaccante"]
        # B/C: la finestra semichiusa [start, end) si sovrappone all'episodio,
        # T0/A restano puntuali su timestamp_utc; il ritardo per B/C usa
        # comunque timestamp_utc = w_end.
        if any(
            _allarme_copre_episodio(
                allarme, inizio, fine, ip_attaccante, config, ip_esatto
            )
            for allarme in allarmi
        ):
            rilevati += 1
    return rilevati / len(episodi)


def ritardo_medio(
    allarmi: list[Allarme],
    episodi: list[dict[str, str]],
    config: dict[str, str],
) -> float:
    """Ritardo medio in secondi tra inizio episodio e primo allarme che lo copre.

    Per B/C `timestamp_utc` è `w_end` (D22): la misura parte dalla fine della
    finestra, cioè dal momento in cui il rilevatore segnala l'anomalia.
    """
    ritardi: list[float] = []
    for episodio in episodi:
        inizio = parse_utc(episodio["inizio_utc"])
        fine = parse_utc(episodio["fine_utc"])
        ip_attaccante = episodio["ip_attaccante"]
        coprenti = [
            allarme
            for allarme in allarmi
            if _allarme_copre_episodio(allarme, inizio, fine, ip_attaccante, config)
        ]
        if not coprenti:
            continue
        primo = min(coprenti, key=lambda allarme: allarme.timestamp_utc)
        ritardi.append((primo.timestamp_utc - inizio).total_seconds())
    # Nessun episodio rilevato: media su insieme vuoto non definita, si usa 0.0
    # come valore neutro (D22 guarda prima il recall, quindi non falsa lo spareggio).
    return sum(ritardi) / len(ritardi) if ritardi else 0.0


def spiegabilita(tentativo: str) -> tuple[bool, str]:
    """Restituisce (spiegabile, motivo) per il modulo di rilevamento indicato."""
    if tentativo not in _SPIEGABILITA:
        raise ValueError(f"spiegabilita: tentativo sconosciuto {tentativo!r}")
    return _SPIEGABILITA[tentativo]


def valuta(
    allarmi: list[Allarme],
    config: dict[str, str],
    root: Path | None = None,
    ritardo: float | None = None,
    spiegabile: bool | None = None,
) -> dict[str, float | bool]:
    """Raggruppa le metriche e il flag di budget usati dall'aggregazione dei tentativi.

    Le chiavi D22 (`ritardo`, `spiegabilita`) entrano quando chi chiama fornisce
    il flag di spiegabilità: il tentativo è noto solo a chi ha scelto il modulo.
    I chiamanti storici (sweep) restano quindi sulle tre metriche originarie.
    """
    episodi = carica_registro(root)
    falsi = falsi_allarmi_per_ora(allarmi, config, root)
    risultato: dict[str, float | bool] = {
        "falsi_allarmi_ora": falsi,
        "recall_episodio": recall_per_episodio(allarmi, episodi, config),
        "entro_budget": falsi <= float(config["MAX_FA_PER_HOUR"]),
    }
    if spiegabile is not None:
        # Il ritardo è calcolato una sola volta da chi ha caricato il registro;
        # se manca, lo si ricava dagli episodi già in memoria qui.
        risultato["ritardo"] = (
            ritardo if ritardo is not None else ritardo_medio(allarmi, episodi, config)
        )
        risultato["spiegabilita"] = bool(spiegabile)
    return risultato


def scegli_vincitore(
    risultati: dict[str, dict[str, float]], config: dict[str, str]
) -> str | None:
    """Recall massimo tra chi è entro budget, altrimenti FA/ora minimo."""
    if not risultati:
        return None
    # Ordinamento esplicito: a parità di metriche il risultato non dipende
    # dall'ordine di inserimento del dizionario.
    chiavi = sorted(risultati)
    budget = float(config["MAX_FA_PER_HOUR"])

    def entro(chiave: str) -> bool:
        # Le voci di valuta() portano già il flag; config copre il caso di una
        # tabella esterna che fornisca solo le due metriche grezze.
        riga = risultati[chiave]
        if "entro_budget" in riga:
            return bool(riga["entro_budget"])
        return riga["falsi_allarmi_ora"] <= budget

    idonei = [chiave for chiave in chiavi if entro(chiave)]
    if not idonei:
        return min(chiavi, key=lambda chiave: risultati[chiave]["falsi_allarmi_ora"])

    # Lo spareggio vale solo se tutti gli idonei espongono ritardo e spiegabilità:
    # un default per chi li omette falserebbe la regola di scelta.
    completo = all(
        "ritardo" in risultati[chiave] and "spiegabilita" in risultati[chiave]
        for chiave in idonei
    )

    def priorita(chiave: str) -> tuple[float, float, float]:
        riga = risultati[chiave]
        recall = -float(riga["recall_episodio"])
        if not completo:
            return (recall, 0.0, 0.0)
        # Spiegabilità è sì/no: 0 se presente, 1 altrimenti (minore vince).
        spiegabile = 0.0 if riga["spiegabilita"] else 1.0
        return (recall, float(riga["ritardo"]), spiegabile)

    return min(idonei, key=priorita)


def esegui_valutazione(
    config: dict[str, str], root: Path | None = None
) -> dict[str, dict[str, Any]]:
    """Carica train/val/test una volta, esegue i quattro tentativi e raccoglie le metriche."""
    base = root if root is not None else Path(__file__).resolve().parent.parent
    train = load_events("train", base).events
    val = load_events("val", base).events
    test = load_events("test", base).events
    episodi = carica_registro(base)
    decimali = int(config["SCORE_DECIMAL_PLACES"])

    risultati: dict[str, dict[str, Any]] = {}
    for nome, modulo in _MODULI:  # Tuple ordinata: nessun set iterato.
        inizio = time.perf_counter()
        allarmi = modulo.rileva(train, val, test, config)
        costo = time.perf_counter() - inizio
        spiegabile, motivo = spiegabilita(nome)
        metriche = valuta(
            allarmi,
            config,
            base,
            ritardo=ritardo_medio(allarmi, episodi, config),
            spiegabile=spiegabile,
        )
        risultati[nome] = {
            "falsi_allarmi_ora": round(float(metriche["falsi_allarmi_ora"]), decimali),
            "recall_episodio": round(float(metriche["recall_episodio"]), decimali),
            "ritardo": round(float(metriche["ritardo"]), decimali),
            "spiegabilita": bool(metriche["spiegabilita"]),
            "entro_budget": bool(metriche["entro_budget"]),
            "costo_calcolo_sec": round(costo, decimali),
            "motivo": motivo,
            # Serve solo alla tabella di confronto: tenerlo qui evita di
            # rieseguire i rilevatori una seconda volta.
            "allarmi": allarmi,
        }
    return risultati


def scrivi_tabella_valutazione(
    risultati: dict[str, dict[str, Any]],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Scrive la tabella D22 con metriche, costo, spiegabilità e vincitore."""
    base = root if root is not None else Path(__file__).resolve().parent.parent
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / "tabella_valutazione.md"
    vincitore = scegli_vincitore(risultati, config)
    righe = [
        "| tentativo | falsi_allarmi_ora | recall_episodio | ritardo_medio_sec | "
        "costo_calcolo_sec | spiegabile | motivo | entro_budget | vincitore |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for nome in sorted(risultati):
        riga = risultati[nome]
        righe.append(
            f"| {nome} | {riga['falsi_allarmi_ora']} | {riga['recall_episodio']} "
            f"| {riga['ritardo']} | {riga['costo_calcolo_sec']} "
            f"| {'sì' if riga['spiegabilita'] else 'no'} | {riga['motivo']} "
            f"| {'sì' if riga['entro_budget'] else 'no'} "
            f"| {'sì' if nome == vincitore else '—'} |"
        )
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def scrivi_tabella_confronto(
    allarmi_per_tentativo: dict[str, list[Allarme]],
    episodi: list[dict[str, str]],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Matrice categoria OWASP × tentativo con episodi rilevati/totali e riga totali."""
    base = root if root is not None else Path(__file__).resolve().parent.parent
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / "tabella_confronto.md"

    # La categoria del registro è usata così com'è: nessuna traduzione o
    # raggruppamento. Dedup esplicita in lista ordinata, senza iterare un set.
    categorie: list[str] = []
    for episodio in episodi:
        categoria = episodio["categoria_owasp"]
        if categoria not in categorie:
            categorie.append(categoria)
    categorie.sort()
    tentativi = sorted(allarmi_per_tentativo)

    righe = [
        "| categoria_owasp | " + " | ".join(tentativi) + " |",
        "| --- | " + " | ".join("---" for _ in tentativi) + " |",
    ]

    def cella(gruppo: list[dict[str, str]], nome: str) -> str:
        rilevati = 0
        for episodio in gruppo:
            inizio = parse_utc(episodio["inizio_utc"])
            fine = parse_utc(episodio["fine_utc"])
            ip = episodio["ip_attaccante"]
            if any(
                _allarme_copre_episodio(allarme, inizio, fine, ip, config)
                for allarme in allarmi_per_tentativo[nome]
            ):
                rilevati += 1
        return f"{rilevati}/{len(gruppo)}"

    for categoria in categorie:
        gruppo = [e for e in episodi if e["categoria_owasp"] == categoria]
        righe.append(
            "| " + categoria + " | " + " | ".join(cella(gruppo, n) for n in tentativi) + " |"
        )
    righe.append("| totali | " + " | ".join(cella(episodi, n) for n in tentativi) + " |")
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def main() -> None:
    """Genera le due tabelle e stampa i percorsi scritti."""
    base = Path(__file__).resolve().parent.parent
    config = load_config(base / "config.env")
    risultati = esegui_valutazione(config, base)
    print(scrivi_tabella_valutazione(risultati, config, base))
    allarmi = {nome: riga["allarmi"] for nome, riga in risultati.items()}
    print(scrivi_tabella_confronto(allarmi, carica_registro(base), config, base))


if __name__ == "__main__":
    main()
