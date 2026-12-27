#!/usr/bin/env python3
"""04_isolation_forest: baseline fuori dai criteri D28 (Isolation Forest).

Riferimento opaco addestrato SOLO sul traffico normale di train, senza usare
ip/user_agent come feature. Non entra in RILEVATORI_MATRICE e non partecipa
alla tabella D28: serve come controprova indipendente dai criteri fissati.
La soglia si calibra sullo stesso percentile di validazione degli altri
rilevatori, mai su test; il seed è una costante del modulo per il determinismo
tra PC diversi (stesso valore storico del Tentativo B).
"""
from __future__ import annotations

import math
from collections import Counter
from datetime import timedelta
from typing import Any

from src.esperimento.rilevatori.comuni import (
    Allarme,
    arrotonda_score,
    calibra_soglia,
    filtra_candidati,
    finestre_per_ip,
    parametri_evento,
)

NOME_RILEVATORE = "04_isolation_forest"

# Ordine fisso delle feature: uno scambio di colonne tra fit e scoring
# cambierebbe i punteggi senza cambiare il codice.
FEATURE_ISOLATION: tuple[str, ...] = (
    "n_richieste",
    "quota_4xx",
    "quota_5xx",
    "lunghezza_media_parametri",
    "quota_caratteri_speciali",
    "entropia_path",
    "n_path_distinti",
)

# Costanti del modulo (niente config dedicata per questa baseline):
# il seed arriva da `SEED_ISOLATION_FOREST` (default 505, valore storico del
# Tentativo B archiviato); n_jobs=1 perché il parallelismo dipenderebbe dal
# numero di core dell'host e romperebbe il determinismo.
SEED_MAX = 2**32 - 1
N_ESTIMATORS = 200
MAX_SAMPLES = 256
CONTAMINATION = "auto"
N_JOBS = 1


def feature_finestra(events: list[dict[str, Any]]) -> dict[str, float]:
    """Feature aggregate della finestra usando solo campi ammessi (no IP/UA)."""
    if not events:
        raise ValueError("feature_finestra: finestra vuota")
    n = len(events)
    n_4xx = sum(1 for e in events if 400 <= e["status"] < 500)
    n_5xx = sum(1 for e in events if 500 <= e["status"] < 600)

    valori_parametri = [
        valore for evento in events for _, valore in parametri_evento(evento)
    ]
    lunghezze = [len(valore) for valore in valori_parametri]
    media_parametri = sum(lunghezze) / len(lunghezze) if lunghezze else 0.0

    caratteri = "".join(valori_parametri)
    # Carattere "speciale" = non alfanumerico: simboli e spazi sono il segnale
    # tipico dei payload di injection che il modello deve poter isolare.
    n_speciali = sum(1 for c in caratteri if not c.isalnum())
    quota_speciali = n_speciali / len(caratteri) if caratteri else 0.0

    conteggi_path = Counter(str(e["path"]) for e in events)
    # Entropia di Shannon in bit sulla distribuzione dei path della finestra.
    entropia = -sum(
        (conta / n) * math.log2(conta / n) for conta in conteggi_path.values()
    )
    return {
        "n_richieste": float(n),
        "quota_4xx": n_4xx / n,
        "quota_5xx": n_5xx / n,
        "lunghezza_media_parametri": media_parametri,
        "quota_caratteri_speciali": quota_speciali,
        "entropia_path": entropia,
        "n_path_distinti": float(len(conteggi_path)),
    }


def vettore_finestra(events: list[dict[str, Any]]) -> list[float]:
    """Vettore nell'ordine di FEATURE_ISOLATION, identico per fit e scoring."""
    features = feature_finestra(events)
    return [features[nome] for nome in FEATURE_ISOLATION]


def _seed(config: dict[str, str]) -> int:
    raw = config["SEED_ISOLATION_FOREST"]
    try:
        seed = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"04_isolation_forest: seed non intero {raw!r}"
        ) from exc
    if not 0 <= seed <= SEED_MAX:
        raise ValueError(f"04_isolation_forest: seed fuori intervallo {seed!r}")
    return seed


def _percentile(config: dict[str, str]) -> float:
    raw = config["ISOLATION_FOREST_VAL_PERCENTILE"]
    try:
        percentile = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"04_isolation_forest: percentile non valido {raw!r}"
        ) from exc
    if not 0.0 < percentile < 100.0:
        raise ValueError(f"04_isolation_forest: percentile non valido {percentile!r}")
    return percentile


def addestra(train: list[dict[str, Any]], config: dict[str, str]) -> dict[str, Any]:
    """Addestra Isolation Forest SOLO sulle finestre normali di train."""
    # Import lazy: sklearn non è richiesto per importare il modulo né per i
    # test mirati sugli helper; il modello serve solo a chi esegue il baseline.
    from sklearn.ensemble import IsolationForest

    seed = _seed(config)
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    gruppi_train = finestre_per_ip(train, finestra_sec)
    if not gruppi_train:
        raise ValueError(
            "04_isolation_forest: train senza finestre, impossibile addestrare"
        )
    modello = IsolationForest(
        n_estimators=N_ESTIMATORS,
        max_samples=MAX_SAMPLES,
        contamination=CONTAMINATION,
        random_state=seed,
        n_jobs=N_JOBS,
    )
    modello.fit([vettore_finestra(eventi) for _, _, eventi in gruppi_train])
    contesto = {
        "percentile_val": _percentile(config),
        "n_estimators": N_ESTIMATORS,
        "max_samples": MAX_SAMPLES,
        "contamination": CONTAMINATION,
        "random_state": seed,
        "n_jobs": N_JOBS,
        "n_finestre_train": len(gruppi_train),
    }
    return {"modello": modello, "finestra_sec": finestra_sec, "contesto": contesto}


def _candidati(
    stato: dict[str, Any], events: list[dict[str, Any]], config: dict[str, str]
) -> list[Allarme]:
    """Costruisce gli allarmi candidati (senza soglia) per le finestre date."""
    if not events:
        return []
    finestra_sec = int(stato["finestra_sec"])
    gruppi = finestre_per_ip(events, finestra_sec)
    if not gruppi:
        return []
    grezzi = stato["modello"].score_samples(
        [vettore_finestra(eventi) for _, _, eventi in gruppi]
    )
    candidati: list[Allarme] = []
    for (fine, ip, eventi_finestra), grezzo in zip(gruppi, grezzi):
        candidati.append(
            Allarme(
                tentativo=NOME_RILEVATORE,
                granularita="finestra",
                timestamp_utc=fine,
                ip=ip,
                request_id="",
                # score_samples è negativo per le anomalie: lo invertiamo per
                # avere "più grande = più anomalo", come negli altri rilevatori.
                score=arrotonda_score(-float(grezzo), config),
                features=feature_finestra(eventi_finestra),
                valori_normali=dict(stato["contesto"]),
                finestra_start=fine - timedelta(seconds=finestra_sec),
                finestra_end=fine,
            )
        )
    return candidati


def prepara_punteggi(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], dict[str, Any]]:
    """Addestra su train e genera i candidati di val per calibrare la soglia."""
    if not val:
        raise ValueError(
            "04_isolation_forest: val vuoto, impossibile calibrare la soglia"
        )
    stato = addestra(train, config)
    candidati_val = _candidati(stato, val, config)
    if not candidati_val:
        raise ValueError(
            "04_isolation_forest: val senza finestre, impossibile calibrare la soglia"
        )
    return candidati_val, stato


def punteggi_test(
    stato: dict[str, Any], test: list[dict[str, Any]], config: dict[str, str]
) -> list[Allarme]:
    """Candidati di test riusando il modello già addestrato su train."""
    return _candidati(stato, test, config)


def punteggi(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> tuple[list[Allarme], list[Allarme]]:
    """Candidati grezzi (non filtrati) di val e test; base per soglie e curva."""
    allarmi_val, stato = prepara_punteggi(train, val, config)
    return allarmi_val, punteggi_test(stato, test, config)


def rileva(
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    config: dict[str, str],
) -> list[Allarme]:
    """Baseline standalone: soglia percentile calibrata solo su val."""
    percentile = _percentile(config)
    candidati_val, stato = prepara_punteggi(train, val, config)
    soglia = arrotonda_score(
        calibra_soglia([float(a.score) for a in candidati_val], percentile), config
    )
    return filtra_candidati(punteggi_test(stato, test, config), soglia)
