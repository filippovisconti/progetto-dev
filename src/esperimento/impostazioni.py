"""Default dei parametri Python, sovrascrivibili da `config/config.env` se serve.

Una sola definizione per ogni valore: i moduli leggono la configurazione unita
da `src/esperimento/dataset.py::load_config` (default di questo modulo, poi eventuale
`config/config.esperimento.env` sibling del file indicato).
Tutti i valori sono stringhe, come li produce il parser di `config/config.env`.
"""

from __future__ import annotations

DEFAULTS: dict[str, str] = {
    # Rilevatori attivi e progressione: soglie di calibrazione e parametri.
    "BASE_MAD_K": "5.0",
    "BASE_VAL_PERCENTILE": "99.5",
    "CHAR_DISTRIBUTION_SMOOTHING_ALPHA": "1e-3",
    "CHAR_DISTRIBUTION_VAL_PERCENTILE": "99.5",
    "PROGRESSIONE_VAL_PERCENTILE": "99.5",
    # Quarto rilevatore della matrice 04_isolation_forest (seed fisso storico del
    # Tentativo B archiviato e soglia percentile calibrata su cal).
    "SEED_ISOLATION_FOREST": "505",
    "ISOLATION_FOREST_VAL_PERCENTILE": "99.5",
    # Un solo path interno basta a uscire dall'ingresso: nel traffico normale
    # vario richiedere due path interni teneva gli IP in ingresso per minuti
    # (es. un unico /favicon.ico), producendo una coda che non generalizza.
    "PROGRESSIONE_MIN_INTERIOR": "1",
    # Una pausa più lunga di questa (5 minuti, ben oltre le attese del traffico
    # Locust) separa due sessioni e azzera lo stato d'ingresso dell'IP.
    "PROGRESSIONE_SESSION_GAP_SEC": "300",
    "WINDOW_SIZE_SEC": "60",
    "RATE_HISTORY_WINDOWS": "12",
    "RATE_PERSISTENCE_K": "2",
    "RATE_PERSISTENCE_M": "3",
    # Memoria breve degli ID numerici per l'IDOR lento: tre finestre (3 minuti)
    # accumulano gli ID crescenti senza trascinare il traffico normale per ore.
    "ENUMERAZIONE_ID_HISTORY_WINDOWS": "3",
    "MAX_URL_DECODE_PASSES": "2",
    "SCORE_DECIMAL_PLACES": "4",
    # Sweep dei parametri: elenchi separati da virgola.
    "SWEEP_BASE_MAD_K": "3,4,5,6,8",
    "SWEEP_CHAR_DISTRIBUTION_SMOOTHING_ALPHA": "1e-4,5e-4,1e-3,5e-3,1e-2",
    "SWEEP_MAX_FALSE_INCIDENTS_PER_HOUR": "0.25,0.5,1,2,5",
    # Elusione: passi di deriva e fattore di crescita.
    "ELUSIONE_DRIFT_STEPS": "10",
    "ELUSIONE_STEP_MULTIPLIER": "1.15",
    # Valutazione e relazione: bootstrap e budget di falsi incidenti.
    "CURVA_VAL_PERCENTILE": "95,99,99.5,99.9,99.99",
    "MAX_REPORT_WORDS": "4000",
    "INCIDENT_GAP_SEC": "300",
    "SEED_BOOTSTRAP": "707",
    "BOOTSTRAP_RESAMPLES": "2000",
    "BOOTSTRAP_ALPHA": "0.05",
    "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0",
}
