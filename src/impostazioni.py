"""Default dei parametri Python, sovrascrivibili da `config.env` se serve.

Una sola definizione per ogni valore: i moduli leggono la configurazione unita
da `src/dataset.py::load_config` (default di questo modulo, poi eventuale
`config.esperimento.env` nella stessa cartella, poi il file indicato).
Tutti i valori sono stringhe, come li produce il parser di `config.env`.
"""

from __future__ import annotations

DEFAULTS: dict[str, str] = {
    # Rilevatori: soglie di calibrazione e parametri dei quattro tentativi.
    "T0_MAD_K": "5.0",
    "T0_VAL_PERCENTILE": "99.5",
    "TA_SMOOTHING_ALPHA": "1e-3",
    "TA_VAL_PERCENTILE": "99.5",
    "TB_N_ESTIMATORS": "200",
    "TB_MAX_SAMPLES": "256",
    "TB_CONTAMINATION": "auto",
    "TB_N_JOBS": "1",
    "TB_VAL_PERCENTILE": "99.5",
    "TC_VAL_PERCENTILE": "99.5",
    "C_ORDER_SUPPORT": "0.6",
    "C_ORDER_TOLERANCE": "2",
    "C_ORDER_MIN_INTERIOR": "2",
    "WINDOW_SIZE_SEC": "60",
    "RATE_HISTORY_WINDOWS": "12",
    "MAX_URL_DECODE_PASSES": "2",
    "SCORE_DECIMAL_PLACES": "4",
    "SEED_MODEL": "505",
    # Sweep dei parametri: elenchi separati da virgola.
    "SWEEP_T0_MAD_K": "3,4,5,6,8",
    "SWEEP_TA_SMOOTHING_ALPHA": "1e-4,5e-4,1e-3,5e-3,1e-2",
    "SWEEP_TB_VAL_PERCENTILE": "95,99,99.5,99.9,99.99",
    "SWEEP_TC_VAL_PERCENTILE": "95,99,99.5,99.9,99.99",
    "SWEEP_WINDOW_SIZE_SEC": "30,60,90,120,180",
    # Elusione: passi di deriva e fattore di crescita.
    "ELUSIONE_DRIFT_STEPS": "10",
    "ELUSIONE_STEP_MULTIPLIER": "1.15",
    # Valutazione e relazione: budget, bootstrap e soglie di accettazione.
    "MAX_REPORT_WORDS": "4000",
    "MAX_FA_PER_HOUR": "1.0",
    "INCIDENT_GAP_SEC": "300",
    "SEED_BOOTSTRAP": "707",
    "BOOTSTRAP_RESAMPLES": "2000",
    "BOOTSTRAP_ALPHA": "0.05",
    "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0",
    "MARGINE_HARD_MIN": "0.15",
    "MARGINE_MACRO_MIN": "0.10",
    "DEGRADO_MAX": "0.05",
}
