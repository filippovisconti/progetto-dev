"""Default dei parametri Python, sovrascrivibili da `config/config.env` se serve.

Una sola definizione per ogni valore: i moduli leggono la configurazione unita
da `src/esperimento/dataset.py::load_config` (default di questo modulo, poi eventuale
`config/config.esperimento.env` sibling del file indicato).
Tutti i valori sono stringhe, come li produce il parser di `config/config.env`.
"""

from __future__ import annotations

DEFAULTS: dict[str, str] = {
    # Rilevatori attivi e progressione: soglie di calibrazione e parametri.
    "T0_MAD_K": "5.0",
    "T0_VAL_PERCENTILE": "99.5",
    "TA_SMOOTHING_ALPHA": "1e-3",
    "TA_VAL_PERCENTILE": "99.5",
    "PROGRESSIONE_VAL_PERCENTILE": "99.5",
    "PROGRESSIONE_MIN_INTERIOR": "2",
    "WINDOW_SIZE_SEC": "60",
    "RATE_HISTORY_WINDOWS": "12",
    "RATE_PERSISTENCE_K": "2",
    "RATE_PERSISTENCE_M": "3",
    "MAX_URL_DECODE_PASSES": "2",
    "SCORE_DECIMAL_PLACES": "4",
    # Sweep dei parametri: elenchi separati da virgola.
    "SWEEP_T0_MAD_K": "3,4,5,6,8",
    "SWEEP_TA_SMOOTHING_ALPHA": "1e-4,5e-4,1e-3,5e-3,1e-2",
    # Elusione: passi di deriva e fattore di crescita.
    "ELUSIONE_DRIFT_STEPS": "10",
    "ELUSIONE_STEP_MULTIPLIER": "1.15",
    # Valutazione e relazione: budget, bootstrap e soglie di accettazione.
    "CURVA_VAL_PERCENTILE": "95,99,99.5,99.9,99.99",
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
