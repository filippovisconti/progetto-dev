# Domande aperte

Nessuna domanda aperta al 2026-12-27. Resta lo storico compatto delle decisioni chiuse ancora utili per il futuro; i dettagli operativi stanno in `docs/PLAN.md` e `docs/log_fasi.md`.

| # | Stato | Esito |
|---|---|---|
| A2 | Chiusa | T1.4 PASS: `$request_body` integro anche oltre buffer; `njs` non necessario (D14). |
| A3 | Chiusa | Tentativo D (ARIMA) escluso dal nucleo, estensione facoltativa in standby (`statsmodels` non verificato). |
| A6 | Chiusa (2026-12-27) | `conteggio.py` in `04_rigenera.sh` avvisa se supera il limite di parole ma non blocca la rigenerazione. |
| A12 | Chiusa (2026-12-27) | `docs/archivio/note_anomaly_detection.md` resta nel repo di sviluppo ed è escluso dalla consegna. |
| A14 | Chiusa (2026-12-20) | Validazione `ATTACK_SLOW_REQUESTS` rafforzata a `>= 2`: con 1 gli attacchi slow non registravano righe. |
| A15 | Chiusa (2026-12-22) | Congelamento dati v3 in ritardo (~2h17) per sospensione Mac, confermato dall'utente senza cambiare protocollo; dati poi superati dalla v5. |
| A16/A17 | Chiuse | Superate dai dati v4/v5: episodi distinti per il bootstrap e `03_hybrid` entro budget con le soglie P0 (esiti in `docs/log_fasi.md`). |
