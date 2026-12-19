# Domande aperte

Decisioni ancora sospese tra più sessioni. Al 2026-12-18 non ne restano: le ultime sono state chiuse e restano qui come storico.

| # | Questione | Stato | Esito |
|---|---|---|---|
| A2 | Verifica di `$request_body` contro Juice Shop reale (T1.4) | **Chiusa** | PASS: 10/10 richieste nel log con campi completi; `$request_body` integro su tutti i POST, incluso il payload oltre buffer (`135211` caratteri, risposta 413 dal backend ma body nel log). `njs` non necessario: si usa `$request_body` (D14). |
| A3 | Tentativo D (ARIMA su conteggi al minuto) | **Chiusa** | Escluso dal nucleo: restano Tentativo 0, A, B, C. Tentativo D resta estensione facoltativa in standby (richiederebbe `statsmodels`, wheel non verificate in T0.2). |
