# Domande aperte

Decisioni ancora sospese tra più sessioni. Al 2026-12-19 resta aperta solo A6; le altre decisioni chiuse restano qui come storico.

| # | Questione | Stato | Esito |
|---|---|---|---|
| A2 | Verifica di `$request_body` contro Juice Shop reale (T1.4) | **Chiusa** | PASS: 10/10 richieste nel log con campi completi; `$request_body` integro su tutti i POST, incluso il payload oltre buffer (`135211` caratteri, risposta 413 dal backend ma body nel log). `njs` non necessario: si usa `$request_body` (D14). |
| A3 | Tentativo D (ARIMA su conteggi al minuto) | **Chiusa** | Escluso dal nucleo: restano Tentativo 0, A, B, C. Tentativo D resta estensione facoltativa in standby (richiederebbe `statsmodels`, wheel non verificate in T0.2). |
| A5 | Anticipazione dello scaffolding della relazione (Fase 9) prima della chiusura di Fase 8 | **Chiusa (approvata 2026-12-19)** | Autorizzata solo la struttura statica in worktree dedicato: sezioni indipendenti dai risultati e marcatori. Fase 9 resta "In attesa" fino a Fase 8. Il divieto di numeri scritti a mano vale per risultati e metriche; i valori descrittivi fissi restano ammessi nel testo. |
| A6 | Invocazione di `src/conteggio.py` nella pipeline di consegna | **Aperta (Fase 8)** | T9.5 prevede che lo script verifichi e segnali il limite di parole, ma al momento non risulta chiamato da `rigenera.sh`, `scripts/` o `Dockerfile.consegna`. Da risolvere in Fase 8: decidere se il controllo va eseguito in build, in run o solo a mano prima del PDF. |
