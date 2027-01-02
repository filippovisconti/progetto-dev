# Test del progetto

La suite usa solo `unittest` della libreria standard (pytest non è richiesto) e
vive in `tests/`. I test sono progettati per essere isolati: usano fixture
sintetiche, directory temporanee e mock per rete, clock e pause; i pochi test
che leggono gli artefatti reali delle run o librerie opzionali si saltano se i
prerequisiti mancano.

## Come eseguirli

Dalla **radice del repository**:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```

Per un singolo file o test:

```bash
python3 -m unittest tests.test_dataset -v
python3 -m unittest tests.test_rilevatori.RilevatoriTest -v
```

Prerequisiti generali: Python con i pacchetti in `requirements.txt`; per una
parte della suite basta la libreria standard. I test che richiedono
`matplotlib` o `scikit-learn` si saltano automaticamente se non sono
installati; quelli che richiedono gli artefatti reali in `data/` si saltano se i
file non sono presenti.

## Indice dei test

| File | Cosa copre | Prerequisiti / skip |
| --- | --- | --- |
| `test_dataset.py` | Pipeline del dataset: sanificazione `\xNN`, normalizzazione eventi, filtri, deduplica per `request_id`, warmup, ordinamento deterministico, `build_windows` a 60 s; un ultimo test usa gli artefatti reali se presenti. | Nessuno; il test sugli artefatti reali fa `SkipTest` se mancano log/manifest. |
| `test_rilevatori.py` | Interfaccia comune dei rilevatori, calibrazione delle soglie solo su `val`/`cal`, determinismo e causalità, casi noti, formato di `Allarme`, nessuna lettura del registro attacchi. | Nessuno; dati sintetici. |
| `test_progressione.py` | Progressione: uscita dall'ingresso, soglia calibrata su `val`, persistenza dei path visti tra finestre, gap di sessione non valido, `val` vuota che genera errore, determinismo. | Nessuno; sessioni sintetiche, nessuna lettura di `data/`. |
| `test_enumerazione.py` | Componente enumerazione: normalizzazione di path numerici in template, conteggio di valori distinti e template nuovi, guardia `401`, determinismo e una finestra per IP. | Nessuno; dati sintetici. |
| `test_rilevatore_04.py` | Quarto rilevatore `04_isolation_forest`: addestra solo su `train`, `ip`/`user_agent` non sono feature, determinismo a parità di seed, soglia calibrata su `val`, forma dell'output. | `scikit-learn`; senza `sklearn` la classe si salta. |
| `test_fase6_valutazione.py` | Protocollo D28: raggruppamento in incidenti, matching per singolo episodio via UA/log/registri, punto operativo a budget di falsi incidenti/ora, metriche per tipo, intervalli (inclusi argomenti non validi di Poisson), bootstrap appaiato, formattazione, `03_hybrid`, spiegazione di `04` senza riferimenti. | Nessuno; dati sintetici. |
| `test_spiegazione.py` | Spiegazione allarmi: campi prodotti per ogni rilevatore, confronto col riferimento normale, nuove feature, selezione e scrittura degli esempi Markdown, determinismo, nessuna lettura dei registri. | Nessuno; dati sintetici. |
| `test_spiega.py` | CLI `spiega`: elenco compatto con indici, selezione per indice o `request_id` (coincidenza e selezione stretta), somma di più `cal`, nessuna lettura del registro attacchi, finestra mostrata per i rilevatori a finestra. | Nessuno; fixture sintetiche in directory temporanee. |
| `test_elusione.py` | Elusione offline: rotazione IP che spezza rate/progressione/enumerazione, diluizione temporale che riduce i componenti a finestra, payload per richiesta ancora rilevato, report deterministico con componenti, `train`/`cal` senza registro attacchi, cal multiple, coerenza con gli helper della valutazione. | Nessuno; dati sintetici. |
| `test_grafici.py` | Grafico vettoriale: serie dei quattro rilevatori in ordine, errore se manca un rilevatore, didascalia coerente con i rilevatori disegnati, generazione di `confronto_punti_operativi.pdf`. | Il test che disegna richiede `matplotlib` (skip se assente). |
| `test_sweep_parametri.py` | Sweep parametri: parsing delle griglie CSV, registro e metriche D28 ufficiali, CSV per parametro con falsi incidenti/ora e recall per difficoltà, contesti di test completi, comportamento senza budget, ricalibrazione sul budget di falsi incidenti/ora e tabella riepilogativa, recall per sovrapposizione di finestre, uso delle run configurate, disegno PDF vettoriale. | `matplotlib` per il test del PDF (skip se assente). |
| `test_compila_relazione.py` | Compilazione di `docs/relazione.md`: sostituzione della tabella semplice, ambiente `landscape` per la tabella orizzontale, gestione contestuale di entrambi i marcatori, errore su file mancante. | Nessuno; directory temporanee. |
| `test_conteggio.py` | Conteggio parole: l'Appendice A non entra nel conteggio, il corpo viene contato, il comando termina con esito 0 entro il limite. | Nessuno; file temporanei. |
| `test_fase8.py` | Download e consegna: download HTTPS diretto e impronte SHA-256 (con `apri` iniettato), coerenza di `dati.sha256` con i pattern di `config/config.env`, coerenza di `scripts/04_rigenera.sh` e del Dockerfile di consegna con la configurazione. | Richiede `dati.sha256` e i file di consegna nel repository, nessuna rete reale; la verifica delle impronte sui file locali si salta se il dataset non è presente o non è allineato alle run in corso. |
| `test_attacchi.py` | Controllo di uscita della campagna D25–D30 e delle challenge: matrice 36 episodi, 24 challenge, due registri con colonne esatte, UA univoci, IP nel pool, storia benigna, riduzione `dev`, finestra insufficiente. | Nessuno; rete, clock e pause sono sostituiti da mock, nessuna richiesta reale. |
| `test_traffico_normale.py` | Profili di traffico normale: nessuna ripetizione immediata della stessa coppia, validazione dell'intervallo di refresh da configurazione, stesse sequenze a parità di seed. | Nessuno; `locust` è sostituito da uno stub se non presente. |
| `test_traffico.py` | Prodotti reali delle run `train`/`cal`/`test`: log JSON, manifest, registri di `test`, IP nel pool `IP_POOL_CIDR`, assenza di UA d'attacco nel traffico normale, distribuzione e firme dei profili. | Richiede gli artefatti generati in `data/`; se i file della run `test` mancano il test si salta. |
| `test_intercettore.py` | Proxy locale che normalizza `User-Agent` e `X-Forwarded-For` per gli strumenti CLI: upstream irraggiungibile → 502 senza riga nel registro, 502 dell'upstream reale loggato, wrapper shell che usa il proxy e registra una sola volta. | Nessuno; server locali e mock. |

## Cosa non fanno i test

- Non avviano Docker Compose, Locust o la campagna reale: la generazione dei
  dataset è verificata da `test_traffico.py` e `test_attacchi.py` sugli
  artefatti o con mock.
- Non scaricano da GitHub: `test_fase8.py` inietta la funzione di apertura.
- Non usano risultati numerici cablati presi dalla relazione: i controlli
  verificano invarianti, formati e coerenza.
