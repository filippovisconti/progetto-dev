# `src.esperimento`

Dominio scientifico dell'esperimento: traffico normale, campagna di attacco,
rilevatori di anomalia, valutazione a incidenti e spiegazione degli allarmi. Il
package contiene anche i moduli CLI eseguibili direttamente (`valutazione/esecuzione.py`,
`valutazione/elusione.py`, `valutazione/sweep_parametri.py`, `valutazione/spiega.py`).

## Mappa del dominio

| Percorso | Responsabilità | Documentazione |
| --- | --- | --- |
| `dataset.py` | Unica pipeline di caricamento delle run: configurazione, parsing/sanificazione del log Nginx, deduplica, warmup, manifest, finestre. | questo file |
| `impostazioni.py` | Default dei parametri Python (soglie, percentili, bootstrap, sweep, elusione), sovrascrivibili da `config/config.env`. | questo file |
| `formattazione.py` | Formattazione condivisa di metriche, probabilità e celle LaTeX usata da tabelle, criteri ed esempi. | questo file |
| `rilevatori/` | I quattro rilevatori della matrice: `01_base`, `02_char_distribution`, `03_hybrid`, `04_isolation_forest`, più helper comuni (`comuni.py`) e spiegazione (`spiegazione.py`). | [rilevatori/README.md](rilevatori/README.md) |
| `traffico/` | Generazione del traffico normale con Locust: profili, identità simulata, IP dal pool unico. | [traffico/README.md](traffico/README.md) |
| `attacchi/` | Campagna D25–D30: matrice 36 episodi, 24 challenge, varianti, gobuster, registri. | [attacchi/README.md](attacchi/README.md) |
| `valutazione/` | Protocollo D28: registri, incidenti, punto operativo, metriche, bootstrap, tabelle, esempi, grafici, `spiega`, `elusione`, `sweep_parametri`. | [valutazione/README.md](valutazione/README.md) |

---

## Flusso end-to-end

```
traffico Locust ─┐
campagna attacchi┴─> data/<run>_nginx.log, data/run_<run>.json
                     data/registro_attacchi_<run>.csv, registro_richieste_<run>.csv
                                    │
                         dataset.load_events
                         (sanifica, normalizza, warmup, dedup, ordina)
                                    │
                     eventi normalizzati + finestre (60 s)
                                    │
                 rilevatori: prepara su train, calibra su cal, rileva su test
                                    │
                     valutazione: incidenti, metriche, bootstrap, tabelle
                                    │
                 spiegazione/esempi, grafico, (elusione offline)
```

### 1. Generazione dei dati

- `bash scripts/01_genera_traffico.sh <train|cal|test>` lancia Locust e produce
  `data/<run>_nginx.log` e `data/run_<run>.json`; i profili usano il pool IP
  unico `IP_POOL_CIDR=10.55.0.0/16`. `train` e `cal` eseguono solo traffico
  normale; `test` avvia anche la campagna di attacco in modalità `completa`.
- Dettagli e attori in [traffico/README.md](traffico/README.md) e
  [attacchi/README.md](attacchi/README.md).
- La run `test` produce in più `data/registro_attacchi_<run>.csv` (un episodio
  per riga, con `id_episodio`, `inizio_utc`, `fine_utc`, `ip_attaccante`,
  `strumento`, `tipo_attacco`, `categoria_owasp`, `bersaglio`, `famiglia`,
  `difficolta`, `user_agent`) e `data/registro_richieste_<run>.csv`
  (`timestamp_utc`, `ip`, `metodo`, `path`, `user_agent`, una riga per richiesta
  d'attacco).

### 2. Caricamento con `dataset.py`

Tutti i moduli che leggono una run passano da qui (rilevatori, valutazione,
spiegazione, elusione, sweep): un solo punto per sanificazione, UTC, warmup,
deduplica e ordinamento. `ip` e `user_agent` restano metadati; `request_id` è
l'identificativo della singola richiesta nel log.

### 3. Rilevatori e finestre

I rilevatori lavorano su eventi normalizzati e sulla stessa funzione di
windowing. `build_windows(events, WINDOW_SIZE_SEC)` produce finestre semiaperte
`[start, end)` di 60 s, ancorate al primo evento. Per ogni finestra il rilevatore
a finestra vede gli eventi divisi per IP. I rilevatori a richiesta
(`01_base`, payload di `02`/`03`) lavorano per singolo evento. Vedi
[rilevatori/README.md](rilevatori/README.md).

### 4. Valutazione

`src/esperimento/valutazione/` è l'unico package che legge i registri e applica
D28: matching per singolo episodio, incidenti con `INCIDENT_GAP_SEC` (300 s),
punto operativo su `cal` sotto il budget di falsi incidenti/ora, metriche per
tier/famiglia/categoria, intervalli esatti, bootstrap appaiato e criteri. Tutto
in [valutazione/README.md](valutazione/README.md).

### 5. Spiegazione ed elusione

`rilevatori/spiegazione.py` rende leggibili gli allarmi; `valutazione/esempi.py`
seleziona e scrive gli esempi per `allarmi_esempi.md` e la CLI `spiega` spiega un
singolo allarme. `valutazione/elusione.py` rifà la valutazione su test
trasformato (IP ruotati, timestamp diluiti) con i modelli e le soglie congelati.

---

## `dataset.py` — unica pipeline di caricamento

### Configurazione

`load_config(path)` costruisce un'unica mappa `KEY -> VALORE` con questa
precedenza:

1. default di `src/esperimento/impostazioni.py` (`DEFAULTS`);
2. `config/config.esperimento.env` accanto al file indicato, se esiste;
3. il file `path` (in pratica `config/config.env`).

Commenti, righe vuote e apici esterni sono ignorati. Tutti i valori restano
stringhe; i tipi vengono validati da funzioni esplicite:

- `parse_duration(raw)` converte `60s`, `2m`, `1h` in secondi;
- `parse_utc(raw)` accetta solo timestamp con fuso UTC (`tzinfo` non nulla,
  offset zero) e restituisce `datetime`;
- `_as_int` / `_as_float` trasformano con errori leggibili, mai con default muti.

### Sanificazione e normalizzazione

- `HEX_ESCAPE_RE` rileva escape `\xNN` non validi emessi da Nginx dentro URI o
  body; `decode_component(raw, MAX_URL_DECODE_PASSES)` applica la decodifica URL
  al massimo per il numero di passi configurato e conta i byte percent-encoded
  (feature per `02_char_distribution`).
- `truncate_body(body, MAX_BODY_LOG_BYTES)` taglia il body oltre il limite
  (`131072` byte di default da `config/config.env`) e segnala `body_truncated`.
- `extract_body_pairs(body)` rende il body JSON un elenco di coppie
  chiave–valore; se il body è un array JSON o non è JSON, restituisce `[]` e il
  testo grezzo resta in `body`.
- `_normalize_event` produce un evento con timestamp UTC, `request_id`, `ip`,
  `metodo`, `path`, `query`, `query_pairs`, `raw_uri`, `raw_query`, `body`,
  `body_truncated`, `body_pairs`, `percent_encoded_bytes` e metadati Nginx.
- `FEATURE_FIELDS` elenca i campi ammessi come feature: esclude `request_id`,
  `timestamp_utc`, `ip`, `user_agent`, che servono solo a raggruppare, valutare
  e spiegare.
- `_parse_log` legge il log JSONL (una riga JSON per richiesta), sanifica gli
  escape `\xNN` e conta in `righe_malformate` le righe non parsabili, senza
  scartarle in silenzio. `DatasetResult` riporta `run`, `events`,
  `righe_malformate`; `load_events` stampa il contatore su stderr.

### Warmup, deduplica, ordinamento

`_filter_and_sort(events, cutoff)`:

1. scarta gli eventi con timestamp `< cutoff`, dove `cutoff` è l'inizio della run
   più `WARMUP_DURATION_<PROFILO>` (profilo letto dal manifest: `WARMUP_DURATION_PROD=60s`,
   `WARMUP_DURATION_DEV=10s`);
2. deduplica per `request_id` esatto, conservando la prima occorrenza;
3. ordina per `(timestamp_utc, request_id)`.

L'ordinamento deterministico è un requisito per riprodurre finestre, soglie e
punteggi su macchine diverse.

### Manifest e ore normali

- `load_manifest(run, base, config)` legge `data/run_<run>.json` risolto con
  `MANIFEST_FILE_PATTERN` (fallback alla vecchia chiave se presente).
- `lista_run(config, chiave)` legge una chiave `RUNS_*` (es. `RUNS_TRAIN`) e
  restituisce l'elenco in ordine, senza set non ordinati.
- `ore_normali(manifest, config)` calcola la durata normale della run togliendo il
  warmup; solleva errore se la durata normale non è positiva.
- `load_events(run, root=None, config=None)` è la funzione pubblica: carica
  manifest, risolve il log con `LOG_FILE_PATTERN`, normalizza, applica warmup e
  deduplica, restituisce `DatasetResult`.

### Finestre

`build_windows(events, window_size_sec)`:
- ordina gli eventi per `(timestamp_utc, request_id)`;
- ancora la prima finestra al timestamp del primo evento;
- usa finestre semiaperte `[start, start + step)` con `step =
  window_size_sec` (default `WINDOW_SIZE_SEC=60`);
- restituisce `list[Window]`, dove `Window(start, end, events)` contiene gli
  eventi della finestra.

---

## `impostazioni.py` — default dei parametri Python

`DEFAULTS` è l'unica definizione dei parametri di rilevazione, sweep,
valutazione ed elusione; `config/config.env` (e il sibling
`config.esperimento.env`) possono sovrascriverli. Valori principali:

| Parametro | Default | Uso |
| --- | --- | --- |
| `BASE_MAD_K` | `5.0` | regola fissa di `01_base` (mediana + k·MAD) |
| `BASE_VAL_PERCENTILE`, `CHAR_DISTRIBUTION_VAL_PERCENTILE`, `PROGRESSIONE_VAL_PERCENTILE` | `99.5` | percentili di calibrazione dei rilevatori |
| `WINDOW_SIZE_SEC` | `60` | dimensione finestre a finestra |
| `PROGRESSIONE_MIN_INTERIOR` | `1` | minimo di path interni per uscire dall'ingresso |
| `PROGRESSIONE_SESSION_GAP_SEC` | `300` | gap che apre una nuova sessione di progressione |
| `RATE_HISTORY_WINDOWS` | `12` | storia della finestra per il componente rate |
| `RATE_PERSISTENCE_K`, `RATE_PERSISTENCE_M` | `2`, `3` | persistenza richiesta al rate |
| `CURVA_VAL_PERCENTILE` | `95,99,99.5,99.9,99.99` | griglia percentili della curva |
| `MAX_FALSE_INCIDENTS_PER_HOUR` | `1.0` | budget di falsi incidenti/ora per il punto operativo |
| `INCIDENT_GAP_SEC` | `300` | gap massimo tra allarmi dello stesso incidente |
| `SEED_BOOTSTRAP` | `707` | seed del bootstrap appaiato |
| `BOOTSTRAP_RESAMPLES` | `2000` | ricampionamenti bootstrap |
| `BOOTSTRAP_ALPHA` | `0.05` | livello di confidenza / alpha |
| `MARGINE_HARD_MIN` | `0.15` | margine minimo del criterio `hard` |
| `DEGRADO_MAX` | `0.05` | degrado massimo ammesso su `easy`/`medium` |
| `MAX_REPORT_WORDS` | `4000` | limite parole del sorgente `docs/relazione.md` |
| `SWEEP_BASE_MAD_K`, `SWEEP_CHAR_DISTRIBUTION_SMOOTHING_ALPHA` | griglie CSV | sweep dei parametri |
| `ELUSIONE_DRIFT_STEPS`, `ELUSIONE_STEP_MULTIPLIER` | `10`, `1.15` | esperimento di elusione |
| `ISOLATION_FOREST_VAL_PERCENTILE` | `99.5` | calibrazione del quarto rilevatore |

I commenti nel file spiegano le scelte (p.es. perché una pausa più lunga di
`PROGRESSIONE_SESSION_GAP_SEC` apre una nuova sessione). Le soglie di
calibrazione non vengono mai stimate su `test`: `cal` decide il punto operativo,
`test` viene solo misurato.

---

## `rilevatori/spiegazione.py` — dal punteggio alla frase

Modulo importabile (lo usano `valutazione/esempi.py` e `valutazione/spiega.py`).
Non legge i registri attacchi: rende leggibile un `Allarme` già prodotto.

- Etichette italiane per le feature (`_ETICHETTE`), con `_confronta` che dice se
  il valore osservato è sopra/sotto il riferimento normale.
- `_contributi(allarme)` estrae le feature che hanno contribuito e il
  riferimento normale (percentile o valore atteso del modello); per gli allarmi
  compositi (`03_hybrid`) mostra anche il componente dominante.
- `_frase` e `_verbo` compongono una frase semplice in italiano; `spiega_allarme`
  restituisce un dizionario con i campi `timestamp_utc`, `ip`, `richiesta`,
  `punteggio`, `feature`, `riferimento_normale`, `frase` e i campi comuni a
  tutti i rilevatori.
- `seleziona_esempi` prende un allarme per tipo di attacco, i primi due falsi
  allarmi (`N_FALSI_ESEMPI = 2`) e dichiara i tipi senza allarmi;
  `seleziona_top_score` prende i 3 esempi con punteggio più alto
  (`N_TOP_SCORE = 3`) con spareggio deterministico.
- `scrivi_esempi_allarmi` scrive `results/allarmi_esempi.md` con sezioni per tipo
  di attacco, top score, falsi allarmi e tipi senza allarmi.
- Le cifre passano da `src/esperimento/formattazione.py`: metriche a 2 decimali,
  probabilità a 4 decimali con `<0.0001` sotto la precisione di visualizzazione.

---

## `valutazione/elusione.py` — robustezza offline

Entrypoint: `python3 -m src.esperimento.valutazione.elusione` (`elusione.main()`). Esegue
un'esperimento **offline** sul test già caricato, riusando i modelli e le soglie
calibrati su `train`/`cal` (`prepara_train_cal`, `prepara_rilevatore`,
`punteggi_test`, `soglie_punto`) e scrivendo `results/elusione.md`.

Scenari deterministici:

| Scenario | Trasformazione | Cosa vuole mostrare |
| --- | --- | --- |
| `originale` | log e richieste senza modifiche | riferimento |
| `rotazione_ip` | ogni richiesta d'attacco riceve un IP sintetico a rotazione deterministica da un pool dedicato (`ELUSIONE_IP_POOL = 8`, fuori dal pool Locust), con ricostruzione di eventi/episodi | i componenti che dipendono dalla storia per IP (rate, progressione, enumerazione) si spezzano; il payload per richiesta resta |
| `diluizione_temporale` | i timestamp d'attacco di ogni episodio sono stirati di un fattore `ELUSIONE_FATTORE_TEMPORALE = 3` con minimo `ELUSIONE_FINESTRE_DILUIZIONE = 3` finestre, estendendo la fine dell'episodio | rate e componenti a finestra si diluiscono; il payload resta |

Le righe del report sono calcolate con `valuta`/`metriche_per_tipo` e
`aggrega_run` di `valutazione` (stessa definizione di recall e falsi incidenti),
con `RILEVATORI_MATRICE` in ordine fisso. Le trasformazioni non usano il registro
attacchi per addestrare nulla: i modelli restano quelli originali. Il report
scrive una sintesi (`_sintesi_elusione`) e le tabelle per scenario/rilevatore e
per componente. Le soglie non vengono ricalibrate sul test eluso.

---

## Garanzie trasversali

- **Zero data leakage**: nessun modulo in `rilevatori/` legge
  `registro_attacchi*.csv` o `registro_richieste*.csv`; solo `valutazione/` li
  legge. `spiegazione.py` non legge mai i registri (riceve solo `Allarme`,
  richiesta e valori normali già calcolati). `dataset.py` legge solo log e
  manifest.
- **Unica pipeline**: eventi e finestre vengono da `dataset.py` per rilevatori,
  valutazione, elusione e sweep; l'orchestrazione dei rilevatori è in
  `valutazione/esecuzione.py`.
- **Determinismo**: seed da `config/config.env` / `config/config.esperimento.env`
  (`SEED_TRAIN`, `SEED_CAL`, `SEED_TEST`, `SEED_ATTACK_TEST`); `SEED_BOOTSTRAP`
  viene dai default di `src/esperimento/impostazioni.py` (`707`);
  ordinamenti espliciti `(timestamp_utc, request_id)` e ordine fisso di
  `RILEVATORI_MATRICE`; niente `set` iterati in cicli critici.
- **UTC e newline**: timestamp solo UTC; output con `newline="\n"`.
- **Arrotondamento**: punteggi e soglie secondo `SCORE_DECIMAL_PLACES` nei
  rilevatori; la resa delle tabelle è in `src/esperimento/formattazione.py`.

---

## Comandi utili

Dalla radice del repository:

```bash
# Generazione dati (richiede Docker Compose configurato)
bash scripts/00_prepara.sh
bash scripts/01_genera_traffico.sh train
bash scripts/01_genera_traffico.sh cal
bash scripts/01_genera_traffico.sh test
bash scripts/02_attacchi.sh test    # usato dalla modalità completa

# Valutazione D28 completa (tabelle, criteri, esempi, grafico, elusione a parte)
python3 -m src.esperimento.valutazione.esecuzione

# Elusione offline
python3 -m src.esperimento.valutazione.elusione

# Spiegazione di un singolo allarme
python3 -m src.esperimento.valutazione.spiega --run test --rilevatore 01_base --indice 2
python3 -m src.esperimento.valutazione.spiega --run test --rilevatore 03_hybrid --elenco

# Sweep parametri (CSV+PNG per parametro; richiede matplotlib)
python3 -m src.esperimento.valutazione.sweep_parametri

# Pacchetto di consegna e relazione
python3 -m src.admin.scarica_dati
python3 -m src.admin.compila_relazione
python3 -m src.admin.conteggio  # limite su docs/relazione.md
python3 -m src.admin.conteggio --compilata  # modalità storica: relazione compilata
```

I comandi e i file prodotti sono riassunti anche in
[`src/admin/README.md`](../admin/README.md) e
[`src/esperimento/valutazione/README.md`](valutazione/README.md).

## Test

Si esegue la suite `unittest` dalla radice:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```

I test che richiedono artefatti reali delle run si saltano se i file mancano;
quelli che richiedono librerie opzionali (`scikit-learn`, `matplotlib`) si
saltano se non installate. Dettaglio in [`tests/README.md`](../../tests/README.md).
