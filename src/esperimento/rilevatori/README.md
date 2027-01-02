# Come funzionano i rilevatori

I rilevatori sono quattro, in `src/esperimento/rilevatori/`:

- `01_base` — regola fissa sulla lunghezza dell'URI
- `02_char_distribution` — modello della distribuzione dei caratteri nei parametri
- `03_hybrid` — unione di payload + progressione + rate + enumerazione
- `04_isolation_forest` — Isolation Forest su feature aggregate di finestra

Tutti lavorano su **eventi già normalizzati** e producono un formato comune, `Allarme`. Nessun modello usa `ip` o `user_agent` come feature: l'IP serve solo a raggruppare finestre e sessioni. Il registro attacchi non viene mai letto dai rilevatori: la valutazione è separata in `src/esperimento/valutazione/`.

---

## 1. Input comune: eventi, ordinamento, finestre

### Evento normalizzato

`dataset.py` costruisce ogni evento dal log Nginx. I campi principali:

- `timestamp_utc`, `request_id`, `ip`, `status`
- `raw_uri`: URI originale così com'è nel log
- `path`: path decodificato (URL-decode fino a un numero massimo di passaggi)
- `query`, `query_pairs`: query string decodificata e coppie chiave-valore (`parse_qsl` sul query string)
- `body_pairs`: coppie chiave-valore dal body (JSON o form), con troncamento del body
- campi diagnostici come `percent_encoded_bytes`

Il warmup viene escluso prima dell'analisi e gli eventi sono ordinati in modo deterministico per `(timestamp_utc, request_id)`.

### Finestre

`comuni.finestre_per_ip(events, window_sec)`:

1. `build_windows` crea finestre di durata `WINDOW_SIZE_SEC` (default **60 s**) ancorate al timestamp del primo evento della lista passata (non a orari di calendario).
2. Le finestre sono half-open `[start, end)`.
3. Solo le finestre **non vuote** vengono emesse.
4. Ogni finestra viene poi divisa per IP: si ottiene una sequenza di coppie `(fine_finestra, ip)` con gli eventi di quell'IP in quella finestra.

Questo è il punto di partenza di rate, enumerazione, progressione e Isolation Forest. `01_base` e il payload di `02`/`03` lavorano invece **per singola richiesta**.

### Formato `Allarme`

Definito in `comuni.py`:

- `tentativo`: nome del rilevatore/componente
- `granularita`: `"richiesta"` o `"finestra"`
- `timestamp_utc`, `ip`, `request_id` (vuoto per allarmi a finestra)
- `score`: già arrotondato a `SCORE_DECIMAL_PLACES` (4 decimali)
- `features`: dettaglio leggibile del punteggio
- `valori_normali`: soglia usata, percentile, ecc.
- `finestra_start` / `finestra_end` per gli allarmi a finestra

---

## 2. Primitive condivise

### Mediana, MAD e z modificato

Dove serve una soglia robusta si usano mediana e MAD, non media e deviazione standard, perché pochi outlier non spostano la stima.

Per la statistica di rate si usa la **modified z-score**:

\[
z = 0.6745 \cdot \frac{\text{scarto}}{\text{scala}}
\]

dove il fattore 0.6745 rende la MAD confrontabile con la deviazione standard di una normale.

### Soglia da percentile

`calibra_soglia(scores_val, percentile)` calcola il percentile con interpolazione lineare, come `numpy.percentile`, usando **solo** i punteggi di validazione/calibrazione. Il test non partecipa mai alla scelta della soglia.

### p-value empirico

`p_value_empirico(score, campione_ordinato)`:

\[
p = \frac{1 + \#\{\text{campione} \ge \text{score}\}}{N + 1}
\]

Il `+1` evita `p=0` e mantiene il confronto con α sempre definito. Valori piccoli = anomalia.

### Incidente

In valutazione, gli allarmi dello stesso IP con distanza temporale ≤ `INCIDENT_GAP_SEC` (default **300 s**) vengono fusi in un singolo incidente. Il numero di incidenti per ora è la metrica operativa: un attacco che genera molti allarmi ravvicinati conta come **un** incidente, non molti.

---

## 3. `01_base`: regola fissa sulla lunghezza dell'URI

File: `rilevatore_01_base.py`

### Addestramento

Solo su `train`:

1. Prende `len(event["raw_uri"])` di ogni evento (lunghezza della stringa originale, non del path decodificato).
2. Calcola:
   - `mediana = median(lunghezze)`
   - `mad = median(|x - mediana|)`
3. Se `mad == 0`, usa `mad_effettiva = 1 / BASE_MAD_K` (con `BASE_MAD_K = 5.0`).
   Serve a evitare divisioni per zero quando in train la lunghezza è quasi costante.

### Punteggio

Per ogni evento ordinato di `test`:

\[
\text{scarto} = \max(0, \text{lunghezza} - \text{mediana})
\]

\[
\text{score} = \frac{\text{scarto}}{\text{mad\_effettiva}}
\]

Arrotondato a 4 decimali. Lo score è monodirezionale: **solo URI più lunghi** della mediana vengono considerati anomali; URI più corti danno scarto zero.

### Allarme

- Granularità: **per richiesta**
- Regola fissa: allarme se `score > BASE_MAD_K` (default **5.0**)
- Non ha `punteggi()`: la valutazione lo tratta come regola fissa, senza calibrare una soglia.
- `features`: lunghezza URI, scarto, mediana, `mad_effettiva`, `mad_originale`

È il rilevatore di riferimento semplice: misura solo la lunghezza grezza dell'URI.

---

## 4. `02_char_distribution`: distribuzione dei caratteri nei parametri

File: `rilevatore_02_char_distribution.py`

L'idea viene da Kruegel e Vigna (2003): se in una richiesta i valori dei parametri usano caratteri rari o inusuali rispetto al traffico normale, la richiesta è sospetta. In più, un nome di parametro mai visto in train ha un costo.

### Addestramento (`addestra`)

Solo su `train`:

1. Per ogni evento e ogni coppia `(nome_parametro, valore)` (query + body):
   - aggiorna `conteggi[nome_parametro][carattere] += 1` per ogni carattere del valore
   - aggiorna il contatore globale dei caratteri
   - incrementa il conteggio dei nomi di parametro (`totale_nomi`, `nomi_visti`)
2. Costruisce, per ogni parametro noto, la sua distribuzione di caratteri con smoothing additivo α:

   \[
   \text{denom}_k = \text{totale caratteri del parametro } k + \alpha \cdot (\#\text{caratteri distinti}_k + 1)
   \]

3. Per i parametri sconosciuti si usa la distribuzione globale:
   - `counter = contatori_globali`
   - `denom = denom_globali`
4. Costo dei nomi sconosciuti:

   \[
   \text{denom\_nomi} = \text{totale occorrenze di parametri in train} + \alpha \cdot (\#\text{nomi distinti} + 1)
   \]

   \[
   \text{costo\_nome\_sconosciuto} = -\ln\left(\frac{\alpha}{\text{denom\_nomi}}\right)
   \]

α di default: `CHAR_DISTRIBUTION_SMOOTHING_ALPHA = 0.001`.

### Punteggio (`score_evento`)

Per un evento:

1. Per ogni parametro `(nome, valore)`:
   - sceglie la distribuzione del nome se noto, altrimenti quella globale
   - per ogni carattere `c` del valore somma:

     \[
     -\ln\left(\frac{\text{conteggio}(c) + \alpha}{\text{denom}}\right)
     \]

   - cioè una log-verosimiglianza negativa: caratteri rari o mai visti costano molto.
2. Per ogni **nome di parametro distinto** mai visto in train aggiunge una volta `costo_nome_sconosciuto`.
3. Somma tutto e arrotonda a 4 decimali.

Quindi lo score combina due segnali:

- caratteri rari nei **valori**;
- **nomi** di parametro nuovi.

### Dettaglio restituito

Oltre allo score, `score_evento` restituisce:

- coppie elaborate;
- `n_parametri`, `n_caratteri`;
- nome del parametro più sospetto, carattere più raro e relativo contributo;
- parametri sconosciuti (ordinati);
- `percentile_val` = 99.5.

### Allarme

- Granularità: **per richiesta**
- `rileva(train, val, test)`:
  1. addestra su `train`;
  2. calcola i punteggi su `val`;
  3. fissa la soglia al **percentile 99.5** dei punteggi di `val`;
  4. emette allarmi per gli eventi di `test` con `score > soglia`.
- `prepara_punteggi` fa lo stesso ma separa l'addestramento dallo scoring: addestra una volta su `train`, calcola i punteggi di `val` e restituisce lo stato per riusare lo stesso modello su `test` (usato dalla valutazione e da `03_hybrid`).

Nota: un evento senza parametri ha score 0.

---

## 5. `03_hybrid`

File: `rilevatore_03_hybrid.py` più i moduli `progressione.py` ed `enumerazione.py`.

`03_hybrid` non è un modello unico: è un **ensemble a quattro componenti**, ognuno con il proprio punteggio e la propria soglia.

| Componente | Granularità | Cosa misura |
| --- | --- | --- |
| `payload` | richiesta | score di `02_char_distribution` |
| `progressione` | finestra/IP | tempo speso ancora in fase di ingresso nella sessione |
| `rate` | finestra/IP | eccesso persistente di richieste nella finestra |
| `enumerazione` | finestra/IP | path numerici ripetuti e template nuovi |

### 5.1 Componente `payload`

Riusa esattamente `02_char_distribution`:

1. addestra il modello su `train`;
2. calcola un punteggio per ogni evento;
3. crea un allarme candidato per richiesta con `componente="payload"`.

Il suo allarme candidato include anche le feature degli altri componenti nella stessa finestra (progressione, rate grezzo/persistente, enumerazione), così la spiegazione resta completa.

### 5.2 Componente `progressione`

File: `progressione.py`

#### Apprendimento dai path normali (`apprendi_flusso`)

Su `train`, ordinato:

- per ogni IP si guardano i path in ordine;
- è path di ingresso solo quello visto **esclusivamente** come primo evento di tutte le sessioni;
- `interni` = tutti i path visti in train meno i path di ingresso esclusivi.

In pratica un path che in qualche sessione compare dopo il primo evento è interno: la scansione o l'accesso a risorse fuori dai path normali apre una sequenza d'ingresso, mentre un ritorno su un path interno la chiude.

#### Punteggio (`punteggi_progressione`)

Si scorre la sequenza di finestre `(fine, ip)` in ordine cronologico. Per ogni IP:

- si tiene l'ultimo timestamp visto, un insieme di path interni visti nella sessione e l'inizio dell'eventuale sequenza d'ingresso corrente;
- se è il primo evento dell'IP o è passato più di `PROGRESSIONE_SESSION_GAP_SEC` (**300 s**) dall'ultimo evento, inizia una **nuova sessione**, svuotando l'insieme dei path interni e azzerando la sequenza;
- per ogni evento della finestra:
  - se il path è in `interni`, lo aggiunge all'insieme e, quando l'insieme raggiunge `PROGRESSIONE_MIN_INTERNI` (default **1**), chiude la sequenza d'ingresso;
  - altrimenti, se non c'è una sequenza aperta, la apre al timestamp dell'evento.
- Se non c'è una sequenza d'ingresso aperta, il punteggio è **0**; altrimenti il punteggio è il tempo trascorso dalla sua apertura alla fine della finestra.

L'idea: un client normale alterna rapidamente percorsi interni e non interni; un client che insiste a lungo su percorsi non interni accumula punteggio crescente, anche dopo aver visitato pagine interne in precedenza.

Nota: lo score usa la **fine della finestra**, non il timestamp del singolo evento; e lo stato della sessione prosegue tra finestre finché il gap tra eventi consecutivi resta ≤ 300 s.

### 5.3 Componente `rate`

File: `rilevatore_03_hybrid.py`, in collaborazione con `comuni.tasso_deviante` e `comuni.p_value_empirico`.

#### Punteggio grezzo per finestra/IP

Per ogni IP, si considerano le finestre attive in ordine cronologico (quelle con almeno una richiesta; le finestre vuote non vengono inserite come zeri sintetici, perché falserebbero mediana e MAD).

Per ogni finestra con conteggio `n` richieste:

- storia = conteggi delle ultime `RATE_HISTORY_WINDOWS` finestre attive precedenti (default **12**);
- se la storia è vuota, score = 0 (fase di riscaldamento);
- altrimenti:

  - `mediana = median(storia)`
  - `mad = median(|x - mediana|)`
  - scala = `max(mad, sqrt(max(mediana, 1)))`
    (il floor con radice della mediana evita che una MAD nulla renda esplosivo lo score ed è coerente con la variabilità di conteggi di tipo Poisson)
  - scarto = `max(0, n - mediana)` — solo eccessi sopra il normale
  - score = `0.6745 * scarto / scala`

#### P-value e persistenza

Il punteggio grezzo viene confrontato con la distribuzione dei punteggi grezzi di **calibrazione** (`val`):

\[
p = \frac{1 + \#\{\text{score\_val} \ge \text{score}\}}{N_{\text{val}} + 1}
\]

Con `RATE_VAL_PERCENTILE` (default **99.5**), α = `1 - 99.5/100 = 0.005`.

Poi si applica un filtro di **persistenza** per IP:

- si guarda la storia recente dei p-value dell'IP: `RATE_PERSISTENCE_M` finestre (default **3**);
- si richiede che almeno `RATE_PERSISTENCE_K` (default **2**) siano sotto α;
- se la condizione è vera, `score_rate = score_grezzo`;
- altrimenti `score_rate = 0`.

Quindi un singolo picco isolato viene azzerato: conta solo un aumento che persiste per almeno 2 finestre su 3.

### 5.4 Componente `enumerazione`

File: `enumerazione.py`

#### Normalizzazione dei path (`normalizza_path`)

Ogni segmento del path composto solo da cifre viene sostituito con `{n}`:

- `/api/Products/123` → `/api/Products/{n}`
- `/rest/basket/8` → `/rest/basket/{n}`

#### Apprendimento del vocabolario normale

`impara_vocabolario(train)` apprende SOLO da `train` (nessuna etichetta):
l'insieme dei template di path, il conteggio delle coppie `(metodo, template)`
e la quota di esiti `401/403/404` per template. `impara_template(train)` resta
come scorciatoia per i soli template.

#### Punteggio per finestra/IP

Per ogni finestra attiva e IP:

1. raggruppa i **path distinti** della finestra per template e li unisce alla
   memoria breve delle ultime `ENUMERAZIONE_ID_HISTORY_WINDOWS` finestre dello
   stesso IP (default 3): così anche l'IDOR lento accumula ID crescenti;
2. sceglie il template con più ID/path distinti (a parità, ordine lessicografico per determinismo);
3. conta i template presenti nella finestra che **non** compaiono in train;
4. somma il massimo numero di valori distinti sul parametro query più enumerato;
5. somma il contributo delle coppie `(metodo, template)` della finestra:
   `1/(1 + conteggio_train)`, quindi massimo (1) per le coppie sconosciute,
   decrescente per quelle rare e piccolo per quelle comuni;
6. somma l'eccesso massimo per template di esiti `401/403/404` rispetto al
   valore atteso dalla quota normale appresa in train.

   \[
   \text{score} = \#\text{ID distinti} + \#\text{template sconosciuti} + \#\text{query distinti}
     + \text{contributo metodo} + \text{contributo esiti}
   \]

Tutti i contributi restano esposti come feature separate; la soglia operativa
è sempre calibrata su `cal`, quindi un 404 normale isolato o il normale
"distrutto" non vengono scartati con regole hard-coded. Il componente rileva
così enumerazione di ID (anche lenta), template e metodi anomali, e picchi di
esiti di errore concentrati.

### 5.5 Calibrazione e unione dei componenti

#### In modalità standalone (`rileva`)

1. Si calcolano i punteggi dei quattro componenti su `val`.
2. Per ogni componente si calcola il **percentile 99.5** dei propri punteggi di `val` come soglia.
3. Su `test` si filtrano i candidati con `score > soglia_componente`.
4. Gli allarmi a finestra dello stesso `(finestra, IP)` vengono fusi in **un solo allarme**: vince quello con margine maggiore `score - soglia`; a parità vince il nome componente lessicograficamente minore.
5. Gli allarmi `payload` restano per richiesta e non vengono fusi con quelli a finestra.

#### In valutazione

La calibrazione non usa più il percentile 99.5 fisso, ma il **punto operativo** descritto sotto: il budget di falsi incidenti/ora viene ripartito in parti uguali tra i quattro componenti, poi si controlla che l'unione rispetti il limite complessivo.

---

## 6. `04_isolation_forest`

File: `rilevatore_04_isolation_forest.py`

### Idea

Isolation Forest è un modello non supervisionato: isola gli outlier tramite alberi casuali. Non usa etichette di attacco. Lavora su **finestre aggregate per IP**.

### Feature di finestra (`feature_finestra`)

Per ogni finestra `(fine, ip)` con `n` richieste:

1. `n_richieste` — numero richieste nella finestra
2. `quota_4xx` — frazione di risposte 4xx
3. `quota_5xx` — frazione di risposte 5xx
4. `lunghezza_media_parametri` — media della lunghezza dei valori dei parametri
5. `quota_caratteri_speciali` — frazione di caratteri non alfanumerici nei valori dei parametri
6. `entropia_path` — entropia di Shannon in bit sulla distribuzione dei path della finestra
7. `n_path_distinti` — numero di path distinti nella finestra

nessuna feature usa IP o user-agent.

### Addestramento

- Si costruiscono le finestre da `train` con `finestre_per_ip`.
- Si addestra `IsolationForest` con:
  - `n_estimators = 200`
  - `max_samples = 256`
  - `contamination = "auto"`
  - `random_state` = `SEED_ISOLATION_FOREST` (default **505**)
  - `n_jobs = 1` per determinismo tra macchine
- Il seed è validato come intero nell'intervallo previsto.
- L'import di scikit-learn è locale alla funzione (lazy import), così il resto del progetto non ne dipende se non serve.

### Punteggio

Per ogni finestra:

\[
\text{score} = -\text{score\_samples}(\text{feature})
\]

Il segno è invertito: punteggio più alto = più anomalo. Arrotondato a 4 decimali.

### Allarme

- Granularità: **finestra/IP**
- Modalità standalone: soglia = percentile 99.5 dei punteggi di `val`, allarme se `score > soglia`.
- In valutazione: soglia scelta dal punto operativo sul cal.

---

## 7. Dalla richiesta all'allarme: flusso completo in valutazione

L'orchestrazione è in `src/esperimento/valutazione/esecuzione.py` e `soglie.py`.

### 1. Separazione dei dati

- `train`: solo traffico normale, usato per addestrare i modelli.
- `cal` (chiamato `val` nelle firme dei rilevatori): usato **solo** per calibrare soglie e curve.
- `test`: usato solo per generare punteggi e allarmi.

### 2. Preparazione di ogni rilevatore

Per ogni rilevatore nella matrice:

- se il modulo espone `punteggi`/`prepara_punteggi` (02, 03, 04), si prepara lo stato su train e si producono i candidati di calibrazione;
- `01_base` non espone punteggi candidati: viene eseguito con la sua regola fissa e restituisce direttamente gli allarmi di calibrazione.

### 3. Scelta del punto operativo

`scegli_punto_operativo` in `soglie.py`:

- Limite: `MAX_FALSE_INCIDENTS_PER_HOUR` (default **1.0** falso incidente/ora).
- **Senza componenti** (`01_base`, `02`, `04`):
  - si ordinano i punteggi dei candidati di calibrazione;
  - si sceglie la soglia più bassa (quindi più sensibile) che, applicata ai candidati di cal, produce al massimo il limite di falsi incidenti/ora.
- **Con componenti** (`03_hybrid`):
  - il budget di 1.0 falso incidente/ora viene diviso in parti uguali tra i quattro componenti: **0.25 ciascuno**;
  - per ogni componente si sceglie la soglia più sensibile che rispetti il proprio budget;
  - si calcola l'unione degli allarmi filtrati e, se supera il limite complessivo, si alza la soglia del componente più attivo finché rientra nel limite.

Gli incidenti sono raggruppati per IP con la regola del gap di 300 s descritta sopra.

### 4. Applicazione al test

- Si calcolano i punteggi dei candidati di `test` con lo **stesso stato** appreso su `train` (nessun riaddestramento su cal o test).
- Si applicano le soglie scelte su cal, con confronto stretto `score > soglia`.
- Per `03_hybrid`, gli allarmi a finestra dello stesso `(finestra, IP)` vengono fusi tenendo il componente con margine maggiore `score - soglia`.
- Si calcola la copertura degli episodi di attacco:
  - allarme per richiesta: stesso IP e `request_id` dell'episodio;
  - allarme per finestra: sovrapposizione temporale tra finestra dell'allarme e intervallo dell'episodio.

---

## 8. Tabella riassuntiva

| Rilevatore | Unità | Feature / segnale | Punteggio | Soglia (standalone) |
| --- | --- | --- | --- | --- |
| `01_base` | richiesta | lunghezza `raw_uri` | scarto dalla mediana / MAD | fissa `K = 5` |
| `02_char_distribution` | richiesta | log-verosimiglianza negativa di caratteri e nomi parametro | somma costi caratteri + nomi sconosciuti | percentile 99.5 su `val` |
| `03_hybrid` payload | richiesta | come `02` | score `02` | percentile 99.5 per componente |
| `03_hybrid` progressione | finestra/IP | secondi in fase di ingresso dall'inizio sessione | secondi, 0 dopo uscita | percentile 99.5 per componente |
| `03_hybrid` rate | finestra/IP | conteggio richieste vs storia di 12 finestre attive | modified z-score, solo se persistente | percentile 99.5 per componente |
| `03_hybrid` enumerazione | finestra/IP | path numerici e template nuovi | path distinti max + template sconosciuti | percentile 99.5 per componente |
| `04_isolation_forest` | finestra/IP | 7 feature aggregate | `-score_samples` | percentile 99.5 su `val` |

In valutazione ufficiale, le soglie a percentile 99.5 vengono sostituite dal punto operativo calibrato su `cal` con budget di **1 falso incidente/ora** (diviso in 0.25 per componente in `03_hybrid`).
