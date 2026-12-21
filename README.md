# Attacco e difesa di un'applicazione web

Stack didattico isolato: OWASP Juice Shop dietro Nginx, traffico normale generato con
Locust, una campagna di attacco dal container `attacker` e un rilevatore di anomalie
addestrato solo sul traffico normale.

> **Contenuto:** ambiente isolato, generazione del traffico, campagna di attacco,
> dataset verificato, quattro rilevatori addestrati solo sul traffico normale e sweep
> dei parametri. La sezione «Esperimento completo» raccoglie tutti i passi manuali per
> condurre l'esperimento.

## Requisiti

- Docker Engine o Docker Desktop con Compose v2.
- Piattaforma unica `linux/amd64` (`PLATFORM` in `config.env`). Su macOS Apple Silicon
  il progetto gira in emulazione: è accettato, solo più lento.
- Ambiente verificato: Docker Desktop con ~7.75 GiB di RAM su macOS arm64.
  Il minimo per macOS va determinato con la prima prova completa dello stack.
- `python3` sull'host per gli script di verifica in `scripts/` (es. `verifica_log.py`).

## Configurazione

Tutti i parametri stanno in `config.env`: immagini e digest, subnet, durate, seed,
soglie, percorsi. Nessuno script accetta valori cablati. Compose va sempre lanciato con
`--env-file config.env`:

```bash
docker compose --env-file config.env up -d juice-shop nginx
```

## Avvio dell'ambiente e log di Nginx

1. Prepara immagini, verifica digest e piattaforma, controlla il modulo `njs` (piano B)
   e la coerenza di `nginx/nginx.conf` con `config.env`:

   ```bash
   bash scripts/00_prepara.sh
   ```

2. Avvia lo stack minimo (solo Nginx e Juice Shop, nessuna porta esposta sull'host):

   ```bash
   docker compose --env-file config.env up -d juice-shop nginx
   ```

3. Attendi che Juice Shop risponda, poi esegui il controllo di uscita della fase:
   dieci richieste di prova (incluse POST JSON) e verifica che ognuna compaia nel log
   con tutti i campi e l'IP `X-Forwarded-For`:

   ```bash
   python3 scripts/verifica_log.py
   ```

4. Leggi il log di accesso dal volume (file regolare, non symlink a stdout):

   ```bash
   docker exec nginx cat /var/log/nginx/access.jsonl
   ```

5. Spegni lo stack:

   ```bash
   docker compose --env-file config.env down
   ```

## Esperimento completo

Ordine dei passi:

1. **Traffico normale** (`scripts/01_genera_traffico.sh <run>`): tre run
   `train`, `val`, `test`, con manifest in `results/run_<run>.json` e log copiato in
   `data/<run>_nginx.log`.
2. **Attacchi** (`scripts/02_attacchi.sh`): campagna dal container `attacker`
   durante la run di test, registro in `registro_attacchi.csv`.
3. **Dataset e release** (`scripts/03_pubblica.sh`): impronte in `dati.sha256`.
4. **Rigenerazione dei risultati** (`rigenera.sh` nel container di valutazione):
   tabelle, figure e `relazione.pdf` in `results/`.

### Generazione del traffico

```bash
RUN_PROFILE=dev bash scripts/01_genera_traffico.sh train
RUN_PROFILE=dev bash scripts/01_genera_traffico.sh val
RUN_PROFILE=dev bash scripts/01_genera_traffico.sh test
python3 -m unittest tests/test_traffico.py -v
```

`RUN_PROFILE=dev` riduce la durata a 2 minuti per le prove; senza override si usano
durata, utenti e seed di `config.env` (profilo `prod`). Ogni run scrive
`results/run_<run>.json` e copia il log in `data/<run>_nginx.log`. La run `test`
avvia anche la campagna di `scripts/02_attacchi.sh` in parallelo a Locust.

### Campagna di attacco

```bash
bash scripts/00_prepara.sh
RUN_PROFILE=dev bash scripts/01_genera_traffico.sh test
python3 -m unittest tests/test_attacchi.py -v
```

La campagna gira dal container `attacker` su `linux/amd64` con nikto, ffuf e sqlmap.
Ogni riga di `data/registro_attacchi.csv` riporta inizio/fine UTC, IP del pool,
strumento e categoria OWASP 2025. Ricostruire l'immagine con `00_prepara.sh` dopo
una modifica ad `attacchi/`, altrimenti il container usa il codice precedente.
Senza `RUN_PROFILE=dev` la run usa il profilo `prod` (30 minuti): la campagna
copre 22 episodi distinti: 18 storici (16 più due episodi "slow" con parametri
puliti e pause lunghe, `ATTACK_SLOW_*`) più quattro gruppi di challenge Juice Shop
(`config`, `access`, `auth`, `injection`) eseguiti all'inizio di ogni ciclo.

Le challenge sono in `attacchi/challenges.py`: implementano 24 soluzioni lato server
prese dalla guida ufficiale (FTP/intranet, security policy, metrics, errori, backup,
traduzioni, log, IDOR/cestino/feedback/redirect, credenziali note, reset password,
JWT non firmato, SQLi, XSS persistente, NoSQL). Sono escluse le challenge che
richiedono browser/DOM, blockchain, servizi esterni, interazioni UI o upload non
riproducibili via HTTP. Lo script accetta `<url> <ip> <gruppo>`, usa solo l'origine
interna, non segue redirect, invia `X-Forwarded-For` e legge il timeout da
`CHALLENGE_TIMEOUT_SEC`. Tutte le richieste restano verso `nginx` nella rete interna.

### Dataset e release

```bash
python3 -m unittest tests/test_dataset.py -v
# dopo aver compilato GITHUB_REPO in config.env e autenticato `gh`:
bash scripts/03_pubblica.sh
python3 scarica_dati.py
```

`src/dataset.py` legge log e manifest, applica la pipeline deterministica e
costruisce finestre da 60 secondi; `ip` e `user_agent` restano metadati non-feature.
`dati.sha256` riporta le impronte dei tre log, del registro e dei manifest:
`scarica_dati.py` si ferma se un file manca o un byte è cambiato. Finché
`GITHUB_REPO` è il segnaposto, `03_pubblica.sh` si ferma senza pubblicare.

### Rilevatori

```bash
python3 -m unittest tests/test_rilevatori.py -v
# con sklearn reale, in un container isolato che non tocca le run in corso:
docker run --rm --network none --platform linux/amd64 \
  -v "$PWD:/progetto:ro" cyberai-valutazione:local \
  python3 -m unittest discover -s /progetto/tests -p 'test_rilevatori.py' -v

# sweep dei parametri e grafici: prima costruisce il tag temporaneo, poi lo usa.
# VALUTAZIONE_IMAGE, GRAFICI_IMAGE e MATPLOTLIB_VERSION vengono da config.env.
source config.env
docker build --platform linux/amd64 -f Dockerfile.grafici \
  --build-arg BASE_IMAGE="$VALUTAZIONE_IMAGE" \
  --build-arg MATPLOTLIB_VERSION="$MATPLOTLIB_VERSION" \
  -t "$GRAFICI_IMAGE" .
docker run --rm --network none --platform linux/amd64 \
  -v "$PWD:/progetto" -w /progetto "$GRAFICI_IMAGE" \
  python3 -m src.sweep_parametri
# dopo la run in corso e lo sweep: rimuove il tag temporaneo
docker rmi "$GRAFICI_IMAGE"
```

Usa `python3 -m src.sweep_parametri`: con `python3 src/sweep_parametri.py` la radice
del repository non finisce nello `sys.path` e gli import `from src import ...` falliscono.

I quattro rilevatori sono in `src/tentativo*.py`; score, soglie e parametri regolabili
sono spiegati nella sezione «Soglie e parametri dei rilevatori» più avanti.

### Valutazione e tabelle (Fase 6)

```bash
docker run --rm --network none --platform linux/amd64 \
  -v "$PWD:/progetto" -w /progetto cyberai-valutazione:local \
  python3 -m src.valutazione
python3 -m unittest tests/test_fase6_valutazione.py -v
```

Genera `results/tabella_valutazione.md` (falsi allarmi/ora, recall per episodio,
ritardo medio, costo di calcolo, spiegabilità, `entro_budget`, `vincitore`) e
`results/tabella_confronto.md` (matrice per categoria OWASP). `valutazione.py` è
l'unico modulo che legge `registro_attacchi.csv`; nessun numero è scritto a mano.
Il costo in secondi dipende dalla CPU: è riportato ma escluso dal confronto
deterministico tra macchine.

### Contenuto di `data/`

- `train_nginx.log`, `val_nginx.log`, `test_nginx.log`: log JSONL grezzi copiati da
  Nginx a fine run. `train` e `val` contengono solo traffico normale (IP simulati
  `10.55.1.x`) e servono rispettivamente al fit dei modelli/scaler e alla scelta
  delle soglie; `test` contiene traffico normale e attacchi simultanei (IP del pool
  `10.55.2.x`) ed è usato solo per la valutazione.
- Ogni riga riporta `timestamp` UTC, `ip` (da `X-Forwarded-For`), `method`, `uri`,
  `status`, `bytes_sent`, `user_agent`, `request_time`, `request_id` e `body`.
- `registro_attacchi.csv` contiene gli episodi d'attacco (inizio/fine, IP, strumento,
  tipo, categoria OWASP): entra solo nella valutazione per il matching, mai come feature.
- `results/run_<run>.json` riporta start/end pianificati e reali, profilo, seed e utenti;
  `src/dataset.py` usa `start_run_utc` per scartare il prefisso di warmup.
- Tutte e tre le run ufficiali usano il profilo `prod` (30 minuti, 15 utenti): ogni log
  contiene circa 10.000 richieste normali e 30 finestre da 60 secondi; `test` include
  anche circa 1.000 richieste d'attacco. Il profilo `dev` (2 minuti) resta solo per
  controlli rapidi.
  quindi molto più piccole di `test` (profilo `prod`, 30 minuti): per le run ufficiali
  usare `prod` per tutte e tre.

## Soglie e parametri dei rilevatori

### Il protocollo in tre tempi

1. **Fit su `train`** (solo traffico normale): si impara com'è il normale.
2. **Calibrazione su `val`** (ancora solo normale): per A, B e C si calcola lo score di
   ogni osservazione di val e si prende il percentile `T*_VAL_PERCENTILE` (= 99,5) di
   quei score. È la soglia θ: il 99,5% del normale sta sotto, quindi ci aspettiamo circa
   lo 0,5% di falsi allarmi. `calibra_soglia()` fa interpolazione lineare come
   `numpy.percentile`, senza dipendenze esterne.
3. **Scoring su `test`**: si calcola lo score e si allarma se `score > θ`. Il test non
   influenza mai la soglia: contiene gli attacchi e il confronto sarebbe truccato.

Ogni allarme porta `score`, `features` e `valori_normali`, usati dopo dalla spiegazione.

| Tentativo | Score | Soglia di allarme | Granularità |
| --- | --- | --- | --- |
| T0 | scarto dalla mediana, in unità MAD | `T0_MAD_K` = 5 (regola fissa del laboratorio) | per richiesta |
| A | −log-verosimiglianza dei caratteri dei parametri | percentile 99,5 degli score di val | per richiesta |
| B | −`score_samples` di Isolation Forest | percentile 99,5 degli score di val | per finestra/IP |
| C | endpoint interni senza ingresso + path mai visti | percentile 99,5 degli score di val | per finestra/IP |

T0 è l'eccezione: la regola è «oltre 5 MAD», quindi `val` non entra nella decisione.
`T0_VAL_PERCENTILE` resta in config solo per la baseline di confronto con il percentile
del normale nella tabella di valutazione. Il Tentativo C segue la sequenza di endpoint
delle slide del corso (`POST /login → GET /a → /b → /c`), senza n-grammi.

### Su quali parametri si gioca l'esperimento

Tutto si cambia in `config.env` (mai nel codice). Si varia **una manopola alla volta**, senza mai guardare il test.

| Parametro | Tentativo | Effetto se lo si aumenta |
| --- | --- | --- |
| `T0_MAD_K` (5.0) | 0 | Soglia più alta: meno falsi allarmi, ma si perdono le anomalie deboli. È la manopola principale di T0. |
| `TA_SMOOTHING_ALPHA` (1e-3) | A | Caratteri rari diventano meno sorprendenti: meno allarmi e minore sensibilità a `'` e metacaratteri SQL/XSS. |
| `TA_VAL_PERCENTILE` (99,5) | A | Soglia più alta su val: meno falsi allarmi, recall più basso. |
| `TB_N_ESTIMATORS` (200) | B | Punteggi più stabili e calcolo più lento; cambia poco la rilevazione. |
| `TB_MAX_SAMPLES` (256) | B | Più campioni per albero: isolamento più fine, ma più lento. Con `WINDOW_SIZE_SEC=60` le finestre di train sono 437 e il valore è usato interamente; con 180 secondi sono 150 e sklearn lo limita a 150 (warning non bloccante). |
| `TB_CONTAMINATION` (auto) | B | Parametro interno di Isolation Forest: con `score_samples` non sposta la soglia operativa. Il budget reale è `TB_VAL_PERCENTILE`. |
| `TB_VAL_PERCENTILE` (99,5) | B | Soglia più alta su val: meno falsi allarmi per finestra/IP, recall più basso. |
| `TC_VAL_PERCENTILE` (99,5) | C | Stesso effetto sulle finestre di sequenza. |
| `WINDOW_SIZE_SEC` (60) | B, C | Finestre più lunghe: feature più regolari, ma ritardo minimo di rilevamento maggiore (almeno la durata della finestra). |
| `SCORE_DECIMAL_PLACES` (4) | tutti | Arrotondamento: non cambia la performance, ma se troppo grossolano può far collassare score vicini alla soglia. |
| `MAX_FA_PER_HOUR` (1.0) | regola di confronto | Non è un parametro del rilevatore: è il budget con cui si sceglie il vincitore. |

`SEED_MODEL` e `TB_N_JOBS=1` servono alla riproducibilità, non alla performance:
`n_jobs=-1` è vietato perché il risultato dipenderebbe dal numero di core dell'host.
`MAX_BODY_LOG_BYTES` e `MAX_URL_DECODE_PASSES` agiscono a monte, su tutti i tentativi:
troncando o decodificando più o meno si cambiano le feature stesse.

**Il cuore dell'esperimento:** fissato il dataset verificato da `dati.sha256`, si
ricalcolano le soglie su train/val, si scored `test` e si confrontano falsi
allarmi/ora e recall per episodio. Vince chi è entro `MAX_FA_PER_HOUR` con il recall più
alto (spareggi: ritardo, poi spiegabilità); se nessuno rientra, vince chi ha meno falsi
allarmi. Le soglie non si ritoccano dopo aver visto i numeri del test.

### Grafici al variare dei parametri

Per vedere l'effetto delle manopole, `src/sweep_parametri.py` carica `train`/`val`/`test`
**una sola volta** e poi, per ogni coppia modulo/parametro, cambia solo quel valore
secondo la griglia `SWEEP_*` di `config.env`. Per ogni punto ricalcola score, soglie e
allarmi con gli stessi dati e produce due metriche: falsi allarmi/ora (con il warmup
escluso dal denominatore) e recall per episodio (matching per episodio: puntuale per T0/A, per
sovrapposizione di finestra per B/C).

In `results/` scrive, per ogni coppia, un `sweep_<tentativo>_<parametro>.csv` e un
`.png` con due pannelli (FA/ora e recall contro il valore del parametro). Il grafico
serve a scegliere il punto di funzionamento prima della valutazione finale: non modifica le soglie
usate sul test e non introduce numeri scritti a mano nella relazione.

### Sequenza e progressione del flusso (esperimento)

`esperimenti/ordine.py` contiene le varianti provate per modellare la sequenza degli endpoint senza
n-grammi:

- **ordine parziale** (`C-ordine`, `C-ordine+tasso`, `C-ordine-rate`, `C-ordine-rate+tasso`):
  prerequisiti con supporto `C_ORDER_SUPPORT` e rango tipico di prima visita con
  `C_ORDER_TOLERANCE`, conteggi assoluti o normalizzati per richieste. Il risultato
  apparente di `C-ordine-rate+tasso` è un artefatto: `tasso_deviante` è bilaterale
  (`|n - mediana| / MAD`), quindi una finestra con una sola richiesta vale quanto una
  con molte e la soglia si regge su finestre sparse; in più il recall D22 accetta
  qualsiasi IP del pool attaccante, non lo stesso IP dell'episodio.
- **progressione di flusso** (`C-progressione`): dal training si apprendono gli
  endpoint d'ingresso (primi path delle sessioni) e gli endpoint interni; una sessione
  esce dalla fase d'ingresso quando visita `C_ORDER_MIN_INTERIOR` path interni distinti.
  Lo score di una finestra è il tempo trascorso in fase d'ingresso (zero se la sessione
  è uscita); la soglia viene da `val`. Non usa n-grammi né novità dei path.

```bash
python3 -m esperimenti.valuta_strategie --nome <nome>
```

Scrive `results/esperimenti/<nome>.csv` e `.md` con tutti i rilevatori, il recall D22
e il `recall_stretto` (stesso IP dell'episodio), più il vincitore D22. La variante
`C-progressione` è quella che regge meglio sulla campagna realistica con path noti;
confronti e razionali in `results/esperimenti/confronto_progressione.md`.

### Fusione B+C (quinto tentativo, esperimento)

`esperimenti/fusione.py` combina gli allarmi a finestra di B e C sulla stessa coppia
`(IP, finestra)`: **AND** tiene solo le finestre segnalate da entrambi, **OR** tiene
l'unione senza duplicati. Ogni allarme fuso conserva feature e soglie dei
componenti (gli score di B e C restano nelle feature, lo score fuso è binario); B resta
un modello opaco, quindi la fusione non è dichiarata spiegabile.
L'harness confronta le due politiche sia con il C ufficiale sia con `C-progressione`
(`BC-AND`, `BC-OR`, `BC-prog-AND`, `BC-prog-OR`).

L'OR eredita i falsi allarmi di B; l'AND con il C ufficiale non regge sulla campagna
realistica; l'AND con `C-progressione` azzera i falsi allarmi di B ma non batte
recall e costo di `C-progressione` da sola. Tabelle in
`results/esperimenti/confronto_fusione.md` (campagne realistica e con path nuovi) e
`results/esperimenti/fusione_*.csv`.

## Rete e isolamento

- Due reti Docker con `internal: true`: `lab_net` collega Nginx, Locust e attacker;
  `shop_net` collega solo Nginx e Juice Shop. Nessun container raggiunge Internet e
  Locust/attacker non possono raggiungere Juice Shop direttamente.
- Juice Shop non espone porte sull'host; solo Nginx è raggiungibile dagli altri servizi
  sulla rete interna (`TARGET_URL` in `config.env`).
- Gli IP simulati viaggiano in `X-Forwarded-For`; Nginx li ripristina con
  `set_real_ip_from` sulla subnet interna, quindi il log contiene l'IP di ogni utente
  virtuale e dell'attaccante.

## Limiti noti

- Emulazione `linux/amd64` su macOS arm64: tempi più lenti e non confrontabili con
  Linux x86_64.
- I dataset generati non stanno in Git: passano da GitHub Release con impronte in
  `dati.sha256`.
- Il Tentativo C non modella davvero una sequenza: è una whitelist dei path visti in
  train più un controllo d'ingresso. Nella campagna realistica con path noti
  (`ATTACK_REALISTIC_MODE=1`) il suo recall crolla da 1,000 a 0,269 e compaiono falsi
  allarmi: il confronto originario era un artefatto della novità dei path. Anche la
  variante senza whitelist (`esperimenti/c_flusso.py`) dà gli stessi numeri: il segnale
  reale è la presenza dell'endpoint d'ingresso.
- Il modello di progressione (`esperimenti/ordine.py`, `C-progressione`) assume che una
  sessione normale esca dalla fase d'ingresso in breve tempo: un visitatore legittimo
  da una sola pagina potrebbe essere segnalato, e un attaccante che visiti due endpoint
  interni normali prima di attaccare supera il controllo. Va inteso come complementare
  agli altri rilevatori. Non esiste un session id: lo stato per IP è cumulativo per
  tutta la run.
- Il recall D22 per episodio accetta qualsiasi IP del pool attaccante; il `recall_stretto`
  (stesso IP dell'episodio) è riportato come diagnostica nel harness: alcuni risultati
  sembrano migliori di quanto siano (per `C-ordine-rate+tasso` 0,942 contro 0,654).
- Lo script delle challenge copre 24 soluzioni server-side su 120 della guida ufficiale:
  le altre richiedono browser, blockchain, servizi esterni o interazioni UI. La verifica
  di riconoscimento è stata fatta con una run `dev` di 2 minuti e 4 episodi challenge
  (profilo diverso da `train`/`val`): C e `C-progressione` riconoscono gli episodi, B
  non allarma in questa run breve. Una run `prod` completa con le challenge non è stata
  rieseguita.
- La fusione OR non migliora il budget perché eredita i falsi allarmi di B; l'AND con
  `C-progressione` riduce i falsi allarmi di B ma costa più di `C-progressione` e ha
  recall inferiore. `C-progressione` resta il riferimento sperimentale.
