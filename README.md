# Attacco e difesa di un'applicazione web

Stack didattico isolato: OWASP Juice Shop dietro Nginx, traffico normale generato con
Locust, una campagna di attacco dal container `attacker` e un rilevatore di anomalie
addestrato solo sul traffico normale. Il piano completo è in `PLAN.md`; lo stato di
avanzamento in `docs/log_fasi.md`.

> **Stato:** Fase 5 chiusa. Restano da implementare la valutazione (Fase 6), la
> spiegazione (Fase 7), la riproducibilità (Fase 8) e la relazione (Fase 9). Le sezioni
> «Esperimento completo» vengono completate a ogni chiusura di fase: qui devono finire
> **tutti** i passi manuali per condurre l'esperimento.

## Requisiti

- Docker Engine o Docker Desktop con Compose v2.
- Piattaforma unica `linux/amd64` (`PLATFORM` in `config.env`). Su macOS Apple Silicon
  il progetto gira in emulazione: è accettato, solo più lento.
- Ambiente verificato per T1.4: Docker Desktop con ~7.75 GiB di RAM su macOS arm64.
  Il minimo per macOS va determinato con la prima prova completa dello stack (P12 in
  `PLAN.md`).
- `python3` sull'host per gli script di verifica in `scripts/` (es. `verifica_t14.py`).

## Configurazione

Tutti i parametri stanno in `config.env`: immagini e digest, subnet, durate, seed,
soglie, percorsi. Nessuno script accetta valori cablati. Compose va sempre lanciato con
`--env-file config.env`:

```bash
docker compose --env-file config.env up -d juice-shop nginx
```

## Fase 1 — ambiente e log di Nginx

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
   python3 scripts/verifica_t14.py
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

Da completare con le fasi successive. Ordine previsto:

1. **Traffico normale** (`scripts/01_genera_traffico.sh <run>`, Fase 2): tre run
   `train`, `val`, `test`, con manifest in `results/run_<run>.json` e log copiato in
   `data/<run>_nginx.log`.
2. **Attacchi** (`scripts/02_attacchi.sh`, Fase 3): campagna dal container `attacker`
   durante la run di test, registro in `registro_attacchi.csv`.
3. **Dataset e release** (`scripts/03_pubblica.sh`, Fase 4): impronte in `dati.sha256`.

### Comandi della Fase 2

```bash
RUN_PROFILE=dev bash scripts/01_genera_traffico.sh train
RUN_PROFILE=dev bash scripts/01_genera_traffico.sh val
RUN_PROFILE=dev bash scripts/01_genera_traffico.sh test
python3 -m unittest tests/test_fase2_traffico.py -v
```

`RUN_PROFILE=dev` riduce la durata a 2 minuti per le prove; senza override si usano
durata, utenti e seed di `config.env` (profilo `prod`). Ogni run scrive
`results/run_<run>.json` e copia il log in `data/<run>_nginx.log`. La run `test`
avvia anche la campagna di `scripts/02_attacchi.sh` in parallelo a Locust.

### Comandi della Fase 3

```bash
bash scripts/00_prepara.sh
RUN_PROFILE=dev bash scripts/01_genera_traffico.sh test
python3 -m unittest tests/test_fase3_attacchi.py -v
```

La campagna gira dal container `attacker` su `linux/amd64` con nikto, ffuf e sqlmap.
Ogni riga di `data/registro_attacchi.csv` riporta inizio/fine UTC, IP del pool,
strumento e categoria OWASP 2025. Ricostruire l'immagine con `00_prepara.sh` dopo
una modifica ad `attacchi/`, altrimenti il container usa il codice precedente.
Senza `RUN_PROFILE=dev` la run usa il profilo `prod` (30 minuti): la campagna
copre 15 tipi di attacco distinti e termina 2 minuti prima della fine della run.

### Comandi della Fase 4

```bash
python3 -m unittest tests/test_fase4_dataset.py -v
# dopo aver compilato GITHUB_REPO in config.env e autenticato `gh`:
bash scripts/03_pubblica.sh
python3 scarica_dati.py
```

`src/dataset.py` legge log e manifest, applica la pipeline deterministica (T4.2) e
costruisce finestre da 60 secondi; `ip` e `user_agent` restano metadati non-feature.
`dati.sha256` riporta le impronte dei tre log, del registro e dei manifest:
`scarica_dati.py` si ferma se un file manca o un byte è cambiato. Finché
`GITHUB_REPO` è il segnaposto, `03_pubblica.sh` si ferma senza pubblicare.

### Comandi della Fase 5

```bash
python3 -m unittest tests/test_fase5_rilevatori.py -v
# con sklearn reale, in un container isolato che non tocca le run in corso:
docker run --rm --network none --platform linux/amd64 \
  -v "$PWD:/progetto:ro" cyberai-valutazione:local \
  python3 -m unittest discover -s /progetto/tests -p 'test_fase5_rilevatori.py' -v
```

I quattro rilevatori sono in `src/tentativo*.py`; score, soglie e parametri regolabili
sono spiegati nella sezione «Soglie e parametri dei rilevatori» più avanti.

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
4. **Rigenerazione dei risultati** (`rigenera.sh` nel container di valutazione, Fase 8):
   tabelle, figure e `relazione.pdf` in `results/`.

## Soglie e parametri dei rilevatori (Fase 5)

### Il protocollo in tre tempi

1. **Fit su `train`** (solo traffico normale): si impara com'è il normale.
2. **Calibrazione su `val`** (ancora solo normale): per A, B e C si calcola lo score di
   ogni osservazione di val e si prende il percentile `T*_VAL_PERCENTILE` (= 99,5) di
   quei score. È la soglia θ: il 99,5% del normale sta sotto, quindi ci aspettiamo circa
   lo 0,5% di falsi allarmi. `calibra_soglia()` fa interpolazione lineare come
   `numpy.percentile`, senza dipendenze esterne.
3. **Scoring su `test`**: si calcola lo score e si allarma se `score > θ`. Il test non
   influenza mai la soglia: contiene gli attacchi e il confronto sarebbe truccato.

Ogni allarme porta `score`, `features` e `valori_normali`, usati dopo dalla spiegazione
(Fase 7).

| Tentativo | Score | Soglia di allarme | Granularità |
| --- | --- | --- | --- |
| T0 | scarto dalla mediana, in unità MAD | `T0_MAD_K` = 5 (regola fissa del laboratorio) | per richiesta |
| A | −log-verosimiglianza dei caratteri dei parametri | percentile 99,5 degli score di val | per richiesta |
| B | −`score_samples` di Isolation Forest | percentile 99,5 degli score di val | per finestra/IP |
| C | endpoint interni senza ingresso + path mai visti | percentile 99,5 degli score di val | per finestra/IP |

T0 è l'eccezione: la regola è «oltre 5 MAD», quindi `val` non entra nella decisione.
`T0_VAL_PERCENTILE` resta in config solo per la baseline di confronto con il percentile
del normale nella tabella della Fase 6. Il Tentativo C segue la sequenza di endpoint
delle slide del corso (`POST /login → GET /a → /b → /c`), senza n-grammi.

### Su quali parametri si gioca l'esperimento

Tutto si cambia in `config.env` (mai nel codice) e ogni modifica va annotata in
`docs/log_fasi.md`. Si varia **una manopola alla volta**, senza mai guardare il test.

| Parametro | Tentativo | Effetto se lo si aumenta |
| --- | --- | --- |
| `T0_MAD_K` (5.0) | 0 | Soglia più alta: meno falsi allarmi, ma si perdono le anomalie deboli. È la manopola principale di T0. |
| `TA_SMOOTHING_ALPHA` (1e-3) | A | Caratteri rari diventano meno sorprendenti: meno allarmi e minore sensibilità a `'` e metacaratteri SQL/XSS. |
| `TA_VAL_PERCENTILE` (99,5) | A | Soglia più alta su val: meno falsi allarmi, recall più basso. |
| `TB_N_ESTIMATORS` (200) | B | Punteggi più stabili e calcolo più lento; cambia poco la rilevazione. |
| `TB_MAX_SAMPLES` (256) | B | Più campioni per albero: isolamento più fine, ma più lento (sklearn lo limita a `n_samples`). |
| `TB_CONTAMINATION` (auto) | B | Parametro interno di Isolation Forest: con `score_samples` non sposta la soglia operativa. Il budget reale è `TB_VAL_PERCENTILE`. |
| `TB_VAL_PERCENTILE` (99,5) | B | Soglia più alta su val: meno falsi allarmi per finestra/IP, recall più basso. |
| `TC_VAL_PERCENTILE` (99,5) | C | Stesso effetto sulle finestre di sequenza. |
| `WINDOW_SIZE_SEC` (60) | B, C | Finestre più lunghe: feature più regolari, ma ritardo minimo di rilevamento maggiore (almeno la durata della finestra). |
| `SCORE_DECIMAL_PLACES` (4) | tutti | Arrotondamento: non cambia la performance, ma se troppo grossolano può far collassare score vicini alla soglia. |
| `MAX_FA_PER_HOUR` (1.0) | regola D22 | Non è un parametro del rilevatore: è il budget con cui la Fase 6 sceglie il vincitore. |

`SEED_MODEL` e `TB_N_JOBS=1` servono alla riproducibilità, non alla performance:
`n_jobs=-1` è vietato perché il risultato dipenderebbe dal numero di core dell'host.
`MAX_BODY_LOG_BYTES` e `MAX_URL_DECODE_PASSES` agiscono a monte, su tutti i tentativi:
troncando o decodificando più o meno si cambiano le feature stesse.

**Il cuore dell'esperimento:** fissato il dataset verificato da `dati.sha256`, si
ricalcolano le soglie su train/val, si scored `test` e nella Fase 6 si confrontano falsi
allarmi/ora e recall per episodio. Vince chi è entro `MAX_FA_PER_HOUR` con il recall più
alto (spareggi: ritardo, poi spiegabilità); se nessuno rientra, vince chi ha meno falsi
allarmi. Le soglie non si ritoccano dopo aver visto i numeri del test.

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
