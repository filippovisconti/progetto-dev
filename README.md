# Attacco e difesa di un'applicazione web

Laboratorio didattico isolato con OWASP Juice Shop dietro Nginx, traffico Locust e una
campagna di attacco dal container `attacker`. Il dataset deterministico alimenta i
rilevatori `01_base`, `02_char_distribution` e `03_hybrid` valutati con la metrica primaria a incidenti e una secondaria. Dataset, tabelle e relazione sono rigenerabili. Risultati e
scelte sono in [`docs/relazione.md`](docs/relazione.md), le decisioni aperte in
[`docs/domande_aperte.md`](docs/domande_aperte.md). Stato attuale (2026-12-25): run ufficiali v5 concluse su `train`, `val`, `test1..3` e `challenge`; tabelle, impronte, esempi, relazione compilata e PDF rigenerati dai dati v5.

## Inizia qui

- `docs/relazione.md` è il documento da leggere per primo: domanda, metodo, risultati v5, interpretazione e limiti.
- `README.md` (questo file) contiene la mappa del repository, i comandi e le note operative.
- `docs/DEFINIZIONI.md` spiega i termini tecnici; `docs/PLAN.md` raccoglie decisioni, fasi e controlli.
- Per il codice bastano `src/esperimento/rilevatori/` (01_base, 02_char_distribution, 03_hybrid e componenti) e `src/esperimento/valutazione/`; gli altri sottopacchetti sono supporto.
- Per eseguire: `scripts/00_prepara.sh`, `scripts/01_genera_traffico.sh`, `scripts/02_attacchi.sh`, `scripts/03_pubblica.sh`, `scripts/04_rigenera.sh`; Docker e Compose sono in `deploy/`, i parametri in `config/`.

## Requisiti e ambiente

- Docker Engine/Desktop con Compose v2; piattaforma unica `linux/amd64` (`PLATFORM` in
  `config/config.env`), su macOS Apple Silicon in emulazione (supportato ma più lento, tempi non
  confrontabili con Linux x86_64).
- `python3` sull'host per script, test e `python3 -m src.comandi.<comando>`; `ruff` è opzionale.

## Struttura del repository

- `README.md` — mappa e comandi; `docs/relazione.md` — relazione scientifica; `AGENTS.md` — regole degli agenti.
- `docs/` — documentazione: `relazione.md` (documento scientifico), `PLAN.md` (decisioni e fasi), `DEFINIZIONI.md` (glossario con fonti), `log_fasi.md`, `domande_aperte.md`, `pulizia.md`, `relazione_stile.tex`; `docs/archivio/` conserva `backup_b_c.md` e `note_anomaly_detection.md`.
- `src/` — package Python separato per responsabilità:
  - `src/esperimento/` — dominio scientifico: `dataset.py`, `impostazioni.py`, `spiegazione.py`, `elusione.py`, `rilevatori/` (`comuni.py`, `rilevatore_01_base.py`, `rilevatore_02_char_distribution.py`, `progressione.py`, `enumerazione.py`, `rilevatore_03_hybrid.py`), `valutazione/`, `attacchi/`, `traffico/`;
  - `src/admin/` — supporto amministrativo e report: `formattazione.py`, `scarica_dati.py`, `compila_relazione.py`, `conteggio.py`, `sweep_parametri.py`, `strumenti/`;
  - `src/comandi/` — entrypoint CLI sottili: `scarica_dati.py`, `valuta.py`, `valuta_baseline.py`, `elusione.py`, `sweep_parametri.py`, `compila_relazione.py`, `conteggio.py`, `spiega.py`.
- `scripts/` — orchestrazione bash: `00_prepara.sh`, `01_genera_traffico.sh`, `02_attacchi.sh`, `03_pubblica.sh`, `04_rigenera.sh`, `lib.sh`; `scripts/attacco/` contiene `ffuf.sh`, `nikto.sh`, `sqlmap.sh`.
- `deploy/` — `Dockerfile`, `Dockerfile.attacker`, `Dockerfile.consegna`, `Dockerfile.grafici`, `docker-compose.yml`, `nginx/`.
- `config/` — `config/config.env` (infrastruttura, percorsi, consegna) e `config/config.esperimento.env` (durate, seed, traffico e campagna).
- `tests/` — suite `unittest` (223 test definiti, skip condizionali se mancano `matplotlib` o il dataset locale).
- `src/esperimento/impostazioni.py` — default Python dei moduli (rilevatori, sweep, elusione, valutazione/bootstrap), sovrascrivibili da configurazione se serve.
- Altri file di radice: `requirements.txt`, `dati.sha256`.

## Configurazione

| Fonte | Contenuto |
| --- | --- |
| `config/config.env` | Piattaforma/immagini e digest, rete e subnet, Nginx e limiti body, percorsi e pattern dei file, elenchi `RUNS_*`, release GitHub, immagini locali. |
| `config/config.esperimento.env` | `RUN_PROFILE`, durate e warmup, seed, utenti/pause Locust, parametri della campagna di attacco e delle challenge, wordlist. |
| `src/esperimento/impostazioni.py` | Default dei moduli Python (rilevatori, sweep, elusione, valutazione/bootstrap), sovrascrivibili da configurazione se serve. |

I file di configurazione sono commentati in italiano e sono l'unica sorgente dei valori;
Compose va sempre lanciato con `--env-file config/config.env`.

## Comandi operativi

### 1. Preparazione dell'ambiente

```bash
bash scripts/00_prepara.sh
```

Verifica immagini `linux/amd64`, coerenza `deploy/nginx/nginx.conf` con
`config/config.env` (subnet, `listen`, `X-Forwarded-For`, buffer/body/access log) e costruisce
`cyberai-valutazione:local` e `cyberai-attacker:local`.

### 2. Run di traffico normale

```bash
# profilo prod (default): durate, utenti e seed da config/config.esperimento.env
bash scripts/01_genera_traffico.sh train
bash scripts/01_genera_traffico.sh val
bash scripts/01_genera_traffico.sh test1
bash scripts/01_genera_traffico.sh test2
bash scripts/01_genera_traffico.sh test3
bash scripts/01_genera_traffico.sh challenge

# prove brevi: override di profilo e durata
RUN_PROFILE=dev RUN_DURATION=1m bash scripts/01_genera_traffico.sh test1
```

La sequenza ufficiale v5 è `train -> val -> test1..3 -> challenge`. Ogni run apre lo stack,
tronca il log, lancia Locust headless, copia `data/<run>_nginx.log` e scrive
`results/run_<run>.json`; un trap riporta lo stack allo stato iniziale anche su errore.
I profili in `src/esperimento/traffico/` includono rumore e variazioni per-richiesta.

### 3. Campagna di attacco

Nelle run `test1..3` e `challenge` la campagna parte automaticamente da
`scripts/01_genera_traffico.sh`; per un avvio manuale (manifest già presente):

```bash
bash scripts/02_attacchi.sh test1
```

- `test1..3`: matrice 4 famiglie × 3 difficoltà × 3 episodi/cella = 36 varianti uniche
  per run, con mutazioni deterministiche e variazioni per-richiesta (v5).
- `challenge`: le 24 challenge server-side di Juice Shop.
- Ogni richiesta usa solo `TARGET_URL` sulla rete interna, l'UA `cyberai-attack/<run>/<id>`
  e un IP del pool unico `10.55.0.0/16` via `X-Forwarded-For`.
- Output: `data/registro_attacchi_<run>.csv`, `data/registro_richieste_<run>.csv`.
- Finestra campagna: `[start_run_utc + ATTACK_START_DELAY, planned_end_utc - ATTACK_END_MARGIN]`.

### 4. Dataset e feature

`src/esperimento/dataset.py` legge log e manifest, sanifica `\xNN`, normalizza in UTC, applica
warmup e deduplicazione e costruisce finestre da `WINDOW_SIZE_SEC`; l'ordinamento è
deterministico per `(timestamp_utc, request_id)` e i seed sono in configurazione. `ip` e
`user_agent` restano metadati di raggruppamento e mai feature (`FEATURE_FIELDS`).

### 5. Valutazione e spiegazione

```bash
python3 -m src.comandi.valuta
```

Per la run di conferma (una volta completa manifest, log e registri) si valuta con gli
stessi modelli e soglie, senza ritaramento:

```bash
python3 -m src.comandi.valuta_generalizzazione
```

Scrive `results/generalizzazione_<run>.md` (run da `RUNS_CONFERMA`, es. `lunga`) con
esposizione, falsi incidenti, precisione, recall `gobuster` e confronto cumulativo con
`RUNS_TEST`; `results/generalizzazione_<run>_sintesi.md` ne estrae le colonne usate
dalla relazione.

Il comando richiede `matplotlib` (in `requirements.txt`). Se sull'host non è installato,
eseguirlo nel container di valutazione:

```bash
docker run --rm --network none --platform linux/amd64 \
  --user "$(id -u):$(id -g)" \
  -e MPLCONFIGDIR=/tmp/mpl -e HOME=/tmp \
  -v "$PWD:/progetto" -w /progetto cyberai-valutazione:local \
  python3 -m src.comandi.valuta
```

Esegue rilevatori e valutazione sui dati in `data/`/`results/` e genera:

- `results/tabella_valutazione.md` — tabella di rilevamento con le soglie adottate, falsi incidenti, budget, recall e ritardo;
- `results/tabella_precisione.md` — tabella di precisione e falsi allarmi;
- `results/criteri_accettazione.md` — criteri di accettazione ed esito;
- `results/bootstrap_appaiato.md` — verifica con bootstrap appaiato a cluster per run sugli episodi;
- `results/confronto_difficolta.md` — confronto per difficoltà, media macro e falsi allarmi/ora;
- `results/confronto_famiglie.md` — recall per famiglia di attacco;
- `results/confronto_challenge.md` — recall per categoria OWASP sulle challenge;
- `results/confronto_figura.md` — figura vettoriale con recall per difficoltà, falsi incidenti/ora e mancati rilevamenti per le soglie adottate;
- `results/confronto_punti_operativi.pdf` — grafico vettoriale;
- `results/allarmi_esempi.md` — esempi spiegati degli allarmi.

La metrica primaria è a incidenti; quella secondaria è di supporto. Nella tabella,
`falsi allarmi/1000 richieste normali` conta solo gli allarmi su richieste normali,
`precision allarmi` è il rapporto tra allarmi non falsi e allarmi totali, e l'intervallo
tra falsi incidenti è espresso come «un falso incidente ogni N minuti» (`nessuno` se
non ce ne sono); accanto al recall sono indicati i mancati rilevamenti
(`mancati/totale` episodi senza allarmi sugli attacchi). I rilevatori in `src/` non leggono i registri d'attacco: il matching
per episodio vive solo nella valutazione; la spiegazione degli allarmi è in
`src/esperimento/spiegazione.py`.

Per spiegare un singolo allarme senza esportare frasi per tutti (ricalcolando gli
allarmi della run con lo stesso punto operativo della validazione, senza leggere il
registro attacchi e senza scrivere file):

```bash
# Elenco degli allarmi di una run per un rilevatore (indice deterministico)
python3 -m src.comandi.spiega --run test1 --rilevatore 01_base --elenco

# Spiega l'allarme in posizione 3 nell'ordine dell'elenco
python3 -m src.comandi.spiega --run test1 --rilevatore 02_char_distribution --indice 3

# Oppure seleziona un allarme per request_id (solo rilevatori a richiesta)
python3 -m src.comandi.spiega --run test1 --rilevatore 01_base --request-id <request_id>
```

Stampa timestamp UTC, IP, richiesta (o finestra per i rilevatori a finestra), segnale
dominante, valori normali/soglia e la frase di spiegazione. Funziona anche sul
rilevatore `03_hybrid` e su run come `challenge`.

### 5b. Elusione offline

```bash
python3 -m src.comandi.elusione
```

Rigioca i log pubblicati di `test1..3` senza nuove run Docker: rotazione degli IP
delle richieste d'attacco e diluizione temporale dei timestamp su più finestre.
Scrive `results/elusione.md` con recall e falsi incidenti per rilevatore e per
componente (`payload`, `rate`, `progressione`, `enumerazione`), riusando soglie e
modelli calibrati solo su train/val. Il payload per-richiesta non è aggirato da IP
o tempo: l'offuscamento resta un limite dichiarato nel report.

### 5c. Baseline 04 (riferimento di confronto)

```bash
python3 -m src.comandi.valuta_baseline
```

Addestra l'Isolation Forest solo sulle finestre normali di train, lo calibra su
validazione e lo valuta su test e challenge con le stesse metriche, scrivendo
`results/baseline_04.md` separato da `RILEVATORI_MATRICE`, criteri e tabelle principali.

### 6. Sweep e figure opzionali

Lo sweep richiede `matplotlib` (incluso in `requirements.txt`, quindi presente in
`cyberai-valutazione:local`):

```bash
# dentro l'immagine di valutazione (include matplotlib)
docker run --rm --network none --platform linux/amd64 \
  -v "$PWD:/progetto" -w /progetto cyberai-valutazione:local \
  python3 -m src.comandi.sweep_parametri

# oppure immagine grafici dedicata (valori da config/config.env)
source config/config.env
docker build --platform linux/amd64 -f deploy/Dockerfile.grafici \
  --build-arg BASE_IMAGE="$VALUTAZIONE_IMAGE" \
  --build-arg MATPLOTLIB_VERSION="$MATPLOTLIB_VERSION" -t "$GRAFICI_IMAGE" .
docker run --rm --network none --platform linux/amd64 \
  -v "$PWD:/progetto" -w /progetto "$GRAFICI_IMAGE" python3 -m src.comandi.sweep_parametri
docker rmi "$GRAFICI_IMAGE"
```

Genera `sweep_<tentativo>_<parametro>.csv` e `.png` in `results/` per ogni `SWEEP_*`.
Queste figure opzionali sono distinte da `results/confronto_punti_operativi.pdf`, generato
sempre da `python3 -m src.comandi.valuta`.

### 7. Test e stile

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
ruff check .
```

Sono definiti 223 test; gli skip condizionali coprono librerie locali assenti o dataset
per la verifica di integrità. `ruff` non è una dipendenza runtime.

### 8. Relazione e PDF

Dalla radice del repository, per ricompilare `docs/relazione.md` usando tabelle e figure già presenti in `results/`:

```bash
python3 -m src.comandi.compila_relazione && \
pandoc results/relazione_compilata.md -o results/relazione.pdf \
  --pdf-engine=xelatex -V lang=it -V papersize=a4 -V geometry:margin=2cm \
  --include-in-header=docs/relazione_stile.tex --toc --number-sections
```

Se vanno rigenerati anche tabelle, grafico ed esempi, eseguire prima
`python3 -m src.comandi.valuta` (sull'host richiede `matplotlib`, altrimenti usare il
comando Docker del §5). `python3 -m src.comandi.conteggio` verifica il limite di parole:
finché supera `MAX_REPORT_WORDS` termina con errore, ma il PDF è già stato creato.

`compila_relazione.py` inserisce nelle tabelle generate i marcatori di `docs/relazione.md`.
Tabelle ed esempi mostrano i numeri a 2 decimali; punteggi e soglie interne restano a
4 decimali (`SCORE_DECIMAL_PLACES`) per non alterare calcoli e riproducibilità.

## Riproducibilità e consegna (Fase 8/D30)

Il download dei dati usa solo HTTPS diretto verso GitHub Release, senza `gh` né
autenticazione:

```bash
python3 -m src.comandi.scarica_dati
```

`src/admin/scarica_dati.py` scarica i 20 asset delle 6 run e verifica `dati.sha256` (errore se manca un file o cambia un byte). Per rigenerare tutto:

```bash
bash scripts/04_rigenera.sh            # download -> valutazione/tabelle/spiegazione -> relazione -> PDF -> conteggio
bash scripts/04_rigenera.sh --figures # include anche sweep e figure
```

- `deploy/Dockerfile.consegna` (`linux/amd64`, digest, utente `lab`, tini, pandoc/xelatex)
  clona `REPO_URL` al tag `DELIVERY_TAG`, installa `requirements.txt` e lancia
  `scripts/04_rigenera.sh` con volume `/progetto/results`. **Nota rete:** servono accessi HTTPS
  in uscita verso GitHub in build e all'avvio del container per scaricare la release; il
  valutatore non installa `gh` e non si autentica.

La pubblicazione release usa `scripts/03_pubblica.sh` (con `gh` autenticato) dopo aver
compilato `GITHUB_REPO` e `RELEASE_TAG` in `config/config.env`; vanno compilati anche i segnaposto
`REPO_URL` e `DELIVERY_TAG` in `deploy/Dockerfile.consegna`. Stato attuale: release non pubblicata,
build/clone pulito con repository reale non verificati; `requirements.txt` fissa le
versioni dirette ma non congela le transitive.

## Dati e risultati

`data/` e `results/` non sono versionati. La release contiene i 20 asset delle 6 run
(`train`, `val`, `test1`, `test2`, `test3`, `challenge`) più `dati.sha256`:

- per ogni run: `<run>_nginx.log` e `run_<run>.json` (manifest, distribuito in `results/`);
- per `test1..3` e `challenge`: `registro_attacchi_<run>.csv` e
  `registro_richieste_<run>.csv` (in `data/`).

Le tabelle generate sono in `docs/relazione.md`, con l'esito reale e gli eventuali criteri non soddisfatti.

## Architettura, rete e parametri principali

- Due reti Docker con `internal: true`: `lab_net` collega Nginx, Locust e attacker;
  `shop_net` collega solo Nginx e Juice Shop. Juice Shop non è esposto sull'host e non è
  raggiungibile da Locust/attacker.
- Nginx ascolta su `http://nginx:8080`, ripristina l'IP simulato con `set_real_ip_from`
  sulla subnet interna e `real_ip_header X-Forwarded-For`, e scrive il log JSON in
  `/var/log/nginx/access.jsonl` (`NGINX_ACCESS_LOG`).
- `CLIENT_BODY_BUFFER_SIZE=128k` è allineato a `MAX_BODY_LOG_BYTES=131072` (verificato da
  `00_prepara.sh`); `CLIENT_MAX_BODY_SIZE=1m` limita il body accettato. Il body delle POST
  è registrato tramite `$request_body`.
- Chiavi principali: `PLATFORM`, `TARGET_URL`, subnet, `IP_POOL_CIDR`,
  `NGINX_ACCESS_LOG`, `CLIENT_*`, `MAX_BODY_LOG_BYTES`, pattern, `RUNS_*`,
  `GITHUB_REPO`, `RELEASE_TAG`. Durate, seed e knob di traffico/campagna sono in
  `config/config.esperimento.env`; i default Python in `src/esperimento/impostazioni.py`; elenco nei file commentati.
