# Configurazione

La configurazione è divisa in due file, con chiavi disgiunte (decisione D6 del
piano):

| File | Contenuto | Modifica tipica |
| --- | --- | --- |
| `config/config.env` | Infrastruttura: piattaforma, immagini e digest, rete, Nginx, percorsi, pattern dei file, release GitHub e immagini locali. | Raramente; allineamento digest o pubblicazione. |
| `config/config.esperimento.env` | Knob dell'esperimento: profili, durate, warmup, seed, traffico Locust e campagna di attacco. | Spesso, per prove brevi o run diverse. |

I default interni dei moduli Python (soglie, parametri dei rilevatori, sweep,
valutazione) stanno in `src/esperimento/impostazioni.py`, non in questi file.
Tutti i valori sono stringhe `CHIAVE=valore`; commenti con `#` e righe vuote
vengono ignorati.

## Precedenza di caricamento

La stessa coppia di file viene letta da componenti diversi, con precedenze
equivalenti:

1. **Script bash** (`scripts/lib.sh::read_config`): cerca la chiave in
   `config/config.env` e poi in `config/config.esperimento.env`; vince la prima
   occorrenza trovata. Le chiavi sono disgiunte, quindi in pratica ogni chiave
   ha un solo file di appartenenza. Se la chiave manca o è vuota lo script
   termina con errore. `RUN_PROFILE` e `RUN_DURATION` possono essere
   sovrascritti dalla shell prima della lettura.
2. **Moduli Python dell'esperimento**
   (`src/esperimento/dataset.py::load_config`): parte dai `DEFAULTS` di
   `src/esperimento/impostazioni.py`, poi applica il file sibling
   `config/config.esperimento.env` (se esiste nella stessa directory del file
   indicato), poi il file passato esplicitamente (di norma
   `config/config.env`). L'ultimo vince; commenti, righe vuote e apici esterni
   vengono rimossi.
3. **Helper Python lanciati sull'host e comandi amministrativi**
   (`src/admin/strumenti/config_host.py::load_config`, `scarica_dati.leggi_config`,
   `confronta_nginx`, `verifiche_log`): leggono solo `config/config.env`.
4. **Docker Compose** (`deploy/docker-compose.yml`): va sempre lanciato con
   `--env-file config/config.env` dalla radice. Quella file fornisce le
   variabili per la sostituzione `${...}` (immagini, `PLATFORM`, subnet, build
   arg). I servizi `locust` e `attacker` caricano inoltre entrambi i file
   tramite `env_file`, quindi i processi nei container vedono le chiavi di
   `config.env` e `config.esperimento.env` come variabili d'ambiente.
5. **Build Docker**: `scripts/00_prepara.sh` passa `PYTHON_SLIM_IMAGE` a
   `deploy/Dockerfile`; `docker-compose.yml` passa i build-arg di
   `config.env` a `deploy/Dockerfile.attacker`; `deploy/Dockerfile.grafici`
   riceve `BASE_IMAGE` e `MATPLOTLIB_VERSION` dalla riga di comando.

## `config/config.env`

### Piattaforma, immagini e tag locali

- `PLATFORM=linux/amd64`: unica piattaforma di build ed esecuzione; usata da
  `00_prepara.sh`, `docker-compose.yml` (`platform:`) e dai `FROM` dei
  Dockerfile.
- `JUICE_SHOP_IMAGE`, `PYTHON_SLIM_IMAGE`, `NGINX_IMAGE`, `LOCUST_IMAGE`:
  immagini ufficiali fissate con tag e digest del manifest `linux/amd64` (non
  l'indice multi-arch). `00_prepara.sh` le scarica e ne verifica la piattaforma.
- `VALUTAZIONE_IMAGE`, `ATTACKER_IMAGE`, `GRAFICI_IMAGE`: tag delle immagini
  locali costruite dal progetto.

### Strumenti del container attacker

`FFUF_VERSION`, `GOBUSTER_VERSION`, `NIKTO_TAG`, `SQLMAP_TAG`,
`REQUESTS_VERSION` e i relativi `FFUF_LINUX_AMD64_SHA256`,
`GOBUSTER_LINUX_AMD64_SHA256` fissano gli strumenti installati in
`deploy/Dockerfile.attacker`. I checksum servono al `sha256sum -c` dentro il
`RUN` dell'immagine `linux/amd64`; lato host gli SHA-256 si calcolano con
`hashlib` (Python).

### Rete interna e IP simulati

- `TARGET_HOST=nginx`, `TARGET_PORT=8080`, `TARGET_URL=http://nginx:8080`:
  bersaglio unico degli script e della campagna, raggiungibile solo dalla rete
  Docker interna.
- `DOCKER_INTERNAL_SUBNET` (rete `lab_net`) e `DOCKER_BACKEND_SUBNET` (rete
  `shop_net`): subnet delle due reti `internal: true`. `lab_net` collega
  `nginx`, `locust` e `attacker`; `shop_net` collega solo `nginx` e
  `juice-shop`.
- `IP_POOL_CIDR=10.55.0.0/16`: pool unico di IP simulati per traffico normale e
  attaccanti (D26); usato via header `X-Forwarded-For` e solo come chiave di
  raggruppamento, mai come feature.

### Nginx e limiti body

- `NGINX_ACCESS_LOG=/var/log/nginx/access.jsonl`: file regolare nel volume
  `nginx_logs` (non i symlink `/dev/stdout`/`/dev/stderr`), troncato a ogni run
  e copiato in `data/`.
- `CLIENT_MAX_BODY_SIZE`, `CLIENT_BODY_BUFFER_SIZE` e `MAX_BODY_LOG_BYTES`:
  limite body e buffer che permettono di registrare `$request_body` nel log
  JSON. `deploy/nginx/nginx.conf` è statico; `00_prepara.sh` esegue
  `confronta_nginx` e fallisce se i valori divergono da `config.env`.

### Gruppi di run e file del dataset

- `RUNS_TRAIN`, `RUNS_CAL`, `RUNS_TEST`: elenchi di run ammesse (uno per
  gruppo). `resolve_run()` rifiuta run non elencate; solo il gruppo `TEST`
  attiva la campagna (`ATTACK_MODE=completa`).
- `DATA_DIR=data`, `RESULTS_DIR=results`: directory di output.
- `CHECKSUM_FILE=dati.sha256`: impronte degli asset pubblicati.
- `LOG_FILE_PATTERN`, `MANIFEST_FILE_PATTERN`, `ATTACK_LOG_PATTERN`,
  `REQUEST_LOG_PATTERN`, `IP_POOL_FILE_PATTERN`: pattern con `<run>` sostituito
  da `scripts/lib.sh` (es. `train_nginx.log`, `run_test.json`,
  `registro_attacchi_test.csv`, `ip_pool_test.json`).

### Pubblicazione GitHub

- `GITHUB_REPO`: repository di pubblicazione. Va compilato prima di
  `03_pubblica.sh`, che rifiuta il segnaposto `<utente-o-org>/<nome-repo>` e
  non indovina mai un repository.
- `RELEASE_TAG`: tag della release GitHub creata da `03_pubblica.sh`
  (attualmente `dataset-v1`) e usato dal download degli asset.
- `DELIVERY_TAG`: tag git del repository di pubblicazione usato da
  `deploy/Dockerfile.consegna`; `deploy/Dockerfile.consegna` contiene anche
  `REPO_URL` come variabile d'ambiente da compilare alla consegna.

### Grafici

`MATPLOTLIB_VERSION` e `GRAFICI_IMAGE` definiscono la versione di matplotlib e
il tag dell'immagine opzionale costruita da `deploy/Dockerfile.grafici` per
sweep e figure.

## `config/config.esperimento.env`

### Run, profili e durate

- `RUN_PROFILE=prod|dev`: profilo corrente. `dev` usa `RUN_DURATION_DEV` e
  `LOCUST_USERS_DEV`.
- `RUN_DURATION_TRAIN=4h`, `RUN_DURATION_CAL=180m`, `RUN_DURATION_TEST=8h`:
  durate delle run prod; `RUN_DURATION_DEV=5m` per le prove brevi. Formato
  accettato `60s`/`2m`/`1h`, convertito in secondi dai tool Python.
- `WARMUP_DURATION_PROD=60s`, `WARMUP_DURATION_DEV=10s`: durata del warmup
  Locust.

### Seed

- `SEED_TRAIN=101`, `SEED_CAL=202`, `SEED_TEST=707`: seed Locust per run.
- `SEED_ATTACK=404`: seed predefinito delle campagne manuali.
- `SEED_ATTACK_TEST=515`: seed della campagna della run `test`, passato come
  `SEED_ATTACK`/`RUN_SEED` a `02_attacchi.sh`.

### Profili Locust

- `LOCUST_USERS_PROD=30`, `LOCUST_USERS_DEV=5`: utenti virtuali per profilo.
- `LOCUST_WAIT_MIN_SEC=1.0`, `LOCUST_WAIT_MAX_SEC=4.0`: pausa tra richieste di
  ogni utente virtuale.
- `LOCUST_SESSION_REFRESH_MIN_SEC=30`, `LOCUST_SESSION_REFRESH_MAX_SEC=120`:
  intervallo di refresh di login/sessione.

### Campagna di attacco

- Pause e richieste per gli episodi: `ATTACK_MIN_PAUSE_SEC`,
  `ATTACK_MAX_PAUSE_SEC`, `ATTACK_EASY_REQUESTS`, `ATTACK_MEDIA_REQUESTS`,
  `ATTACK_HISTORY_REQUESTS`, e i parametri low-and-slow
  `ATTACK_SLOW_REQUESTS`, `ATTACK_SLOW_MIN_PAUSE_SEC`,
  `ATTACK_SLOW_MAX_PAUSE_SEC`.
- `EPISODI_PER_CELLA=3`: episodi per cella della matrice 4 famiglie × 3
  difficoltà.
- `ATTACK_REALISTIC_PATHS`: percorsi realistici usati dalla campagna.
- Limiti anti-saturazione degli strumenti: `NIKTO_MAX_DURATION_SEC=60`,
  `NIKTO_PAUSE_SEC=1`, `SQLMAP_MAX_DURATION_SEC=20`,
  `GOBUSTER_MAX_DURATION_SEC=60`, `CHALLENGE_TIMEOUT_SEC=10`. `nikto.sh` e
  `sqlmap.sh` applicano il tetto con `timeout`; la campagna limita gobuster e
  le challenge.
- `GENERALIZZAZIONE_EPISODI=72`, `GOBUSTER_WORDLIST_PATH` e `WORDLIST_PATH`:
  episodi e wordlist della generalizzazione (`/opt/campagna/...`, dentro
  l'immagine attacker).
- `CHALLENGE_REPEATS=5`: ripetizioni per ogni challenge della campagna.
- `ATTACK_START_DELAY_PROD=300`, `ATTACK_START_DELAY_DEV=30`: ritardo della
  campagna da `start_run_utc` del manifest.
- `ATTACK_END_MARGIN_PROD=120`, `ATTACK_END_MARGIN_DEV=10`: margine prima di
  `planned_end_utc` usato per calcolare la deadline.
- `FASI_CAMPAGNA=4`: fasi consecutive in cui la run `test` divide la finestra
  della campagna.

## Chi consuma cosa

| Consumatore | File | Uso |
| --- | --- | --- |
| `scripts/lib.sh` e gli script `00`–`04` | entrambi | Percorsi, immagini, run, durate, seed, soglie di campagna, release. |
| `docker-compose.yml` | `config.env` | Sostituzione `${...}`, `env_file`, build-arg, subnet. |
| Container `locust` | entrambi via `env_file` | `RUN_NAME`, `RUN_PROFILE`, `SEED_*`, `WARMUP_DURATION_*`, `IP_POOL_CIDR`, `TARGET_URL`, pattern del pool, pause e refresh sessione. |
| Container `attacker` | entrambi via `env_file` | `TARGET_URL`, `IP_POOL_CIDR`, `IP_POOL_PATH`, parametri di campagna e wordlist; riceve anche variabili di run da `02_attacchi.sh`. |
| Rilevatori, valutazione, elusione, sweep, relazione | `config.env` + sibling `config.esperimento.env` + default Python | Parametri di modello, soglie, bootstrap e sweep tramite `load_config`. |
| Helper host (`00_prepara`, verifica log) | `config.env` | Confronto Nginx, piattaforma, verifica log. |

## Errori frequenti

- Chiave mancante o vuota: `read_config` fallisce con messaggio esplicito.
- `GITHUB_REPO` non compilato: `03_pubblica.sh` si ferma prima di pubblicare.
- Valori di Nginx in `config.env` diversi da `deploy/nginx/nginx.conf`:
  `00_prepara.sh` fallisce.
- `RUN_PROFILE` diverso da `prod`/`dev`: `resolve_profile` esce con codice 2.
- Chiave presente in entrambi i file: le chiavi dovrebbero essere disgiunte; in
  caso contrario bash usa `config.env` e Python `load_config` lo sovrascrive
  comunque, ma va evitata la duplicazione.
