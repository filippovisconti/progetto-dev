# Script operativi

Script bash che orchestrano l'intero esperimento dalla radice del repository.
Tutti i parametri (immagini, percorsi, durate, seed, limiti) arrivano da
`config/config.env` e `config/config.esperimento.env`: non vanno passati a mano.
La mappatura completa dei parametri è in `config/README.md`.

Ogni script usa `set -euo pipefail`, viene lanciato dalla radice del repository e
sorga `scripts/lib.sh`. `lib.sh` non va eseguito direttamente: se eseguito senza
`sorgato` termina con errore.

## Prerequisiti

- Docker con plugin Compose e supporto `linux/amd64`.
- Python 3 (usato dagli script per manifest, scadenze e calcoli di tempo).
- `gh` autenticato (`gh auth login`) solo per `03_pubblica.sh`.
- `pandoc` con `xelatex` (`texlive-xetex` e `texlive-fonts-recommended`) e `rsvg-convert` (`librsvg2-bin`) per gli SVG, solo per il PDF in `04_rigenera.sh`.

## Sequenza completa

```bash
bash scripts/00_prepara.sh
bash scripts/01_genera_traffico.sh train
bash scripts/01_genera_traffico.sh cal
bash scripts/01_genera_traffico.sh test
bash scripts/03_pubblica.sh
# Rigenerazione base (senza figure):
bash scripts/04_rigenera.sh
# In alternativa, per includere anche lo sweep dei parametri e le figure:
bash scripts/04_rigenera.sh --figures
```

Con `--figures` lo script esegue la stessa rigenerazione più lo sweep dei
parametri e le figure. Lanciare entrambe le righe in sequenza eseguirebbe due
volte la rigenerazione; di norma se ne lancia una sola, scegliendo se
includere le figure. Vedi `scripts/04_rigenera.sh`.

## Differenze tra le run

Le run ammesse sono quelle elencate in `RUNS_TRAIN`, `RUNS_CAL`, `RUNS_TEST` di
`config/config.env` (di norma `train`, `cal`, `test`). `resolve_run()` in
`lib.sh` assegna `RUN` e `RUN_GROUP` (`TRAIN`, `CAL` o `TEST`):

| Gruppo | Comportamento |
| --- | --- |
| `TRAIN` | Solo traffico Locust; nessuna campagna di attacco. |
| `CAL` | Solo traffico Locust; nessuna campagna di attacco. |
| `TEST` | Traffico Locust più campagna di attacco in parallelo. |

La durata viene scelta come `RUN_DURATION_DEV` se `RUN_PROFILE=dev`, altrimenti
`RUN_DURATION_<RUN_GROUP>`; un `RUN_DURATION` passato da shell ha la precedenza.
Il seed Locust è `SEED_<RUN>` con la run maiuscola (per le run standard
`SEED_TRAIN`, `SEED_CAL`, `SEED_TEST`). Gli utenti sono
`LOCUST_USERS_<PROFILE_SUFFIX>` (`PROD` o `DEV`).

## Script

### `00_prepara.sh`

```bash
bash scripts/00_prepara.sh
```

Non accetta argomenti. È idempotente: si può rilanciare. In ordine:

1. Esegue `docker pull --platform "$PLATFORM"` delle quattro immagini pinnate
   (`JUICE_SHOP_IMAGE`, `PYTHON_SLIM_IMAGE`, `NGINX_IMAGE`, `LOCUST_IMAGE`) e
   verifica che `docker image inspect` riporti esattamente `PLATFORM`
   (`linux/amd64`).
2. Esegue `python3 -m src.admin.strumenti.confronta_nginx`, che confronta
   `deploy/nginx/nginx.conf` con `config/config.env` (`set_real_ip_from`,
   `listen`, `client_body_buffer_size`, `client_max_body_size`, `access_log` e
   coerenza `MAX_BODY_LOG_BYTES`).
3. Costruisce l'immagine di valutazione `VALUTAZIONE_IMAGE` con
   `docker build --platform ... -f deploy/Dockerfile`, passando
   `PYTHON_SLIM_IMAGE` come build-arg, e verifica la piattaforma risultante.
4. Se `deploy/Dockerfile.attacker` non è vuoto, costruisce `ATTACKER_IMAGE`
   tramite `docker compose ... build attacker` (i build-arg arrivano da
   `config/config.env`) e verifica la piattaforma. Se il file è vuoto salta la
   build con un messaggio esplicito.

### `01_genera_traffico.sh`

```bash
bash scripts/01_genera_traffico.sh <train|cal|test>
```

Genera una run di traffico normale con Locust headless. Accetta esattamente un
argomento (run valida secondo `RUNS_*`); argomenti errati escono con codice 2.

Flusso:

1. Risolve profilo (`RUN_PROFILE` da shell o `config/config.esperimento.env`) e
   run; calcola durata in secondi con
   `python3 -m src.admin.strumenti.manifest_traffico durata`, seed e utenti.
2. Se il gruppo è `TEST`, legge `ATTACK_START_DELAY_*` e
   `ATTACK_END_MARGIN_*` e si ferma se ritardo + margine non lasciano finestra
   alla campagna. Verifica anche che `02_attacchi.sh` esista.
3. Installa un trap `EXIT INT TERM`: a ogni uscita (anche su errore) termina i
   processi in background, finalizza il manifest (se la run è partita), copia il
   log Nginx e spegne lo stack con `docker compose ... down`.
4. Avvia `juice-shop` e `nginx`; attende la readiness tramite un container
   one-off sulla rete `lab_net` che esegue
   `src/admin/strumenti/attendi_nginx.py` contro `TARGET_URL`.
5. Tronca `NGINX_ACCESS_LOG` nel container `nginx`, riallinea i permessi del
   volume `/results` all'utente non root di Locust e crea il manifest
   `results/run_<run>.json` con `start_run_utc`, `planned_end_utc`, profilo,
   seed e utenti.
6. Lancia Locust con `--headless`, `--users`, `--spawn-rate` (costante locale
   `LOCUST_SPAWN_RATE=2`), `--run-time` e `--csv /results/<run>`, passando
   `RUN_NAME`, `RUN_PROFILE` e gli argomenti da script (non dal `command` di
   Compose). Senza campagna `--run-time` è la durata della run; in `TEST` è il
   tetto `DURATION_SEC + ATTACK_GRACE_SEC` (3600s, come `RITARDO_MASSIMO_SEC`
   della campagna) e il container ha nome univoco
   `cyberai-lab-locust-run-<run>-<pid>`.
7. Se c'è una campagna, esegue Locust in background, attende
   `start_run_utc + ATTACK_START_DELAY_*` leggendo il manifest, avvia
   `02_attacchi.sh <run>` e attende i due processi in parallelo: il primo errore
   termina l'altro. Se la campagna finisce con successo, invia `SIGINT` a Locust
   (uscita ordinata con CSV) a `DURATION_SEC` da `start_run_utc`: subito se è
   già trascorsa, altrimenti alla fine del timer; se la campagna sfora, Locust
   continua il traffico normale fino alla sua fine.
8. A fine corsa `finalizza` aggiunge `end_run_utc` al manifest e copia
   `NGINX_ACCESS_LOG` in `data/<run>_nginx.log`.

Output: `results/run_<run>.json`, `data/<run>_nginx.log` e i CSV di Locust nel
volume nominato `locust_results`. In caso di errore lo stack viene comunque
chiuso e lo script termina con codice diverso da zero.

Override utili per prove brevi (altrimenti valori da `config/config.esperimento.env`):

```bash
RUN_PROFILE=dev RUN_DURATION=1m bash scripts/01_genera_traffico.sh test
```

### `02_attacchi.sh`

```bash
bash scripts/02_attacchi.sh <test>
```

Lancia la campagna di attacco verso `nginx` nella rete interna. Accetta solo run
del gruppo `TEST`, altrimenti esce con codice 2. Richiede che esista già il manifest `results/run_<run>.json`; in caso contrario
esce con errore. Accetta `RUN_PROFILE` dalla shell, altrimenti usa
`config/config.esperimento.env`.

Calcola la deadline come `planned_end_utc - ATTACK_END_MARGIN_*` con
`manifest_traffico scadenza`, poi avvia il container `attacker` tramite
`docker compose ... --profile attack run -T --no-deps --name <temporaneo>`
passando via ambiente `ATTACK_DEADLINE_UTC`, `RUN_NAME`,
`RUN_SEED`/`SEED_ATTACK` (`SEED_ATTACK_<RUN>`) e
`IP_POOL_PATH` (il pool `ip_pool_<run>.json` scritto da Locust nel volume
condiviso). A fine campagna copia da `/work/out` a `data/`
`registro_attacchi_<run>.csv` e `registro_richieste_<run>.csv` anche se la
campagna è fallita (per diagnosi), rimuove il container e propaga lo stato di
uscita.

### `03_pubblica.sh`

```bash
bash scripts/03_pubblica.sh
```

Non accetta argomenti. Prepara gli asset della release:

1. Rifiuta se `GITHUB_REPO` è ancora il segnaposto `<utente-o-org>/<nome-repo>`
   o vuoto; richiede `gh` presente e autenticato (`gh auth status`).
2. Elenca i file di tutte le run definite in `RUNS_TRAIN`, `RUNS_CAL`,
   `RUNS_TEST`: log (`data/<run>_nginx.log`) e manifest
   (`results/run_<run>.json`) per tutte; per il gruppo `TEST` aggiunge anche
   `data/registro_attacchi_<run>.csv` e `data/registro_richieste_<run>.csv`.
3. Verifica che tutti i file esistano; se ne manca almeno uno esce con codice 1
   senza pubblicare.
4. Calcola gli SHA-256 lato host con `hashlib` (Python) e scrive
   `CHECKSUM_FILE` (`dati.sha256`) con righe `<sha256>  <basename>` ordinate per
   nome file. `sha256sum`/`shasum` sono ammessi solo dentro i `RUN` dei
   Dockerfile `linux/amd64`.
5. Crea la release con
   `gh release create "$RELEASE_TAG" --repo "$GITHUB_REPO" --generate-notes`
   allegando i file del dataset e il checksum.

### `04_rigenera.sh`

```bash
bash scripts/04_rigenera.sh [--figures]
```

Non genera traffico: nessuno stack Docker, nessun Locust, nessun attacker.
Accetta `--figures` (esegue anche lo sweep e genera le figure) e `-h/--help`;
qualsiasi altra opzione esce con codice 2. Esegue in sequenza:

1. `python3 -m src.admin.scarica_dati`: scarica gli asset della release da
   URL HTTPS e verifica le impronte di `dati.sha256`.
2. `python3 -m src.esperimento.valutazione.esecuzione`: addestramento, valutazione e spiegazione.
3. `python3 -m src.esperimento.valutazione.elusione`: esperimento offline di elusione
   (`results/elusione.md`).
4. Se `--figures`: `python3 -m src.esperimento.valutazione.sweep_parametri`.
5. `python3 -m src.admin.compila_relazione`: compila
   `results/relazione_compilata.md`.
6. Genera `results/relazione.pdf` con `pandoc` e `--pdf-engine=xelatex` usando
   `docs/relazione_stile.tex`, indice e numerazione delle sezioni.
7. `python3 -m src.admin.conteggio`: controllo informativo sul limite di
   parole, non bloccante (se fallisce stampa un avviso e prosegue).

### `lib.sh`

Helper condivisi, da sorgare con `. scripts/lib.sh`:

- `read_config <chiave>`: legge il valore esatto da `config/config.env` o
  `config/config.esperimento.env` (commenti e righe vuote ignorati; prima
  occorrenza trovata; errore se chiave mancante o vuota). Le chiavi sono
  disgiunte tra i due file.
- `resolve_profile`: risolve `RUN_PROFILE` (override da shell o configurazione),
  accetta `prod` o `dev`, imposta `PROFILE_SUFFIX` (`PROD`/`DEV`) e termina con
  codice 2 se il valore non è valido.
- `expand_run_pattern` / `run_pattern_file`: sostituiscono `<run>` nei pattern
  letti dalla configurazione per la run corrente.
- `resolve_run <run>`: valida la run contro `RUNS_*` e imposta `RUN` e
  `RUN_GROUP`.

## `attacco/`

Wrapper lanciati dalla campagna **dentro** l'immagine attacker
(`cyberai-attacker:local`), dove esistono `ffuf`, `gobuster`, `nikto` e
`sqlmap`. Non sono pensati per l'esecuzione sull'host. Tutti accettano solo URL
sotto `TARGET_URL` (rete Docker interna, mai un altro host) e propagano
`X-Forwarded-For` e l'eventuale `ATTACK_USER_AGENT` dell'episodio.

- `attacco/ffuf.sh <target_url> [xff] [wordlist]` — richiede `TARGET_URL` e una
  wordlist leggibile (`WORDLIST_PATH` se omessa); esegue
  `ffuf -u ... -w ... -noninteractive -s`.
- `attacco/gobuster.sh <target_url> [xff] [wordlist]` — richiede `TARGET_URL` e
  una wordlist leggibile (`GOBUSTER_WORDLIST_PATH` o `WORDLIST_PATH`); esegue
  `gobuster dir -u ... -w ... -q --no-progress -b 200,404` (Juice Shop risponde
  200 anche a percorsi inesistenti).
- `attacco/nikto.sh <target_url> <xff>` — richiede `TARGET_URL`, `X-Forwarded-For`
  e `NIKTO_MAX_DURATION_SEC`/`NIKTO_PAUSE_SEC`; esclude il plugin `httpoptions`;
  `timeout` chiude la scansione entro il tetto.
- `attacco/sqlmap.sh <target_url> [xff] [data]` — richiede `TARGET_URL` e
  `SQLMAP_MAX_DURATION_SEC`; esegue `sqlmap --batch --flush-session
  --ignore-redirects` con `timeout`.

I limiti di durata e `TARGET_URL` arrivano dalla configurazione caricata nel
container (`config/config.env` e `config/config.esperimento.env`).

## Comportamento in errore

- Argomenti o run non validi: messaggio su stderr e codice di uscita 2.
- File o parametri di configurazione mancanti/vuoti: `read_config` fallisce e lo
  script si interrompe per `set -e`.
- File del dataset mancanti o release non pubblicabile: `03_pubblica.sh` esce
  con 1.
- Errori in `01_genera_traffico.sh`: il trap esegue cleanup, finalizza ciò che
  può e spegne lo stack.
- Errori nella campagna di attacco: `02_attacchi.sh` copia comunque i registri
  disponibili e propaga il codice di uscita non zero.
