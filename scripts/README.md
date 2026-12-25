# Script operativi

Script bash che orchestrano l'intero esperimento dalla radice del repository.
Tutti i parametri (immagini, percorsi, durate, seed, limiti) arrivano da
`config/config.env` e `config/config.esperimento.env`: non vanno passati a mano.

## Prerequisiti

- Docker con plugin Compose e supporto `linux/amd64`.
- Python 3 (usato dagli script per manifest e calcoli di tempo).
- `gh` autenticato (`gh auth login`) solo per `03_pubblica.sh`.
- `pandoc` con `xelatex` solo per il PDF in `04_rigenera.sh`.

## Sequenza completa

```bash
bash scripts/00_prepara.sh
bash scripts/01_genera_traffico.sh train
bash scripts/01_genera_traffico.sh val
bash scripts/01_genera_traffico.sh test1
bash scripts/01_genera_traffico.sh test2
bash scripts/01_genera_traffico.sh test3
bash scripts/01_genera_traffico.sh challenge
bash scripts/03_pubblica.sh
bash scripts/04_rigenera.sh
bash scripts/04_rigenera.sh --figures
```

Ogni script va lanciato dalla radice del repository; `lib.sh` viene solo sorgato
dagli altri script e non va eseguito direttamente.

## Script

### `00_prepara.sh`

```bash
bash scripts/00_prepara.sh
```

Non accetta argomenti. Scarica le immagini pinnate, verifica la piattaforma
`linux/amd64`, il piano B `njs`, la coerenza tra `deploy/nginx/nginx.conf` e
`config/config.env`, e costruisce le immagini di valutazione e attacker.
È idempotente: si può rilanciare.

### `01_genera_traffico.sh`

```bash
bash scripts/01_genera_traffico.sh <train|val|test1|test2|test3|challenge>
```

Genera una run di traffico normale con Locust headless. Apre lo stack, tronca il
log di Nginx, scrive il manifest in `results/` e copia il log in `data/`; un trap
chiude lo stack anche in caso di errore. Per le run `test1..3` e `challenge`
lancia anche `02_attacchi.sh` nella stessa esecuzione.

Override utili per prove brevi (altrimenti valori da `config/config.esperimento.env`):

```bash
RUN_PROFILE=dev RUN_DURATION=1m bash scripts/01_genera_traffico.sh test1
```

Le run ammesse sono quelle elencate in `RUNS_TRAIN`, `RUNS_VAL`, `RUNS_TEST`,
`RUNS_CHALLENGE` di `config/config.env`.

### `02_attacchi.sh`

```bash
bash scripts/02_attacchi.sh <test1|test2|test3|challenge>
```

Lancia la campagna di attacco verso `nginx` nella rete interna e raccoglie
`registro_attacchi_<run>.csv` e `registro_richieste_<run>.csv` in `data/`.
Di norma parte automaticamente da `01_genera_traffico.sh`; l'avvio manuale è
possibile solo se esiste già il manifest della run. Accetta `RUN_PROFILE` dalla
shell, altrimenti usa `config/config.esperimento.env`.

### `03_pubblica.sh`

```bash
bash scripts/03_pubblica.sh
```

Non accetta argomenti. Calcola gli SHA-256 lato host con `hashlib`, scrive
`dati.sha256` e pubblica log, manifest e registri come asset della release
GitHub. Richiede `GITHUB_REPO` compilato in `config/config.env` e `gh`
autenticato.

### `04_rigenera.sh`

```bash
bash scripts/04_rigenera.sh [--figures]
```

Non genera traffico. Scarica e verifica gli asset della release, esegue la
valutazione, compila la relazione, genera il PDF e verifica il limite di parole.
Con `--figures` esegue anche lo sweep dei parametri e genera le figure.

### `lib.sh`

Helper condivisi (lettura della configurazione, validazione di run e profilo).
Va sorgato con `. scripts/lib.sh`: eseguirlo direttamente termina con errore.

## `attacco/`

Wrapper lanciati dalla campagna **dentro** l'immagine attacker
(`cyberai-attacker:local`), dove esistono `ffuf`, `nikto` e `sqlmap`. Non sono
pensati per l'esecuzione sull'host. `TARGET_URL` e i limiti di durata arrivano
dall'ambiente preparato da `02_attacchi.sh`.

- `attacco/ffuf.sh <target_url> [xff] [wordlist]` — richiede `TARGET_URL` e una
  wordlist leggibile (`WORDLIST_PATH`).
- `attacco/nikto.sh <target_url> <xff>` — richiede `TARGET_URL`,
  `NIKTO_MAX_DURATION_SEC` e `NIKTO_PAUSE_SEC`.
- `attacco/sqlmap.sh <target_url> [xff] [data]` — richiede `TARGET_URL` e
  `SQLMAP_MAX_DURATION_SEC`.

Tutti accettano solo URL sotto `TARGET_URL` (rete Docker interna) e propagano
`X-Forwarded-For` e l'eventuale `ATTACK_USER_AGENT` dell'episodio.
