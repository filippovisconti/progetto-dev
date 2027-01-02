# Ambiente Docker, Nginx e consegna

Questa directory contiene lo stack isolato dell'esperimento: i Dockerfile, il
file Compose con quattro servizi e la configurazione Nginx. Tutti i valori
variabili (immagini, digest, subnet, porte interne, limiti) arrivano da
`config/config.env`; i parametri dell'esperimento da
`config/config.esperimento.env` (vedi `config/README.md`).

La piattaforma unica è `linux/amd64` (`PLATFORM` in `config/config.env`): ogni
`FROM`, ogni servizio Compose e ogni comando di build/run la dichiarano. Le
immagini ufficiali sono fissate con tag e digest del manifest `linux/amd64`, non
con l'indice multi-arch.

## File

- `Dockerfile` — immagine di valutazione (`VALUTAZIONE_IMAGE`, normalmente
  `cyberai-valutazione:local`).
- `Dockerfile.attacker` — container unico di attacco (`ATTACKER_IMAGE`,
  `cyberai-attacker:local`) con `ffuf`, `gobuster`, `nikto`, `sqlmap`, `requests`
  e il codice della campagna.
- `Dockerfile.consegna` — artefatto di consegna autonomo (nessun contesto di
  build): clona il repository pubblicato e rigenera la relazione.
- `Dockerfile.grafici` — immagine opzionale per lo sweep dei parametri e le
  figure (`GRAFICI_IMAGE`, `cyberai-grafici:local`).
- `docker-compose.yml` — servizi `juice-shop`, `nginx`, `locust`, `attacker`,
  reti `lab_net` e `shop_net`, volumi nominati e profili.
- `nginx/nginx.conf` — configurazione statica di Nginx.
- `nginx/log_format.conf` — formato del log JSON di accesso.

## Dockerfile

### `Dockerfile` (valutazione)

- `ARG PYTHON_SLIM_IMAGE` e `FROM --platform=linux/amd64`: l'immagine base
  arriva da `config/config.env` tramite build-arg passato da `00_prepara.sh`,
  senza digest cablati nel file.
- Installa `git`, `librsvg2-bin`, `lmodern`, `pandoc`, `tini`,
  `texlive-fonts-recommended`, `texlive-xetex`, `texlive-lang-italian`.
- Crea l'utente non root `lab`, lavora in `/progetto`, prepara `data/` e
  `results/` di proprietà di `lab` (le directory sono escluse dal contesto ma
  servono scrivibili), installa `requirements.txt` e copia il repository.
- `USER lab`, `ENTRYPOINT ["tini", "--"]`, `CMD ["bash", "scripts/04_rigenera.sh"]`.

Serve a eseguire la rigenerazione dentro un container `linux/amd64` senza usare
Docker; `00_prepara.sh` la costruisce con:

```bash
docker build --platform linux/amd64 \
  --build-arg PYTHON_SLIM_IMAGE="$PYTHON_SLIM_IMAGE" \
  -f deploy/Dockerfile -t "$VALUTAZIONE_IMAGE" .
```

### `Dockerfile.attacker` (attacco)

- Base `PYTHON_SLIM_IMAGE`; gli `ARG` hanno default allineati a
  `config/config.env`, ma Compose passa i valori dalla configurazione.
- Installa `ffuf` e `gobuster` da release ufficiali verificandone lo SHA-256 con
  `sha256sum -c` (ammesso dentro `RUN` di immagini `linux/amd64`); clona `nikto`
  e `sqlmap` ai tag fissati; installa `requests` alla versione configurata;
  copia `src/esperimento/attacchi/` e `scripts/attacco/` in `/opt/campagna/`.
- Crea l'utente `lab`, assegna `/work/out` al volume `attacker_out` e lavora in
  `/work`; `ENTRYPOINT ["tini", "--"]`,
  `CMD ["python", "/opt/campagna/campagna.py"]`.
- Non va eseguito direttamente sull'host: lo avvia `02_attacchi.sh` tramite il
  profilo Compose `attack`. I wrapper in `scripts/attacco/` girano dentro
  questa immagine.

### `Dockerfile.grafici` (opzionale)

- `ARG BASE_IMAGE` e `FROM --platform=linux/amd64 ${BASE_IMAGE}`, poi installa
  `matplotlib==${MATPLOTLIB_VERSION}`.
- Si costruisce sulla base dell'immagine di valutazione passando `BASE_IMAGE` e
  `MATPLOTLIB_VERSION` da `config/config.env`, con tag `GRAFICI_IMAGE`. Serve
  per eseguire `src.esperimento.valutazione.sweep_parametri` in un container senza installare
  matplotlib sull'host.

### `Dockerfile.consegna` (consegna)

- È l'unico file inviato al docente: non richiede contesto di build. Va salvato
  come `Dockerfile` in una directory vuota e costruito con
  `docker build --platform linux/amd64 -t progetto .`; il `FROM
  --platform=linux/amd64` fissa la piattaforma anche senza `--platform`.
- Base `python:3.13-slim` con digest fissato nel file (eccezione ammessa D19),
  poi installa `git`, `librsvg2-bin`, `lmodern`, `pandoc`, `tini`,
  `util-linux`, `texlive-fonts-recommended`, `texlive-xetex`,
  `texlive-lang-italian`.
- Espone `/progetto/results` come `VOLUME` e all'avvio: clona il repository
  indicato da `REPO_URL` al tag `DELIVERY_TAG` in una directory temporanea,
  copia il codice in `/progetto` (senza toccare il mount di `results`),
  installa `requirements.txt`, assegna i file a `lab` ed esegue come `lab`
  `bash scripts/04_rigenera.sh`.
- `REPO_URL` e `DELIVERY_TAG` hanno valori segnaposto nel file: vanno compilati
  con il repository e il tag effettivi prima della consegna. `DELIVERY_TAG`
  esiste anche in `config/config.env`; vanno tenuti allineati a mano.

Uso tipico:

```bash
docker build --platform linux/amd64 -t progetto .
docker run --rm --platform linux/amd64 -v "$PWD/out:/progetto/results" progetto
```

In `out/` finiscono gli output di `04_rigenera.sh` (tabelle, figure e
`relazione.pdf`).

## `docker-compose.yml`

Il progetto Compose si chiama `cyberai-lab`. Va sempre lanciato dalla radice del
repository passando `deploy/docker-compose.yml` e
`--env-file config/config.env`; servono entrambi anche i file in `config/` per
gli `env_file` dei container.

### Servizi

| Servizio | Immagine / build | Reti | Volumi | Profilo | Note |
| --- | --- | --- | --- | --- | --- |
| `juice-shop` | `${JUICE_SHOP_IMAGE}` | `shop_net` | — | — | Nessuna porta esposta sull'host; raggiungibile solo da `nginx` su `shop_net`. `restart: unless-stopped`. |
| `nginx` | `${NGINX_IMAGE}` | `lab_net`, `shop_net` | `./nginx/nginx.conf` e `./nginx/log_format.conf` in ro; `nginx_logs:/var/log/nginx` | — | Nessuna porta pubblicata sull'host; `depends_on: juice-shop`. Espone `:8080` solo nella rete interna. |
| `locust` | `${LOCUST_IMAGE}` | `lab_net` | `../src/esperimento/traffico:/mnt/locust:ro`, `locust_results:/results` | `traffic` | Carica `config.env` e `config.esperimento.env` via `env_file`. Nessun `command`: utenti, spawn-rate e run-time arrivano da `01_genera_traffico.sh`. |
| `attacker` | build da `deploy/Dockerfile.attacker`, tag `${ATTACKER_IMAGE}` | `lab_net` | `attacker_out:/work/out`, `locust_results:/work/results:ro` | `attack` | Build-arg da `config.env`; `env_file` con entrambi i file; `depends_on: nginx`. |

Tutti i servizi dichiarano `platform: ${PLATFORM}`.

### Reti

- `lab_net`: bridge con `internal: true`, subnet `DOCKER_INTERNAL_SUBNET`.
  Collega `nginx`, `locust` e `attacker`; è l'unica rete da cui si raggiunge
  `http://nginx:8080`.
- `shop_net`: bridge con `internal: true`, subnet `DOCKER_BACKEND_SUBNET`.
  Collega solo `nginx` e `juice-shop`: Locust e attacker non possono
  raggiungere direttamente il backend.
- Nessun servizio pubblica porte sull'host; l'isolamento è dato dalle due reti
  interne e dal traffico solo verso `nginx`.

### Volumi nominati

- `nginx_logs`: montato su `/var/log/nginx`; contiene `access.jsonl` ed
  `error.txt`.
- `locust_results`: montato su `/results` in Locust e in sola lettura su
  `/work/results` nell'attacker; contiene CSV Locust, manifest del pool IP
  (`ip_pool_<run>.json`) e i registri letti dalla campagna.
- `attacker_out`: montato su `/work/out` nell'attacker; contiene i registri
  `registro_attacchi_<run>.csv` e `registro_richieste_<run>.csv`, copiati in
  `data/` da `02_attacchi.sh`.

## Nginx

`nginx/nginx.conf` è statico e viene montato in sola lettura. I valori che
devono restare coerenti con `config/config.env` sono verificati da
`python3 -m src.admin.strumenti.confronta_nginx` (eseguito da
`00_prepara.sh`):

- `set_real_ip_from` = `DOCKER_INTERNAL_SUBNET`;
- `listen` = `TARGET_PORT` (8080);
- `real_ip_header X-Forwarded-For` e `real_ip_recursive off`: l'IP simulato
  inviato da Locust/attacker diventa `$remote_addr`;
- `client_body_buffer_size` = `CLIENT_BODY_BUFFER_SIZE`;
- `client_max_body_size` = `CLIENT_MAX_BODY_SIZE`;
- `access_log` = `NGINX_ACCESS_LOG`;
- `MAX_BODY_LOG_BYTES` deve corrispondere al buffer configurato.

Nginx inoltra tutto a `juice-shop:3000` (`proxy_pass` su
`juice_shop_backend`), con header `Host`, `X-Real-IP`, `X-Forwarded-For`,
`X-Forwarded-Proto` e `X-Request-ID`. I log sono file regolari nel volume, non
i symlink `/dev/stdout`/`/dev/stderr`, così si possono troncare e copiare a ogni
run.

### `nginx/log_format.conf`

Definisce un unico `log_format json_access` con `escape=json` e i campi fissi
(da non rinominare e senza `$request_body` mancante):

- `timestamp` (`$time_iso8601`)
- `ip` (`$remote_addr`, dopo il ripristino da `X-Forwarded-For`)
- `method`, `uri`, `status`, `bytes_sent`
- `user_agent`, `request_time`, `request_id`
- `body` (`$request_body`)

## Avvio e verifica dello stack

Preparazione (pull immagini verificate, controllo Nginx, build valutazione e
attacker):

```bash
bash scripts/00_prepara.sh
```

Avvio manuale dei soli servizi di base:

```bash
docker compose -f deploy/docker-compose.yml --env-file config/config.env up -d juice-shop nginx
docker compose -f deploy/docker-compose.yml --env-file config/config.env ps
```

Verifica del log JSON, di `X-Forwarded-For` e di `$request_body` contro Juice
Shop reale (con lo stack avviato):

```bash
python3 -m src.admin.strumenti.verifica_log
```

La run di traffico completa (avvio stack, readiness, troncamento log,
manifest, Locust, campagna per `test`, copia log e arresto con cleanup) si
esegue con:

```bash
bash scripts/01_genera_traffico.sh train   # oppure cal, test
```

I servizi con profilo si avviano solo tramite gli script o `docker compose ...
--profile traffic|attack run`; non partono con un semplice `up`. Chiusura
manuale:

```bash
docker compose -f deploy/docker-compose.yml --env-file config/config.env down
```

`down` rimuove i container ma non i volumi nominati, che conservano i dataset
tra una run e l'altra.
