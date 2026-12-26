# Piano di lavoro

Piano di lavoro per il progetto «Attacco e difesa di un'applicazione web».

Documento di riferimento per gli agenti. Ogni agente legge questo file prima di agire e lo aggiorna quando chiude una fase.

---

## 0. Regole per gli agenti

1. Scrivi in italiano nei file di documentazione (README, relazione, commenti rivolti al gruppo). Il codice e i nomi di variabili restano in inglese dove è più chiaro.

2. Non modificare le decisioni chiuse nella sezione 2 senza approvazione esplicita del gruppo. Le decisioni aperte sono nella sezione 3.

3. Ogni fase termina con il suo controllo (sezione 5). Non passare alla fase successiva senza aver eseguito il controllo e annotato il risultato in `docs/log_fasi.md`.

4. Nessun valore numerico nel codice: immagini, digest, percorsi e release stanno in `config/config.env`; durate, warmup, seed, traffico Locust e campagna in `config/config.esperimento.env`; i default dei moduli Python in `src/esperimento/impostazioni.py`.

5. Il rilevatore non legge mai `registro_attacchi.csv`. Il registro serve solo per la valutazione.

6. Gli attacchi partono solo contro i container del progetto. Mai verso indirizzi esterni. Il repository non contiene strumenti pronti per attacchi contro sistemi terzi.

7. Non inserire dati generati nel repository Git. Vanno nella GitHub release, con impronte in `dati.sha256`.

8. Ogni script ha `set -euo pipefail` (bash) o gestione esplicita degli errori (Python) e stampa cosa sta facendo.

9. Una sola piattaforma: `linux/amd64`. Vale per ogni immagine, ogni `docker build`, `docker run`, `docker compose` e ogni pull. Non usare immagini arm64 né tag multi-arch senza piattaforma esplicita. Su macOS arm il progetto gira in emulazione, e questo è accettato.

10. Lo sviluppo avviene su macOS arm64 e Linux x86_64, ma l'unica piattaforma di build e di esecuzione è `linux/amd64`. Vedi la sezione 2b.

---

## 1. Obiettivo

Un rilevatore di anomalie addestrato solo sul traffico normale riconosce gli attacchi web del gruppo stesso? Quanto è facile eluderlo?

Il gruppo:

1. costruisce un negozio vulnerabile (OWASP Juice Shop) dietro Nginx, in una rete Docker isolata;

2. genera traffico normale con Locust, con tre profili;

3. attacca il negozio da un unico container `attacker` con `sqlmap`, `ffuf`, `Nikto` e script Python di campagna (sondaggio, SQLi, IDOR, path traversal, XSS riflesso), registrando ogni attacco in `registro_attacchi.csv`;

4. addestra un rilevatore sul solo traffico normale, usando i log di accesso di Nginx;

5. valuta quali attacchi trova, dopo quanto tempo, quanti falsi allarmi produce;

6. spiega ogni allarme in modo comprensibile per un analista;

7. riproduce tutto con `docker build` e `docker run`.

**Esperimento finale (D25–D29).** Tre rilevatori — 01_base scarso, 02_char_distribution medio, 03_hybrid ottimo — su attacchi facili, medi e difficili, con un banco di prova realistico (pool IP unico, storia benigna, attribuzione per-richiesta) e un protocollo pre-registrato. La tesi: l'ottimo non è quello che vince sui facili, è quello che degrada meno sui difficili.

Il nucleo è obbligatorio. Le estensioni (esperimento di elusione, Tentativo D ARIMA, attacchi elusivi, OWASP CRS, percorsi di navigazione, ZAP) restano in standby finché il nucleo non è completo.

---

## 2. Decisioni chiuse

| # | Decisione | Dettaglio |

|---|---|---|

| D1 | Juice Shop | `docker.io/bkimminich/juice-shop:v20.5.0@sha256:9a34691e6ea8fb401ec380cefa3fa1e56b492095a14fcda5ec319378768f1da0` (manifest `linux/amd64`, verificato in T0.1). |

| D2 | Immagine base | `docker.io/library/python:3.13-slim@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d` (Python `3.13.18`, manifest `linux/amd64`, verificato in T0.3). |

| D11 | Piattaforma | Unica: `linux/amd64`. Su macOS arm il progetto gira in emulazione. Accettato. Ogni servizio, ogni build e ogni run dichiara `--platform linux/amd64`. Il valore sta in `config/config.env` come `PLATFORM=linux/amd64`. |

| D3 | Python | 3.13 (`3.13.18` nei container di valutazione e `attacker`). Il 3.15 resta una opzione futura, da valutare dopo la verifica dei wheel di tutte le dipendenze. Nota: l'immagine isolata `locustio/locust` (`2.48.0`) include internamente Python `3.14.10`. |

| D4 | Dataset | Pubblicato come GitHub release. `dati.sha256` nel repository. `scarica_dati.py` verifica le impronte e si ferma se non corrispondono. |

| D5 | Durata run | Split definitivo in D29: `train` 90m, `val` 180m, `test` 75m × 3, `challenge` 15m; run `dev` ≤10m. Deve restare facilmente sovrascrivibile da `config/config.esperimento.env` / shell. |

| D6 | Configurazione | Due file: `config/config.env` per infrastruttura, immagini, digest, percorsi, release e consegna; `config/config.esperimento.env` per durate, warmup, seed, traffico Locust e campagna. I default interni dei moduli Python stanno in `src/esperimento/impostazioni.py`. |

| D7 | Generazione del traffico | Avviene fuori dal container di valutazione, con `docker compose` dall'host, una volta sola. Il container di valutazione lavora solo sui dati pubblicati. Va scritto nel README. |

| D8 | Esecuzione | Tutto gira in container. Lo script `scripts/04_rigenera.sh` gira dentro il container di valutazione e non usa Docker. |

| D9 | Sistema operativo del container | Non si usa l'immagine `chmod84/cyberai-lab:base`. Si copiano solo i pattern utili: utente non root `lab`, `tini` come init, directory `/work`. La base è Python 3.12 e contiene Jupyter, che il progetto non usa. |

| D10 | Librerie di riferimento | Versioni esatte dal freeze di `chmod84/cyberai-lab:base` e verificate per Python 3.13 su `linux/amd64` (T0.2): `numpy==2.5.3`, `pandas==3.0.6`, `psutil==7.2.2`, `scipy==1.18.1` (più `requests==2.34.2` per `attacker`, vedi D12). |

| D12 | Container di attacco unico | Un solo container `attacker` (`deploy/Dockerfile.attacker`), basato su `python:3.13-slim` (`linux/amd64`, stesso digest di D2), con `ffuf` `2.3.0` (SHA-256 `b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb`), `Nikto` `2.6.1` (commit `a40c7ab0d9ac84e25c2b8f6ffd9e093192be887e`), `sqlmap` `1.10.12`, `requests==2.34.2` e gli script Python di campagna (`campagna.py`). Il digest di `parrotsec/sqlmap` non serve più. Versioni e checksum stanno in `config/config.env` e sono passati come `build-arg`. |

| D13 | ZAP fuori dal nucleo | OWASP ZAP esce dal nucleo e resta un'estensione opzionale. La sua immagine Java è pesante e, per la domanda di ricerca, `Nikto`, `ffuf`, `sqlmap` e gli script Python coprono già gli stessi tipi di attacco. |

| D14 | Log del body delle POST (ex A1) | Approvato l'uso del modulo `njs` (`ngx_http_js_module.so`) nell'immagine ufficiale di Nginx (`nginx/1.27.5`), confermato presente. Il pre-test di `A2` con server echo e `proxy_pass` ha mostrato che `$request_body` risulta già popolata senza `njs`: `njs` resta quindi pronto come piano B nel caso la verifica T1.4 contro Juice Shop reale (o con payload grandi) lasci il campo vuoto. |

| D15 | Test con attacchi simultanei | La campagna di attacco gira **solo nella run di test**, in parallelo alla run Locust di test (`locustfile.py`, `SEED_TEST`), con un ritardo iniziale dallo `start_run_utc` (`ATTACK_START_DELAY_PROD` / `ATTACK_START_DELAY_DEV`) e ripete i cicli fino a `planned_end_utc - ATTACK_END_MARGIN_PROD/DEV`. Ogni ciclo genera nuovi ID episodio e nuove varianti deterministiche (seed namespaced per ciclo); il ciclo in corso si ferma in modo pulito prima di superare la deadline. Train e validation restano solo traffico normale. |

| D16 | Metadati e separazione delle run | `01_genera_traffico.sh` tronca `access.jsonl` prima di ogni run e scrive `results/run_<run>.json` all'avvio con `start_run_utc` (istante di avvio di Locust), `planned_end_utc = start_run_utc + durata`, profilo, seed e utenti; a fine corsa aggiunge `end_run_utc` e copia `access.jsonl` in `data/<run>_nginx.log`. `log_format.conf` resta invariato; `dataset.py` legge il manifest per lo scarto del warmup. |

| D17 | IP dell'attaccante nel log | Ogni strumento (`sqlmap`, `ffuf`, `Nikto`) e `campagna.py` inviano `X-Forwarded-For` con l'IP assegnato dal pool unico (D26). Il controllo di Fase 3 verifica che le richieste dell'attaccante compaiano nel log con quell'IP e non con l'IP della rete Docker interna. |

| D18 | Repository e release | Repo pubblico GitHub durante lo sviluppo; prima della consegna si crea un repo pubblico nuovo e pulito per la pubblicazione. `03_pubblica.sh` gira sull'host con `gh`, compila `GITHUB_REPO` e `DELIVERY_TAG` in `deploy/Dockerfile.consegna` e crea la release. |

| D19 | Dockerfile di consegna | Il file `deploy/Dockerfile.consegna` è l'artefatto inviato al docente via email (nessun contesto di build). All'avvio il container clona il repo di pubblicazione al tag `DELIVERY_TAG` in `/progetto`, installa i requirements e lancia `scripts/04_rigenera.sh`. Output in `/progetto/results` montato dall'host (tabelle, figure e `relazione.pdf`). La rete serve in build (immagine base, `apt`) e all'avvio (clone, pip, dataset). Unica eccezione ammessa alla regola 4: URL, tag, digest e pacchetti fissi dentro `deploy/Dockerfile.consegna`. |

| D20 | Override di Locust | `deploy/docker-compose.yml` non fissa `--users`, `--spawn-rate` e `--run-time`: li passa `01_genera_traffico.sh` leggendoli da `config/config.esperimento.env` e dagli override di shell (`RUN_PROFILE`). |

| D21 | Pool di IP dell'attaccante | La campagna usa più IP del pool unico (D26), scelti deterministicamente da `SEED_ATTACK`: un solo IP concentrerebbe tutte le richieste in un'unica finestra anomala, il pool distribuisce l'attacco su più chiavi di raggruppamento come farebbe un attaccante reale. |

| D22 | Scelta del modello | La scelta avviene sul test (unico insieme con attacchi), dichiarata nei limiti. Falsi allarmi/ora = allarmi falsi per ora di traffico normale (per richiesta nei modelli per richiesta, per finestra e IP nei componenti a finestra). Tra i rilevatori con falsi allarmi/ora ≤ `MAX_FA_PER_HOUR` vince il recall per episodio più alto; spareggio su ritardo minore, poi spiegabilità; se nessuno rientra nel budget vince il falsi allarmi/ora più basso. `valutazione.py` emette le colonne `entro_budget` e `vincitore`. La metrica primaria è ridefinita in D28 (incidenti); FA/ora resta una colonna secondaria. |

| D23 | Esperimento di elusione (estensione facoltativa) | In standby finché il nucleo non è completo. Quando ripreso: `elusione.py` rigioca il log di validazione (solo normale) e inietta a ogni passo un numero crescente di richieste d'attacco con URI lungo, scalate da `ELUSIONE_STEP_MULTIPLIER` per `ELUSIONE_DRIFT_STEPS` passi; confronta soglia media e mediana sulla lunghezza URI del rilevatore 01_base ricalcolate su finestra scorrevole, senza nuove run Docker. |

| D24 | Orchestrazione della run di test | `01_genera_traffico.sh test` possiede la finestra: avvia Locust, lancia `02_attacchi.sh` dopo `ATTACK_START_DELAY_*` misurato da `start_run_utc` e ferma tutto alla fine. |

| D25 | Esperimento finale 3×3 | Tre rilevatori nella matrice principale: 01_base (scarso), 02_char_distribution (medio), 03_hybrid (ottimo). Quattro famiglie (injection, accesso/IDOR, autenticazione, scanning/rate) × tre difficoltà (facile/media/difficile), 2–3 episodi per cella per run. Le 24 challenge Juice Shop sono un'appendice hard, fuori dalla matrice. |

| D26 | Pool IP unico e realismo | Un solo pool `IP_POOL_CIDR=10.55.0.0/16` (circa 65k indirizzi); normali e attaccanti scelgono dallo stesso pool. Niente `ATTACKER_IP_PREFIX` nella valutazione. Gli IP d'attacco hanno storia benigna: facili/medi con una sequenza normale generata dalla campagna, difficili su un IP Locust con traffico normale in parallelo. La storia benigna usa gli stessi endpoint del traffico Locust; la run `dev` verifica che non produca allarmi. L'IP resta solo chiave di raggruppamento: nessuna feature è l'IP, il pool o la sua novità. `VERIFY_IP` è fuori dal pool (`192.0.2.10`, TEST-NET-1). |

| D27 | Attribuzione per-richiesta | Ogni episodio forza un `User-Agent` univoco (`cyberai-attack/<id>`) su tutti gli strumenti e sulle richieste Python; `campagna.py` scrive `registro_richieste_<run>.csv` (timestamp, IP, metodo, path, UA). Solo `valutazione.py` legge registro attacchi e registro richieste; i rilevatori non usano UA né registri. L'attribuzione strict richiede che l'allarme cada su una richiesta d'attacco; il matching per finestra resta secondario. |

| D28 | Metrica a incidenti | Un incidente è un gruppo massimale di allarmi sullo stesso IP con distanza ≤ `INCIDENT_GAP_SEC` (default 300s in `src/esperimento/impostazioni.py`). Incidente vero se contiene almeno una richiesta d'attacco; altrimenti falso. Il recall conta un attacco come rilevato appena un allarme lo copre (richiesta puntuale o sovrapposizione di finestra); gli incidenti servono solo a contare i falsi allarmi. Metrica primaria: recall per episodio a un budget comune di falsi incidenti/ora, più curva recall–falsi incidenti/ora per tier. Secondarie: falsi incidenti/ora (con intervallo medio tra falsi incidenti, «un falso incidente ogni N minuti»), precision a livello di incidente, falsi allarmi per 1000 richieste normali, precision a livello di allarme, ritardo; accanto al recall degli episodi sono riportati i mancati rilevamenti (episodi non rilevati / totale). FA/ora resta come colonna di continuità con D22 ma non decide il vincitore. I componenti a finestra (progressione, rate ed enumerazione) emettono un solo allarme per finestra/IP; il payload resta per richiesta. CI bootstrap appaiati sugli episodi, seed e resample di default in `src/esperimento/impostazioni.py`. |

| D29 | Run plan e congelamento dati | `train` 90m (seed 101), `val` 180m (seed 202), `test` 75m × 3 (seed 303/304/305), `challenge` 15m (seed 306), 30 utenti Locust, run `dev` ≤10m. Dataset congelato entro il 2026-12-22 alle 18:00; dopo si lavorano solo rilevatori, soglie e metriche. Il valutatore non rigenera il traffico: scarica il dataset e lancia `scripts/04_rigenera.sh`. |

| D30 | Riproducibilità del valutatore | La release contiene i log di train/val/test×3/challenge, i manifest `run_<run>.json`, `registro_attacchi_<run>.csv`, `registro_richieste_<run>.csv` e `dati.sha256`. `scarica_dati.py` usa URL HTTPS diretti degli asset (non richiede `gh` né autenticazione) e verifica le impronte. `scripts/04_rigenera.sh` esegue solo rilevatori, valutazione, tabelle, figure e relazione: niente Docker Compose, Locust o attacker. `deploy/Dockerfile.consegna` resta l'unico artefatto di consegna. |

---

## 2b. Piattaforma e portabilità

Piattaforma unica: `linux/amd64`. Lo sviluppo avviene su macOS arm64 (Apple Silicon, Docker Desktop) e su Linux x86_64. Su macOS arm il container gira in emulazione. Questo è accettato: lentezza e differenze di tempo nelle run sono un limite noto, non un motivo per cambiare piattaforma.

Una sola build. Niente `docker buildx build --platform linux/amd64,linux/arm64`. Niente digest multi-arch da confrontare.

**Ambienti di sviluppo:**

- **Linux x86_64 (verificato):** Docker Engine `29.10.2` (`linux/amd64`), `20` CPU, RAM `32876007424` byte (~30.6 GiB).

- **macOS arm64 (verificato):** Docker Engine `29.10.1` (`aarch64`, emulazione `linux/amd64`), `5` CPU, RAM Docker Desktop `8320098304` byte (~7.75 GiB), macOS `27.2.1`.

- **Ambiente della campagna finale (2026-12-21):** Docker Desktop su macOS arm64 con `8` CPU e `12 GiB` di RAM assegnati; 30 utenti Locust; run `linux/amd64` in emulazione. Da verificare con la run `dev` da 10 minuti.

| # | Regola |

|---|---|

| P1 | Ogni `FROM` nel Dockerfile dichiara `--platform=linux/amd64`. Ogni servizio in `docker-compose.yml` dichiara `platform: linux/amd64`. |

| P2 | Ogni immagine Docker usata è fissata in `config/config.env` con il digest del manifest `linux/amd64` (non l'indice multi-arch): `juice-shop:v20.5.0`, `python:3.13-slim` (`3.13.18`), `nginx:1.27` (`1.27.5`, digest `sha256:fafd5f55296511cd0f1c991efa0cb85f323449bf643f3b6d760c6542f020d6e5`), `locustio/locust:latest` (`2.48.0`, digest `sha256:9593f776e245bfe9b784818c3d25b5aa5b87678bcb7413df4a658de2a41cb0f1`). Gli strumenti in `attacker` (`ffuf`, `Nikto`, `sqlmap`) sono fissati tramite release/checksum o tag sorgente (D12). |

| P3 | Ogni comando Docker dichiara la piattaforma: `docker build --platform linux/amd64`, `docker run --platform linux/amd64`. In `config/config.env` il valore è `PLATFORM=linux/amd64`, e gli script lo leggono da lì. |

| P4 | Wheel Python: verifica su `linux/amd64` per Python 3.13 usando i tag `manylinux_2_27_x86_64` e `manylinux_2_28_x86_64` (`manylinux2014` non basta per `numpy==2.5.3`). Confermato in T0.2: `numpy`/`scipy` pubblicano `2_27`/`2_28`, `pandas` pubblica `2_24`/`2_28`, `psutil` pubblica `manylinux2010`/`2_12`/`2_28`, `requests` pubblica `py3-none-any`. |

| P5 | Script bash: solo costrutti portabili tra GNU (Linux) e BSD (macOS). Vietati: `sed -i` senza estensione, `date -d`, `readlink -f`, `stat -c`, `mapfile`, array associativi. Ogni logica non banale va in Python dentro il container. macOS ha bash 3.2 di default. |

| P6 | Negli script lanciati dall'host gli SHA-256 si calcolano in Python (`hashlib`), non con `sha256sum` o `shasum`. Dentro le istruzioni `RUN` dei Dockerfile `linux/amd64` (es. verifica checksum di `ffuf`) `sha256sum` è ammesso. |

| P7 | Tutti i timestamp nei log e nel registro sono UTC. Nessuno script dipende dal fuso orario dell'host. |

| P8 | Tutti i file di testo usano LF. Il repository include `.gitattributes` con `* text=auto eol=lf` e `*.sh text eol=lf`. |

| P10 | Il repository non contiene due file i cui nomi differono solo per maiuscole o minuscole. macOS di default non le distingue. |

| P11 | Su macOS, i volumi montati con `-v` sono lenti. I dataset e i log grandi restano nel container o in un volume Docker nominato, non nel bind mount. |

| P12 | Il Mac deve avere memoria assegnata a Docker Desktop sufficiente per Juice Shop, Locust e il rilevatore. Riferimento Linux: 20 CPU, ~30.6 GiB RAM. Ambiente macOS arm64 verificato: 5 CPU, ~7.75 GiB RAM (T1.4 passato); il valore minimo per macOS va annotato qui e nel README dopo la prima prova completa dello stack. |

| P13 | Per raggiungere un Ollama o un servizio sull'host Mac, usare `host.docker.internal`. Linux non lo risolve di default: aggiungere `extra_hosts: ["host.docker.internal:host-gateway"]`. |

---

## 3. Decisioni aperte

| # | Questione | Opzioni / Stato | Chi decide | Quando |

|---|---|---|---|---|

| A1 | Log del body delle richieste POST | **Chiusa → D14.** Adottata opzione (a): modulo `njs` (`ngx_http_js_module.so`) confermato presente in `nginx/1.27.5` come soluzione/piano B. | Gruppo | Chiusa |

| A2 | Verifica di `$request_body` | **Chiusa → T1.4 PASS.** Contro Juice Shop reale, 10/10 richieste nel log con tutti i campi e IP `X-Forwarded-For`; `$request_body` integro su tutti i POST, incluso il payload oltre buffer (`135211` caratteri; risposta 413 dal backend ma body loggato). Non serve `njs`: `$request_body` basta. | Agente, in T1.4 | Chiusa |

| A3 | Tentativi di rilevamento | **Chiusa → escluso dal nucleo.** Il nucleo resta con 01_base, 02_char_distribution e 03_hybrid. Tentativo D (ARIMA su conteggi al minuto) resta un'estensione facoltativa in standby: richiederebbe `statsmodels` (wheel non verificate in T0.2) e un quarto rilevatore da confrontare. | Gruppo | Chiusa |

| A4 | Durata run di addestramento e test | **Chiusa → D5/D29.** `train` 90m, `val` 180m, `test` 75m × 3, `challenge` 15m; `dev` ≤10m. | Gruppo | Chiusa |

| A5 | Metrica di valutazione | **Chiusa → D28.** Incidenti, non allarmi; FA/ora resta secondaria. | Gruppo | Chiusa |

| A6 | Realismo degli IP | **Chiusa → D26.** Pool unico `10.55.0.0/16`, storia benigna, niente prefisso d'attacco nella valutazione. | Gruppo | Chiusa |

Un agente non risolve una decisione aperta da solo. Se serve per andare avanti, scrive la domanda in `docs/domande_aperte.md` e si ferma su quel punto.

---

## 4. Dettaglio dei file che vorrei avesse il repository

```text
progetto/
├── README.md                  mappa, comandi e limiti noti
├── AGENTS.md                  regole operative degli agenti
├── requirements.txt           dipendenze Python con versioni fisse
├── dati.sha256                impronte SHA-256 dei 20 asset delle run
├── config/
│   ├── config.env             configurazione condivisa, percorsi, immagini e release
│   └── config.esperimento.env durate, seed, traffico Locust e campagna
├── deploy/
│   ├── Dockerfile             immagine di valutazione
│   ├── Dockerfile.attacker    immagine di attacco (sqlmap, ffuf, Nikto, campagna)
│   ├── Dockerfile.consegna    artefatto di consegna
│   ├── Dockerfile.grafici     immagine opzionale per sweep e figure
│   ├── docker-compose.yml     stack: juice-shop, nginx, locust, attacker
│   └── nginx/                 configurazione e log_format del proxy
├── scripts/
│   ├── 00_prepara.sh          build immagini e verifica ambiente
│   ├── 01_genera_traffico.sh  run Locust, log e manifest
│   ├── 02_attacchi.sh         campagna d'attacco manuale
│   ├── 03_pubblica.sh         raccolta asset e release
│   ├── 04_rigenera.sh         download, valutazione, tabelle, relazione e PDF
│   ├── lib.sh                 helper bash condiviso
│   └── attacco/
│       ├── ffuf.sh            wrapper ffuf
│       ├── nikto.sh           wrapper Nikto
│       └── sqlmap.sh          wrapper sqlmap
├── docs/
│   ├── relazione.md           relazione scientifica con marcatori delle tabelle
│   ├── PLAN.md                decisioni, fasi e controlli
│   ├── DEFINIZIONI.md         glossario tecnico con fonti
│   ├── log_fasi.md            registro delle fasi e delle run
│   ├── domande_aperte.md      decisioni sospese e storico
│   ├── pulizia.md             note di pulizia storiche
│   ├── relazione_stile.tex    stile LaTeX del PDF
│   └── archivio/
│       ├── backup_b_c.md      archivio dei Tentativi B e C rimossi
│       └── note_anomaly_detection.md
├── src/
│   ├── esperimento/
│   │   ├── dataset.py         pipeline log, finestre e feature
│   │   ├── impostazioni.py    default Python dei moduli
│   │   ├── spiegazione.py     spiegazioni leggibili degli allarmi
│   │   ├── elusione.py        estensione sperimentale di elusione
│   │   ├── rilevatori/
│   │   │   ├── comuni.py      Allarme, calibrazione, p-value, tasso deviante
│   │   │   ├── rilevatore_01_base.py  01_base: lunghezza URI con mediana/MAD
│   │   │   ├── rilevatore_02_char_distribution.py  02_char_distribution: distribuzione dei caratteri per parametro
│   │   │   ├── progressione.py componente a finestra del flusso
│   │   │   ├── enumerazione.py componente a finestra di path/template
│   │   │   └── rilevatore_03_hybrid.py  03_hybrid: quattro componenti, soglie per componente e unione OR
│   │   ├── valutazione/       caricamento, incidenti, metriche, bootstrap, tabelle
│   │   ├── attacchi/          campagna, varianti, challenge, strumenti CLI
│   │   └── traffico/          profili Locust e traffico normale
│   ├── admin/
│   │   ├── formattazione.py   formato numerico condiviso
│   │   ├── scarica_dati.py    download e verifica impronte
│   │   ├── compila_relazione.py compilazione dei marcatori
│   │   ├── conteggio.py       limite parole della relazione
│   │   ├── sweep_parametri.py sweep opzionale dei parametri
│   │   └── strumenti/         readiness, manifest, verifica log, confronto Nginx
│   └── comandi/
│       ├── scarica_dati.py    CLI download e verifica dati
│       ├── valuta.py          CLI valutazione D28/D22
│       ├── sweep_parametri.py CLI sweep e figure
│       ├── compila_relazione.py CLI compilazione relazione
│       └── conteggio.py       CLI conteggio parole
├── tests/                     suite unittest
├── data/                      dataset generati (non versionati)
└── results/                   tabelle, esempi, figure e PDF (non versionati)
```

---

## 5. Fasi

Ogni fase ha: obiettivo, compiti, file coinvolti, controllo di uscita. Un task si chiude solo quando il controllo passa.

### Fase 0: preparazione

**Obiettivo.** Fissare versioni e digest prima di scrivere codice.

**Compiti.**

- **T0.1 [Chiuso]** Ricavato il digest del manifest `linux/amd64` di `bkimminich/juice-shop:v20.5.0`: `sha256:9a34691e6ea8fb401ec380cefa3fa1e56b492095a14fcda5ec319378768f1da0`. Registrato in `config/config.env`.

- **T0.2 [Chiuso]** Verificati i wheel Python 3.13 per `linux/amd64` di tutte le librerie di `requirements.txt` (versioni esatte del freeze di `chmod84/cyberai-lab:base` più `requests`): `numpy==2.5.3`, `pandas==3.0.6`, `psutil==7.2.2`, `scipy==1.18.1`, `requests==2.34.2`. Annotato in `docs/log_fasi.md`.

- **T0.3 [Chiuso]** Ricavati i digest del manifest `linux/amd64` e le versioni puntuali di: `python:3.13-slim` (`3.13.18`, `sha256:e123d49d...`), `nginx:1.27` (`1.27.5`, `sha256:fafd5f55...`, `ngx_http_js_module.so` presente), `locustio/locust:latest` (`2.48.0`, Python `3.14.10`, `sha256:9593f776...`). Registrati in `config/config.env`.

- **T0.4 [Chiuso]** Creato lo scheletro del repository (sezione 4) con `.gitattributes`, `.gitignore` e file vuoti o stub, inclusi `Dockerfile.attacker` e `src/esperimento/attacchi/wordlist.txt`.

- **T0.5 [Chiuso]** Verificati e registrati in `config/config.env` gli strumenti di attacco: `FFUF_VERSION=2.3.0` (SHA-256 `b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb`), `NIKTO_TAG=2.6.1` (commit `a40c7ab0d9ac84e25c2b8f6ffd9e093192be887e`), `SQLMAP_TAG=1.10.12`, `REQUESTS_VERSION=2.34.2`.

**Controllo.** Tutti i digest delle immagini Docker e le versioni degli strumenti sono in `config/config.env`. Tutti i pacchetti hanno wheel per Python 3.13. Scheletro del repository creato (T0.4).

### Fase 1: ambiente

**Obiettivo.** Stack Docker isolato. Nginx scrive un log di accesso con formato fisso, compreso il body delle POST.

**Compiti.**

- T1.1 `deploy/docker-compose.yml` con quattro servizi: `juice-shop`, `nginx`, `locust`, `attacker` (build da `deploy/Dockerfile.attacker`). Ogni servizio dichiara `platform: linux/amd64`. La rete ha `internal: true`. Juice Shop non espone porte sull'host. Solo Nginx è raggiungibile dagli altri servizi.

- T1.2 (deploy/nginx/log_format.conf): Confermato escape=json e limite massimo del body (client_body_buffer_size da config/config.env, coerente con MAX_BODY_LOG_BYTES). Configurare in nginx.conf set_real_ip_from sulla subnet Docker interna (DOCKER_INTERNAL_SUBNET) e real_ip_header X-Forwarded-For; così che $remote_addr registri l'IP simulato di ogni utente virtuale e dell'attaccante. `deploy/nginx/nginx.conf` resta statico: `00_prepara.sh` confronta subnet, `CLIENT_BODY_BUFFER_SIZE` e `CLIENT_MAX_BODY_SIZE` con `config/config.env` e fallisce se divergono.

- T1.3 Il formato include il campo per il body (decisione D14). In base al pre-test di `A2`, si parte con `$request_body` e `client_body_buffer_size` adeguato (da `config/config.env`, es. `128k`); `load_module modules/ngx_http_js_module.so;` e `deploy/nginx/body_logger.js` si attivano solo se richiesti dall'esito di T1.4.

- T1.4 [Chiuso] Verifica definitiva di A2 contro Juice Shop reale: 10/10 richieste nel log con tutti i campi e IP `X-Forwarded-For`; `$request_body` integro su tutti i POST, incluso il payload oltre buffer (`135211` caratteri; 413 dal backend ma body nel log). `njs` non necessario. Dettagli in `docs/domande_aperte.md` e `docs/log_fasi.md`.

**Controllo.** Dieci richieste di prova (inclusa almeno una POST con body JSON). Ogni richiesta compare nel log con tutti i campi valorizzati. Il risultato di T1.4 è registrato.

### Fase 2: traffico normale con tre profili

**Obiettivo.** Un locustfile con tre profili e tre seed separati.

**Compiti.**

- T2.1 `src/esperimento/traffico/locustfile.py` con tre classi utente, con pesi da `config/config.esperimento.env`:

  - Navigatore: sfoglia prodotti e pagine.

  - Acquirente: login, ricerca, carrello, checkout.

  - Utente distratto: errori 404, ricerche vuote, navigazione avanti e indietro.
  - Ogni utente virtuale riceve un IP fisso per la sessione pescato con seed dal pool unico `IP_POOL_CIDR` (D26) e inviato via X-Forwarded-For. Gli account su Juice Shop vengono registrati dinamicamente durante un warmup iniziale di durata WARMUP_DURATION (letto da `config/config.esperimento.env`, es. 60s per prod, 10s per dev), scartato poi in dataset.py.

- T2.2 `random.seed` fissato da `config/config.esperimento.env`. Seed separati per `train`, `val`, `test1`, `test2`, `test3`, `challenge` (D29). Gli utenti scelgono gli IP dal pool unico `IP_POOL_CIDR` (D26) e Locust scrive `results/ip_pool_<run>.json` per condividere gli IP attivi con la campagna.

- T2.3 `scripts/01_genera_traffico.sh <run>` accetta `train|val|test1|test2|test3|challenge` (D25–D30): avvia lo stack, tronca `access.jsonl`, lancia Locust headless con utenti/durata/seed della run da `config/config.esperimento.env` (override `RUN_PROFILE=dev` ≤10m e `RUN_DURATION` per prove brevi) e `--csv`, ferma lo stack. Per `test1|test2|test3` orchestra la campagna completa (matrice 4 famiglie × 3 difficoltà), per `challenge` la campagna delle 24 challenge Juice Shop (D24/D25/D27). Gli argomenti `--users`, `--spawn-rate` e `--run-time` sono passati dallo script e non dal `command` di `deploy/docker-compose.yml` (D20). All'avvio scrive `results/run_<run>.json` con `start_run_utc`, `planned_end_utc`, profilo, seed e utenti; a fine corsa aggiunge `end_run_utc` e copia `access.jsonl` in `data/<run>_nginx.log` (D16). Verifica `start_delay + margin < durata` e si ferma con messaggio esplicito se il profilo non lascia finestra alla campagna.

**Controllo.** Le tre run producono log con la distribuzione di metodi e status attesa dai profili. Il controllo è scritto come test in `tests/`.

### Fase 3: attacchi e registro

**Obiettivo.** Eseguire una campagna di attacco realistica dal container unico `attacker` e registrare ogni azione con inizio, fine, strumento e categoria OWASP.

**Compiti.**

- T3.1 Costruire il container unico `attacker` tramite `deploy/Dockerfile.attacker` (decisioni D12 e D13; ZAP escluso dal nucleo). Le versioni (`FFUF_VERSION`, `FFUF_LINUX_AMD64_SHA256`, `NIKTO_TAG`, `SQLMAP_TAG`, `REQUESTS_VERSION`) e il digest della base Python sono letti da `config/config.env` e passati come `--build-arg`. Tutti gli script accettano come bersaglio esclusivamente l'hostname di Nginx nella rete isolata del progetto.

`deploy/Dockerfile.attacker` di riferimento:

```dockerfile

ARG PYTHON_SLIM_IMAGE=docker.io/library/python:3.13-slim@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d
FROM --platform=linux/amd64 ${PYTHON_SLIM_IMAGE}
ARG FFUF_VERSION=2.3.0
ARG FFUF_LINUX_AMD64_SHA256=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
ARG NIKTO_TAG=2.6.1
ARG SQLMAP_TAG=1.10.12
ARG REQUESTS_VERSION=2.34.2
RUN apt-get update && apt-get install -y --no-install-recommends \
      git ca-certificates curl perl libwww-perl libnet-ssleay-perl tini \
 && rm -rf /var/lib/apt/lists/*

# ffuf: binario di release, verificato con il checksum SHA-256 fissato

RUN curl -fsSL -o /tmp/ffuf.tgz \
      "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_amd64.tar.gz" \
 && echo "${FFUF_LINUX_AMD64_SHA256}  /tmp/ffuf.tgz" | sha256sum -c - \
 && tar -xzf /tmp/ffuf.tgz -C /usr/local/bin ffuf \
 && rm -f /tmp/ffuf.tgz
RUN git clone --depth 1 --branch "${NIKTO_TAG}" https://github.com/sullo/nikto.git /opt/nikto \
 && git clone --depth 1 --branch "${SQLMAP_TAG}" https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap

RUN pip install --no-cache-dir "requests==${REQUESTS_VERSION}"
COPY src/esperimento/attacchi/ /opt/campagna/
COPY scripts/attacco/ /opt/campagna/
RUN useradd -m lab
USER lab
WORKDIR /work
ENTRYPOINT ["tini", "--"]
CMD ["python", "/opt/campagna/campagna.py"]

```

- T3.2 Implementare `src/esperimento/attacchi/campagna.py` (con eventuale appoggio agli script `scripts/attacco/sqlmap.sh`, `scripts/attacco/ffuf.sh`, `scripts/attacco/nikto.sh` e alla wordlist versionata `src/esperimento/attacchi/wordlist.txt`). Invece di lanciare tutti gli strumenti in sequenza meccanica, simula un attaccante che procede per fasi con pause casuali (seed e parametri temporali letti da `config/config.esperimento.env`):

  1. **Ricognizione:** `Nikto` sul negozio, poi `ffuf` sui percorsi comuni (`/admin`, `/ftp`, `/api-docs`, ecc.) usando `src/esperimento/attacchi/wordlist.txt`.

  2. **Sondaggio:** richieste Python (`requests`) su login e ricerca, alternando input normali e malformati per osservare le risposte.

  3. **Sfruttamento:** SQL injection su login JSON e sulla ricerca con `sqlmap`; accesso al carrello di altri utenti (IDOR su `/rest/basket/{id}`); path traversal; XSS riflesso nella ricerca.

  4. **Pausa e ripetizione:** pause casuali e durate differenziate tra le fasi, con ripetizione di alcune azioni in momenti diversi.

  Ogni episodio forza un `User-Agent` univoco `cyberai-attack/<run>/<id_episodio>` su tutti gli strumenti e sulle richieste Python (D27). L'IP usato è scelto dal pool unico `IP_POOL_CIDR` (D26) e va registrato nella colonna `ip_attaccante`. Le famiglie (injection, accesso/IDOR, autenticazione, scanning/rate) e le difficoltà (facile, media, difficile) sono prodotte da `attacchi/varianti.py` (D25): 3 episodi per cella per run, con storia benigna per facili/medi e IP Locust condiviso per i difficili.

- T3.3 `scripts/02_attacchi.sh <run>` lancia il container `attacker` contro Nginx e raccoglie `data/registro_attacchi_<run>.csv` con colonne:

  `id_episodio, inizio_utc, fine_utc, ip_attaccante, strumento, tipo_attacco, categoria_owasp, bersaglio, famiglia, difficolta, user_agent`

  e `data/registro_richieste_<run>.csv` con colonne `timestamp_utc, ip, metodo, path, user_agent` (solo richieste degli episodi d'attacco, non la storia benigna). Lo script è invocato da `01_genera_traffico.sh` per `test1|test2|test3` (matrice completa, D25) e per `challenge` (24 challenge Juice Shop, appendice D25), mentre Locust gira (D24).

- T3.4 Associare a ogni attacco la categoria dalla OWASP Top 10:2025. Esempi di riferimento: `sqlmap` → A05 Injection; manipolazione di ID (IDOR) → A01 Broken Access Control; `ffuf` su percorsi nascosti → A02 Security Misconfiguration. Le restanti categorie (es. XSS riflesso e path traversal) vanno verificate rispetto alla OWASP Top 10:2025 al momento della compilazione del registro.

**Controllo.** Il container `attacker` compila su `linux/amd64` senza immagini esterne dei singoli scanner e supera la verifica checksum di `ffuf`. Ogni riga del registro cade in `[start_run_utc + ATTACK_START_DELAY_<profilo>, planned_end_utc - ATTACK_END_MARGIN_<profilo>]` della run. Ogni riga ha tutte le colonne e i timestamp in UTC. Le richieste dell'attaccante compaiono nel log con l'IP del pool e non con l'IP della rete Docker interna; l'UA forzato è verificato per sqlmap, ffuf, Nikto e requests. Nessun traffico è diretto fuori dalla rete del progetto.

### Fase 4: dataset e impronte

**Obiettivo.** Tre insiemi separati, con impronte pubblicate.

**Compiti.**

- T4.1 Insiemi:

  - Addestramento: solo traffico normale.

  - Validazione: solo traffico normale. Serve a scegliere le soglie.

  - Test: traffico normale e attacchi **simultanei** (D15).

- T4.2 Le finestre temporali si ricavano dai log con `src/esperimento/dataset.py`. La stessa funzione serve a tutti i tentativi e applica questa pipeline deterministica:
  1. **Sanificazione raw (prima di `json.loads`):** lettura UTF-8 con `errors="replace"`; conversione delle sequenze `\xNN` generate da Nginx per byte binari/non-UTF8 in escape JSON validi (`r'(?<!\\)\\x([0-9a-fA-F]{2})'` → `r'\\u00\1'`). Eventuali righe ancora illeggibili non si scartano in silenzio ma incrementano il contatore `righe_malformate`, stampato a log e riportato in relazione.
  2. **Normalizzazione e tipizzazione:** parse rigoroso del timestamp in UTC con controllo di monotonicità; normalizzazione di eventuali prefissi IPv4-mapped (`::ffff:10.0.1.10` → `10.0.1.10`); cast sicuro di `status`, `bytes_sent` (`int`) e `request_time` (`float`). `user_agent` e `ip` sono conservati come metadati **non-feature** (solo per chiave di raggruppamento, valutazione e spiegazione).
  3. **Parsing URI e body:** separazione path/query con `urlsplit` (mantenendo `raw_uri`); URL-decoding controllato (1–2 passaggi) con conteggio dei byte percent-encoded; troncamento coerente con `MAX_BODY_LOG_BYTES` e flag booleano `body_truncated`; estrazione coppie chiave-valore da query string e body JSON/form per 02_char_distribution.
  4. **Filtri temporali e ordinamento:** scarto del prefisso `timestamp < start_run_utc + WARMUP_DURATION` (`start_run_utc` dal manifest `results/run_<run>.json`, D16); deduplica esatta su `$request_id`; ordinamento deterministico per `(timestamp_utc, request_id)` prima della costruzione delle finestre da 60 secondi.


- T4.3 `03_pubblica.sh` crea la release, calcola SHA-256 e scrive `dati.sha256`.

- T4.4 `scarica_dati.py` scarica la release, confronta le impronte e si ferma in caso di differenza.

**Controllo.** `scarica_dati.py` passa su un clone pulito. Una modifica di un byte in un file fa fallire lo script.

### Fase 5: tre rilevatori a confronto

**Obiettivo.** Confrontare tre approcci con lo stesso protocollo.

**Regole di protocollo, valide per tutti i tentativi.**
- Soglie, percentili e scaler si calcolano solo su addestramento o validazione. Mai sul test.
- Lo scaler si adatta solo sul training. Sul test si applica la stessa trasformazione.
- **Esclusione metadati:** `ip` grezzo e `user_agent` non entrano mai come feature nei modelli; l'IP serve solo come chiave di raggruppamento per i componenti a finestra e in fase di valutazione/spiegazione.
- **Matching per singolo episodio (D27/D28):** ogni episodio forza un `User-Agent` univoco `cyberai-attack/<run>/<id_episodio>` su tutti gli strumenti e sulle richieste Python; per gli strumenti CLI un intercettore locale normalizza `User-Agent` e `X-Forwarded-For` prima di inoltrare verso Nginx. `campagna.py` scrive `data/registro_attacchi_<run>.csv` (episodi) e `data/registro_richieste_<run>.csv` (timestamp, IP, metodo, path, `User-Agent`) con una riga per ogni richiesta d'attacco, senza righe di fallback. Solo `valutazione.py` legge i registri; i rilevatori non usano `User-Agent` né registri. Il matching è per singolo episodio e per richiesta:
  - **Tutti i tentativi (per richiesta o per finestra):** un allarme rileva `e` se copre almeno una richiesta d'attacco dell'episodio `e` (stesso IP di `e` per la richiesta o dentro la finestra): puntuale per 01_base/02_char_distribution/payload, sovrapposizione di finestra per progressione/rate/enumerazione. Una richiesta è d'attacco se il suo `User-Agent` è quello dell'episodio; il registro richieste deve essere coerente con il log e serve come verifica di attribuzione, non introduce righe segnaposto. Nel matching per richiesta si usa il `request_id` del log; non si accetta la sola uguaglianza del timestamp. Niente prefisso `ATTACKER_IP_PREFIX`: l'IP è solo chiave di raggruppamento, mai feature.
  - **Ritardo di rilevamento:** per ogni episodio rilevato, `ritardo = primo_allarme - inizio_utc` (usando `timestamp_utc` per richiesta e `finestra_end` per finestra).
  - **Incidenti e falsi allarmi:** un incidente è un gruppo massimale di allarmi dello stesso IP con distanza ≤ `INCIDENT_GAP_SEC`; è vero se contiene almeno una richiesta d'attacco, altrimenti è un falso incidente. Falsi incidenti/ora è la metrica primaria di budget; falsi allarmi/ora resta una colonna secondaria di continuità con D22.
  - **Definizione degli IP:** normali e attaccanti scelgono dallo stesso `IP_POOL_CIDR`; nessun filtro per prefisso.
- **Determinismo e stabilità numerica tra PC diversi:**
  - 01_base e 02_char_distribution non usano casualità interna; 03_hybrid usa p-value empirici deterministici.
  - Vietato iterare su `set` non ordinati o fare `groupby` senza ordinamento deterministico esplicito prima del `fit` e dello `scoring`.
  - Micro-differenze in virgola mobile dovute a istruzioni SIMD diverse (es. AVX2 vs AVX-512, ordine di $10^{-15}$) sono gestite fissando il numero di decimali in fase di esportazione delle tabelle (2–4 cifre) e una regola deterministica di spareggio sulle soglie.
  - Il **costo di calcolo in secondi** (`T6.3`) dipende dalla CPU fisica (e dall'emulazione su macOS arm64): va riportato nella tabella di confronto, ma **escluso** dal controllo di uguaglianza esatta tra macchine diverse.

**Tentativi.**

- **01_base, base.** Soglia MAD (scarto assoluto mediano) sulla lunghezza della URI. Regola: anomalo se più di circa 5 MAD dalla mediana. Serve a capire se i modelli successivi aggiungono qualcosa. Un confronto con il percentile del normale resta nella tabella.

- **02_char_distribution, modello di caratteri per parametro.** Ispirato a Kruegel e Vigna (2003). Per ogni parametro si impara la distribuzione dei caratteri sul normale; un nome di parametro mai visto in train paga una volta un costo token con la stessa smoothing. Il punteggio è la log-verosimiglianza negativa.

- **Progressione delle sessioni e tasso deviante.** La progressione impara dal training gli endpoint d'ingresso e i path interni; misura quanto una sessione resti in ingresso senza raggiungere gli endpoint attesi. Il tasso confronta il conteggio di richieste di una finestra con la storia precedente dello stesso IP. Entrambi sono componenti a finestra di 03_hybrid.

**Scelta finale.** Dalla tabella di confronto, con la regola di D22: tra i rilevatori con falsi allarmi ≤ `MAX_FA_PER_HOUR` vince il recall per episodio più alto, spareggio su ritardo minore e poi spiegabilità. Il gruppo sceglie in base ai numeri, non alla preferenza per un approccio.

**Controllo.** Ogni tentativo produce le stesse metriche nella stessa forma. Le soglie non cambiano dopo aver visto il test.

**Estensione grafici (approvata).** `src/admin/sweep_parametri.py` (CLI `python3 -m src.comandi.sweep_parametri`) varia un parametro alla volta (griglie `SWEEP_*` in `src/esperimento/impostazioni.py`) su `train`/`val`/`test` fissi e scrive in `results/` un CSV e un PNG per coppia modulo/parametro, con falsi allarmi/ora e recall per episodio. `matplotlib==3.11.2` entra nei requirements; il tag temporaneo `cyberai-grafici:local` serve solo a non disturbare la run in corso e va rimosso a lavoro finito. Il nucleo di `src/esperimento/valutazione/metriche.py` (metriche D22) è anticipato dalla Fase 6 per evitare di duplicare il calcolo: la tabella di confronto resta della Fase 6.

**Sequenza e progressione del flusso (componente di 03_hybrid).** Dal training si apprendono gli endpoint d'ingresso (path visti esclusivamente come primo evento di un IP) e i path interni; la sessione esce dalla fase d'ingresso al primo path interno distinto (`PROGRESSIONE_MIN_INTERIOR=1`). Lo stato si azzera dopo un'inattività più lunga di `PROGRESSIONE_SESSION_GAP_SEC` (300 s) e lo score è il tempo della striscia d'ingresso corrente, con soglia calibrata su validazione. La finestra temporale aggrega richieste dello stesso IP. La spiegazione completa è in `docs/relazione.md`.

**Enumerazione di path e template (componente di 03_hybrid).** Componente a finestra per IDOR, verb tampering e scanning: normalizza i segmenti numerici dei path con `{n}` e per ogni (finestra, IP) somma il massimo numero di path distinti sullo stesso template e il numero di template mai visti in training. Un solo allarme per finestra/IP; nessun uso di stato HTTP, IP o user-agent come feature; soglia calibrata su validazione.

**Tasso deviante e migliorie ispirate al laboratorio.** Il rate usa mediana e MAD causali delle ultime `RATE_HISTORY_WINDOWS` finestre attive espresse come modified z (`0.6745 * scarto / scala`), con soglia operativa calibrata su validazione (il `3.5` classico resta riferimento); la persistenza pre-registrata `RATE_PERSISTENCE_K=2`/`RATE_PERSISTENCE_M=3` usa il p-value empirico grezzo e ammette il punteggio del rate solo se almeno 2 delle ultime 3 finestre attive dell'IP sono anomale, altrimenti il suo punteggio è zero. Ogni componente di 03_hybrid ha una soglia empirica propria, con il budget di falsi incidenti/ora ripartito in parti uguali e verifica sull'unione; spiegazioni con componente dominante esplicito e sezione top 3 allarmi per punteggio; normalizzazioni e statistiche apprese solo dal training. Fonti: Chio e Freeman (2018), cap. 3; `ch03-lab` (`01_ids_heuristics.py`, `02_statistical_metrics.py`, `03_arima_forecasting.py`, `05_nn_forecast_anomaly.py`, `cpu_windows.py`).

**Challenge OWASP Juice Shop nella campagna.** `src/esperimento/attacchi/challenges.py` esegue 24 soluzioni server-side della guida ufficiale in quattro gruppi (`config`, `access`, `auth`, `injection`), integrati come episodi in testa ad `ATTACKS`; timeout da `CHALLENGE_TIMEOUT_SEC`. Solo richieste verso `nginx` interno, senza redirect. Nella run `challenge` le ripetizioni sono distribuite nella finestra utile.

**Esperimento finale 3×3 (D25–D29).** La matrice principale confronta tre rilevatori: **01_base** (scarso, una statistica), **02_char_distribution** (medio, payload per richiesta), **03_hybrid** (ottimo, payload + progressione + tasso + enumerazione, soglie per componente con budget ripartito e unione OR). Il banco di prova ha quattro famiglie (injection, accesso/IDOR, autenticazione, scanning/rate) × tre difficoltà:

| | Facile | Media | Difficile |
|---|---|---|---|
| Path | nuovo | noto | noto |
| Payload | evidente | evidente | pulito/encoded |
| Ritmo | burst | moderato | low-and-slow |
| IP | pool, storia benigna | pool, storia benigna | IP Locust, normale in parallelo |

Gli IP sono un pool unico `10.55.0.0/16` (D26): niente prefisso d'attacco nella valutazione, storia benigna per tutti, attribuzione per-richiesta via UA/registro (D27). Le run definitive sono D29: `train` 90m, `val` 180m, `test` 75m × 3, `challenge` 15m, 30 utenti. La metrica primaria è a incidenti (D28), non allarmi/ora. Il dataset viene congelato entro il 2026-12-22 alle 18:00; dopo si lavorano solo rilevatori, soglie e metriche.

### Fase 6: valutazione

**Obiettivo.** Tabelle generate dallo script, mai copiate a mano.

**Compiti.**

- T6.1 `src/esperimento/valutazione/` produce `results/tabella_valutazione.md` e `results/tabella_confronto.md` tramite `python3 -m src.comandi.valuta`.

- T6.2 La matrice di confronto per tipo di attacco usa la categoria OWASP del registro.

- T6.3 La tabella di confronto riporta, oltre a falsi allarmi e ritardo: spiegabilità (sì/no, con motivo), costo di calcolo in secondi, e le colonne `entro_budget` e `vincitore` (D22).

- T6.4 Raggruppamento in incidenti (D28): `INCIDENT_GAP_SEC` dai default in `src/esperimento/impostazioni.py`, incidente vero se contiene una richiesta d'attacco, metriche a livello di incidente (precision, falsi incidenti/ora, falsi allarmi per 1000 richieste normali, precision allarmi) e CI bootstrap appaiati sugli episodi con seed e resample da `src/esperimento/impostazioni.py`.

- T6.5 Matrice 3×3 rilevatore × difficoltà, tabella per famiglia e tabella challenge; curva recall–falsi incidenti/ora per tier. FA/ora resta una colonna secondaria di continuità con D22.

**Controllo.** Le tabelle sono rigenerate da zero, inclusa la matrice 3×3 e la tabella challenge. Nessun numero è scritto a mano.

### Fase 7: spiegazione degli allarmi

**Obiettivo.** Ogni allarme è leggibile da un analista.

**Compiti.**

- T7.1 `src/esperimento/spiegazione.py` produce, per ogni allarme: timestamp, IP, richiesta, feature che hanno contribuito, valore osservato contro il percentile del normale, una frase in italiano semplice.

- T7.2 Esempi salvati in `results/allarmi_esempi.md`, con almeno un allarme per tipo di attacco trovato e due falsi allarmi.

**Controllo.** Ogni allarme nel file di esempio ha tutti i campi. Un lettore esterno al progetto capisce il perché di ogni allarme.

### Fase 7b: esperimento di elusione (estensione facoltativa, in standby)

**Obiettivo.** Rispondere alla domanda «quanto è facile eludere il rilevatore?».

**Compiti.**

- T7b.1 `src/esperimento/elusione.py` rigioca il log di validazione (solo normale) e a ogni passo inietta un numero crescente di richieste d'attacco con URI lungo (`ELUSIONE_STEP_MULTIPLIER` per `ELUSIONE_DRIFT_STEPS` passi), senza nuove run Docker (D23).

- T7b.2 Confronto tra soglia basata sulla media e soglia basata sulla mediana sulla statistica di 01_base (lunghezza URI), ricalcolate su finestra scorrevole: la media si sposta, la mediana no.

- T7b.3 Risultato nella relazione, sezione dedicata.

Questa fase è un'estensione facoltativa: resta in standby finché il nucleo non è completo. Gli attacchi elusivi del punto «Estensioni» restano anch'essi in standby.

**Controllo.** Il risultato è riproducibile con seed fissato e, se l'estensione è inclusa, compare nella tabella di confronto.

### Fase 8: riproducibilità

**Obiettivo.** Clone pulito, build, run, stessi numeri.

**Compiti.**

- T8.1 `requirements.txt` con versioni fisse verificate per Python 3.13 (`numpy==2.5.3`, `pandas==3.0.6`, `psutil==7.2.2`, `scipy==1.18.1`, `requests==2.34.2`; `matplotlib==3.11.2` per le figure). Valutare il salvataggio del `pip freeze` completo per congelare anche le dipendenze transitive al momento della build.

- T8.2 Dockerfile di valutazione con immagine base fissata (versione e digest), utente `lab`, `tini`, `pandoc` e una distribuzione LaTeX con `xelatex`. `deploy/Dockerfile.attacker` resta usato solo nella fase offline di generazione del dataset (D7).

- T8.3 Seed fissati per `random` e `numpy`; ordinamento deterministico.

- T8.4 `scripts/04_rigenera.sh`:

  1. `scarica_dati.py`;

  2. addestramento dei tre rilevatori principali (01_base, 02_char_distribution, 03_hybrid);

  3. valutazione a incidenti e tabelle;

  4. figure (sweep opzionale con flag);

  5. spiegazione degli allarmi;

  6. `compila_relazione.py`;

  7. PDF con pandoc.

  Il valutatore **non** rigenera il traffico: nessun Docker Compose, Locust o attacker. Il costo è il fit/scoring sui log pubblicati (minuti, non ore).

- T8.5 `scripts/04_rigenera.sh` **Nota rete (Opzione B):** il container di valutazione richiede accesso in uscita verso GitHub al momento di `docker run` affinché `scarica_dati.py` possa scaricare i dataset dalla release e verificarne `dati.sha256`. Il download usa URL HTTPS diretti degli asset: il valutatore non deve installare `gh` né autenticarsi. Va documentato esplicitamente nel `README.md` e nella sezione 7 (Limiti noti).
- T8.6 **Verifica del determinismo:** eseguire `scripts/04_rigenera.sh` due volte (preferibilmente su due macchine diverse o due container puliti) sullo stesso dataset verificato da `dati.sha256`. Confrontare gli output in `results/`: tutte le metriche di rilevamento, ritardi e falsi incidenti devono coincidere esattamente (entro la tolleranza di arrotondamento dichiarata), **escludendo** i tempi di calcolo in secondi. Annotare l'esito in `docs/log_fasi.md`.

- T8.7 **Percorso del valutatore (D30):** la release contiene i log di `train`, `val`, `test` ×3 e `challenge`, i manifest `run_<run>.json`, `registro_attacchi_<run>.csv`, `registro_richieste_<run>.csv` e `dati.sha256`. `scarica_dati.py` scarica gli asset con URL HTTPS diretti (niente `gh`, niente autenticazione), verifica le impronte e li distribuisce in `data/` e `results/`. La release va provata su un clone pulito senza dati locali.

Dockerfile di riferimento (`deploy/Dockerfile.consegna`, D19):

```dockerfile

FROM --platform=linux/amd64 docker.io/library/python:3.13-slim@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d
# URL del repo di pubblicazione: fissato alla consegna
ENV REPO_URL=https://github.com/<org>/<repo-di-pubblicazione> \
    REPO_TAG=consegna
RUN apt-get update && apt-get install -y --no-install-recommends \
    git pandoc tini util-linux texlive-xetex texlive-lang-italian && rm -rf /var/lib/apt/lists/*
RUN useradd -m lab
WORKDIR /progetto
VOLUME ["/progetto/results"]
ENTRYPOINT ["tini", "--"]
# All'avvio: clona il tag consegna, installa le dipendenze e lancia la rigenerazione come utente lab
CMD ["bash", "-lc", "git clone --depth 1 --branch \"$REPO_TAG\" \"$REPO_URL\" /progetto && pip install --no-cache-dir -r /progetto/requirements.txt && chown -R lab:lab /progetto && exec su lab -s /bin/bash -c 'cd /progetto && bash scripts/04_rigenera.sh'"]

```

Il file `deploy/Dockerfile.consegna` è l'artefatto inviato al docente via email: da solo basta, senza contesto di build. Il docente lo salva come `Dockerfile`, esegue `docker build` e `docker run`; all'avvio il container scarica dal repo di pubblicazione il tag `DELIVERY_TAG` (la versione valutata), installa i requirements e avvia `scripts/04_rigenera.sh`. La rete serve in build (immagine base, `apt`) e all'avvio (clone, pip, dataset). Gli output vanno in `/progetto/results` (tabelle, figure e `relazione.pdf`), montato dall'host.

**Controllo.** In una directory vuota con il solo `deploy/Dockerfile.consegna` rinominato `Dockerfile`: `docker build --platform linux/amd64 -t progetto .`, poi `docker run --rm -v "$PWD/out:/progetto/results" --platform linux/amd64 progetto`. In `out/` compaiono tabelle, figure e `relazione.pdf`; i numeri coincidono con la relazione. La build è una sola, x64. Il comando ufficiale del corso (`docker build -t progetto .`) funziona comunque, perché il `FROM --platform=linux/amd64` fissa la piattaforma nel Dockerfile.

### Fase 9: relazione

**Obiettivo.** Relazione in Markdown, convertita in PDF con un comando, con tabelle e numeri inseriti automaticamente.

**Compiti.**

- T9.1 `docs/relazione.md` con marcatori del tipo `<!-- TABELLA: results/tabella_valutazione.md -->`.

- T9.2 `src/admin/compila_relazione.py` (CLI `python3 -m src.comandi.compila_relazione`) sostituisce i marcatori e scrive `results/relazione_compilata.md`.

- T9.3 Comando per il PDF:

  ```

  pandoc results/relazione_compilata.md -o results/relazione.pdf --pdf-engine=xelatex -V lang=it --toc --number-sections

  ```

- T9.4 Struttura: domanda di fondo; ambiente; traffico e attacchi; rilevatori; valutazione; spiegazione degli allarmi; limiti; riproducibilità; elusione solo se l'estensione facoltativa è inclusa. Appendici e riferimenti alla fine.

- T9.5 Conteggio parole: massimo 4.000, escluse appendici e riferimenti. Il comando `python3 -m src.comandi.conteggio` lo verifica e segnala se si supera.

**Controllo.** PDF generato dal comando. Nessun numero è scritto a mano. Il conteggio parole è sotto il limite.

---

## 6. Modalità di collaborazione tra agenti

- Un agente lavora su una fase alla volta, salvo indicazione diversa.

- Prima di iniziare una fase, l'agente legge questo file e `docs/log_fasi.md`.

- Al termine di una fase, l'agente aggiunge una riga in `docs/log_fasi.md` con: fase, data, esito del controllo, eventuali deviazioni.

- Una deviazione dal piano va annotata in `docs/domande_aperte.md` e non risolta in silenzio.

- Gli agenti non cambiano i file in `config/` senza annotarlo in `docs/log_fasi.md`.

- Gli agenti non scrivono a mano numeri nella relazione.

## 7. Limiti noti

- Il container di valutazione non genera traffico. Per questo il traffico e gli attacchi si generano fuori, con `docker compose`, e si pubblicano come rlease (D7).

- Il dataset è sintetico, costruito dal gruppo su un negozio di prova. I risultati valgono per questo ambiente e non per siti reali.

- Il rilevatore vede solo i log di Nginx. Con D14 (`$request_body` o modulo `njs`), il body delle richieste POST può essere registrato nei limiti confermati da T1.4 (A2); eventuali troncamenti per payload grandi o limiti di buffering vanno dichiarati nella relazione.

- ZAP è escluso dal nucleo (D13); la copertura dipende dagli strumenti nel container `attacker` (`Nikto`, `ffuf`, `sqlmap`) e dagli script Python di campagna.

- Su macOS arm il container gira in emulazione x64. Le run di Locust e dei tool di attacco durano più a lungo. I tempi del README valgono per Linux x86_64 (`20` CPU, ~30.6 GiB RAM); la campagna finale gira su macOS arm con `8` CPU e `12 GiB` e 30 utenti, da verificare nella run `dev`. Se la durata delle run diventa un problema, la decisione va presa dal gruppo, non cambiando piattaforma.

- **Metrica a incidenti (D28).** FA/ora dipende dalla granularità (richiesta vs finestra) e dal volume di traffico; per questo la metrica primaria è il recall a un budget di falsi incidenti/ora. Il gap di 5 minuti è una scelta: va testato a 60/300/600 s e dichiarato. Un falso allarme appena prima di un attacco può fondersi in un incidente vero; per questo si riportano anche le metriche a livello di allarme.

- **Potenza statistica.** Con 3 test run da 75 minuti e ~40 episodi per tier, il margine di 15 punti è al limite della potenza statistica. Le CI bootstrap appaiate sugli episodi sono obbligatorie; un margine più fine richiederebbe più run, non più soglie.

- **Realismo del banco di prova.** Il pool IP unico e la storia benigna tolgono l'artefatto «IP cattivo», ma gli attacchi restano sintetici e scriptati; i risultati non si generalizzano a un SOC reale. La campagna è generata una volta e congelata: il valutatore non rigenera il traffico.

- **Release e dimensione.** La release con train/val/test×3/challenge pesa ~100–150 MB. Se GitHub la rifiuta, i log vanno compressi e `dati.sha256` aggiornato; `scarica_dati.py` deve gestire i file compressi.

- **Scelta sul test.** Il vincitore è scelto sul test (D22/D28), dichiarato nei limiti. Il test è generato dopo il congelamento del design, ma resta una sola campagna: il margine va letto con le CI, non come una stima precisa.

- Juice Shop è volutamente vulnerabile. Non esporlo mai fuori dalla rete del progetto.

- Il container di consegna richiede rete in uscita: in build per immagine base e `apt`, all'avvio per `git clone`, `pip` e download del dataset dalla release. Va scritto nel `README.md`.
