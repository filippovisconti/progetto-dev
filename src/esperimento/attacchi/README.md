# Come funziona la campagna di attacco

La campagna di attacco gira nel container unico **`attacker`** (immagine
`cyberai-attacker:local`, costruita da `deploy/Dockerfile.attacker`) e genera
traffico malevolo verso **solo `TARGET_URL`** (`http://nginx:8080`) sulla rete
interna `lab_net`. Juice Shop vive su una rete backend separata (`shop_net`) e non
è raggiungibile direttamente dai container Locust/attacker; ogni richiesta
attraversa Nginx. Lo stesso container include `requests`, `ffuf`, `gobuster`,
`Nikto` e `sqlmap`; le versioni e gli SHA-256 sono pinnati in
`config/config.env`.

Il codice è in `src/esperimento/attacchi/`, copiato nel container in
`/opt/campagna/` insieme agli script `scripts/attacco/*.sh`. I registri prodotti
(episodi e singole richieste) sono letti **solo** dalla valutazione: i rilevatori
non usano né `User-Agent` né i registri (D27).

---

## 1. File e responsabilità

- `campagna.py` — entrypoint del container (`CMD python /opt/campagna/campagna.py`);
  delega a `campagna_lib/piano.py::main()`.
- `challenges.py` — API pubblica `GROUPS` e CLI
  `challenges.py <url> <ip> <gruppo> [challenge]`; delega a `challenges_lib/`.
- `varianti.py` — generazione deterministica degli episodi (matrice, challenge,
  generalizzazione); usa `varianti_lib/`.
- `wordlist.txt` — wordlist versionata per lo scanning difficile della matrice
  (`WORDLIST_PATH=/opt/campagna/wordlist.txt`, 67 voci).
- `wordlist_generale.txt` — wordlist della generalizzazione (1000 voci, estratto
  deterministico di SecLists `Discovery/Web-Content/common.txt`, licenza MIT;
  impronte SHA-256 annotate in `config/config.esperimento.env`).

### `campagna_lib/`

- `piano.py` — piano deterministico, ciclo degli episodi, pianificazione delle
  fasi (`_complete_schedule`), loop `main()` e `_run_complete()`.
- `impostazioni.py` — lettura e validazione della configurazione, categorie OWASP,
  UTC/timestamp, `ConfigurazioneCampagna`, risoluzione dei pattern.
- `episodi.py` — esecuzione HTTP degli episodi, storia benigna
  (`_benign_history`), UA e categoria dell'episodio, sink del registro richieste.
- `strumenti.py` — wrapper degli strumenti CLI, budget temporali, stima del costo
  di un episodio (`_required_for_episode`), riduzione dev (`_dev_subset`).
- `intercettore.py` — proxy HTTP locale (`Intercettore`) che normalizza
  `User-Agent`/`X-Forwarded-For`, registra le richieste e inoltra solo verso
  l'origin di `TARGET_URL`.
- `identita.py` — caricamento del pool IP attivo di Locust e assegnazione
  deterministica degli IP agli episodi.
- `registri.py` — formato e scrittura dei CSV `registro_attacchi_<run>.csv` e
  `registro_richieste_<run>.csv`.

### `varianti_lib/`

- `modello.py` — dataclass `Episodio`.
- `dati.py` — famiglie, difficoltà, path/payload noti di default.
- `matrice.py` — costruzione degli episodi della matrice per famiglia e
  difficoltà (`_matrix_episode`).
- `variazioni.py` — coppie `(path, payload)` deterministiche per ogni richiesta
  degli episodi HTTP.
- `generatori.py` — helper deterministici per RNG, path noti, payload di login e
  reset password.
- `generalizzazione.py` — episodi `gobuster` della run di conferma.

### `challenges_lib/`

- `gruppi.py` — i 4 gruppi (6 challenge ciascuno) e le funzioni associate.
- `config.py`, `access.py`, `auth.py`, `injection.py` — implementazione delle 24
  challenge server-side.
- `runner.py` — CLI, ripetizioni `CHALLENGE_REPEATS`, gestione errori.
- `trasporto.py` — sessioni HTTP, solo origine interna, `X-Forwarded-For` + UA,
  captcha, account deterministici, log richieste temporaneo.

### Script di orchestrazione e wrapper

- `scripts/02_attacchi.sh` — lancia la campagna per una run, calcola la deadline
  dal manifest e copia i registri in `data/`.
- `scripts/attacco/ffuf.sh`, `gobuster.sh`, `nikto.sh`, `sqlmap.sh` — wrapper dei
  tool; verificano che il bersaglio sia `TARGET_URL` o un suo sottopercorso,
  propagano `ATTACK_USER_AGENT` e l'IP di attacco.

---

## 2. Orchestrazione, configurazione e deadline

### Avvio

`scripts/01_genera_traffico.sh test` esegue Locust e, dopo
`ATTACK_START_DELAY_<profilo>` secondi da `start_run_utc`, lancia in parallelo
`scripts/02_attacchi.sh test`. Solo la run `test` ha una campagna: `resolve_run`
in `scripts/lib.sh` imposta `ATTACK_MODE=completa` per `RUNS_TEST` e vuoto per le
altre run; `02_attacchi.sh` rifiuta le run senza modalità.

`02_attacchi.sh`:

1. valida run e profilo, legge `SEED_ATTACK_<RUN_UPPER>` (in config
   `SEED_ATTACK_TEST=515`; resta `SEED_ATTACK=404` come default per esecuzioni
   manuali);
2. legge il manifest `results/run_<run>.json` e calcola
   `ATTACK_DEADLINE_UTC = planned_end_utc - ATTACK_END_MARGIN_<profilo>` con
   `manifest_traffico scadenza` (`ATTACK_END_MARGIN_PROD=120`,
   `ATTACK_END_MARGIN_DEV=10`);
3. esegue un container one-off `attacker` con:
   `RUN_NAME`, `RUN_PROFILE`, `RUN_SEED`, `SEED_ATTACK`, `ATTACK_MODE`,
   `ATTACK_DEADLINE_UTC` e `IP_POOL_PATH=/work/results/ip_pool_<run>.json`
   (volume `locust_results` montato in sola lettura su `/work/results`);
4. anche se la campagna fallisce copia da `/work/out/` in `data/` i due registri
   (`ATTACK_LOG_PATTERN=registro_attacchi_<run>.csv`,
   `REQUEST_LOG_PATTERN=registro_richieste_<run>.csv`), poi rimuove il container.

L'entrypoint dell'immagine è `tini -- python /opt/campagna/campagna.py`. I wrapper
`.sh` sono in `/opt/campagna/`; la directory del package contiene anche
`wordlist.txt`.

### Configurazione

`campagna_lib/impostazioni.py::carica_configurazione()` legge e valida:

| variabile | valore in config | significato |
| --- | --- | --- |
| `RUN_NAME` | — | run richiesta |
| `ATTACK_MODE` | da script | `matrice`, `challenge`, `generalizzazione`, `completa` |
| `RUN_PROFILE` | `prod` | profilo, validato in `prod`/`dev` |
| `SEED_ATTACK` | `404` (test: `515` via `SEED_ATTACK_TEST`) | seed della campagna |
| `ATTACK_DEADLINE_UTC` | da manifest | fine massima della campagna (UTC con `Z`) |
| `TARGET_URL` | `http://nginx:8080` | unico bersaglio ammesso |
| `ATTACK_HISTORY_REQUESTS` | `5` | richieste della storia benigna prima dell'episodio |
| `ATTACK_MIN_PAUSE_SEC` / `ATTACK_MAX_PAUSE_SEC` | `0.5` / `1.5` | pausa tra richieste di difficoltà media |
| `ATTACK_SLOW_MIN_PAUSE_SEC` / `ATTACK_SLOW_MAX_PAUSE_SEC` | `1` / `3` | pausa low-and-slow degli episodi difficili |
| `ATTACK_EASY_REQUESTS` / `ATTACK_MEDIA_REQUESTS` / `ATTACK_SLOW_REQUESTS` | `60` / `60` / `60` | richieste per episodio HTTP |
| `EPISODI_PER_CELLA` | `3` | episodi per cella famiglia×difficoltà |
| `ATTACK_REALISTIC_PATHS` | 8 path | path noti per storia benigna e facili/medi |
| `CHALLENGE_TIMEOUT_SEC` | `10` | timeout per richiesta HTTP/challenge (e budget `ffuf`/`challenges.py`) |
| `CHALLENGE_REPEATS` | `5` | ripetizioni di ogni challenge |
| `GOBUSTER_WORDLIST_PATH` | `/opt/campagna/wordlist_generale.txt` | wordlist gobuster |
| `WORDLIST_PATH` | `/opt/campagna/wordlist.txt` | wordlist ffuf e scanning difficile |
| `GENERALIZZAZIONE_EPISODI` | `72` | episodi gobuster della run di conferma |
| `SQLMAP_MAX_DURATION_SEC` / `NIKTO_MAX_DURATION_SEC` / `GOBUSTER_MAX_DURATION_SEC` | `20` / `60` / `60` | tetti wall-clock degli strumenti |
| `NIKTO_PAUSE_SEC` | `1` | pausa tra richieste Nikto |
| `FASI_CAMPAGNA` | `4` | fasi della modalità `completa` |
| `ATTACK_START_DELAY_PROD`/`_DEV` | `300` / `30` | usati da `01_genera_traffico.sh` |
| `ATTACK_END_MARGIN_PROD`/`_DEV` | `120` / `10` | usati da `02_attacchi.sh` per la deadline |
| `IP_POOL_CIDR` | `10.55.0.0/16` | pool IP unico condiviso con Locust |
| `IP_POOL_PATH` | `/work/results/...` | pool attivo di Locust |

`ATTACK_OUT_DIR` (default `/work/out`) decide dove la campagna scrive i registri.
`LOCUST_WAIT_MIN_SEC`/`LOCUST_WAIT_MAX_SEC` vengono letti anche dalla campagna
per le pause della storia benigna.

### Determinismo e tempo

La campagna non usa mai l'orologio per le scelte casuali:

- il seed del singolo episodio per le pause è
  `random.Random(f"{SEED_ATTACK}:pause:{id_episodio}")` (usato dalla storia benigna
  e dalle pause HTTP);
- le varianti delle richieste usano
  `random.Random(f"{seed}:richieste:{famiglia}:{difficolta}:{occurence}")`;
- gli IP sono mescolati con `f"{seed}:own-ip"` e `f"{seed}:shared-ip"`;
- gli ordini di challenge/generalizzazione e le schedulazioni usano seed dedicati
  (`f"{seed}:challenge-order"`, `f"{seed}:generalizzazione-order"`,
  `f"{seed}:challenge-schedule"`, `f"{seed}:completa-fase:{fase}"`).

I timestamp nei registri sono UTC ISO 8601 con suffisso `Z` e precisione al
secondo (`_stamp`). Ogni ciclo della matrice ha un namespace di seed e ID
episodio distinti (`-c<cycle>`), quindi non riusa mai lo stesso episodio nella
stessa run.

### Categorie OWASP Top 10:2025

`impostazioni.py` mappa famiglia/chiave → categoria nel dizionario `CATEGORY`
(edizione `2025`) secondo il razionale del protocollo:

- **A05:2025 Injection** — `sqlmap`, `xss`, `probe`, `sqli_union`,
  `command_injection`, `injection`: l'attacco manipola un parametro per cambiare
  il significato della query/interprete;
- **A01:2025 Broken Access Control** — `idor`, `broken_access`, `path_traversal`,
  `accesso-idor`: l'attaccante accede a risorse o azioni di altri utenti;
- **A02:2025 Security Misconfiguration** — `ffuf`, `nikto`, `info_disclosure`,
  `scanning-rate`: enumerazione di superficie esposta, file di configurazione,
  directory o errori informativi;
- **A07:2025 Authentication Failures** — `auth_failure`, `autenticazione`:
  credenziali deboli/predefinite, reset password o token forgiato.

Per le challenge il gruppo determina la famiglia (`CHALLENGE_CATEGORY`):
`config → info_disclosure` (A02), `access → broken_access` (A01),
`auth → auth_failure` (A07), `injection → sqli_union` (A05). La categoria viene
calcolata da `episodi._category_for()` e scritta nel registro attacchi.

---

## 3. Modello di un episodio

`varianti_lib/modello.py::Episodio` è un dataclass frozen con:

| campo | significato |
| --- | --- |
| `id_episodio` | identificatore univoco (compare nell'UA e nel registro) |
| `famiglia` | `injection`, `accesso-idor`, `autenticazione`, `scanning-rate` (o gruppo challenge) |
| `difficolta` | `facile`, `media`, `difficile`, `challenge` |
| `tipo_attacco` | etichetta specifica (es. `idor-carrello-facile`) |
| `strumento` | `requests`, `ffuf`, `nikto`, `sqlmap`, `gobuster`, `challenges` |
| `runner` | `http`, wrapper `.sh` oppure `challenges.py` |
| `path`, `method`, `payload` | bersaglio relativo a `TARGET_URL` e richiesta HTTP |
| `richieste` | numero di richieste dell'episodio HTTP |
| `slow` | true per low-and-slow (difficoltà difficile) |
| `known_path` | path noto (`true`) o nuovo (`false`) |
| `encoded` | payload codificato (`true`) o in chiaro (`false`) |
| `history` | esegue prima la storia benigna |
| `shared_ip` | condivide un IP attivo di Locust invece di usarne uno proprio |
| `challenge_group`, `challenge_slug` | per le challenge |
| `variazioni` | coppie `(path, payload)` per le singole richieste HTTP |

Il `runner` decide il percorso di esecuzione: `http` usa `requests`; `.sh` passa
dal wrapper e dall'intercettore; `challenges.py` lancia le challenge.

---

## 4. Generazione degli episodi

### Matrice (`ATTACK_MODE=matrice`)

`varianti.episodi_matriz()` genera:

**4 famiglie × 3 difficoltà × `EPISODI_PER_CELLA` (3) = 36 episodi per ciclo.**

Le leve D25 sono applicate da `varianti_lib/matrice.py::_matrix_episode()`:

| leva | facile | media | difficile |
| --- | --- | --- | --- |
| path | noto | noto | nuovo (wordlist per scanning) |
| payload | in chiaro (`encoded=False`) | codificato (`encoded=True`) | codificato |
| ritmo | burst (nessuna pausa) | pausa `ATTACK_MIN/MAX_PAUSE_SEC` | low-and-slow (pausa `ATTACK_SLOW_MIN/MAX_PAUSE_SEC`) |
| storia benigna | sì (`history=True`) | sì | no (`history=False`) |
| IP | proprio dal pool (non Locust) | proprio | condiviso con un IP Locust attivo (`shared_ip=True`) |
| richieste | `ATTACK_EASY_REQUESTS` | `ATTACK_MEDIA_REQUESTS` | `ATTACK_SLOW_REQUESTS` |

ID episodio: `"<run>-<famiglia>-<difficolta>-<occ:02d>"`, con suffisso `-c<cycle>`
dai cicli successivi al primo. I path "noti" vengono scelti da
`ATTACK_REALISTIC_PATHS` con `_pick_path` (verifica di contenere la needle della
famiglia, altrimenti fallback in `varianti_lib/dati.py`); i path nuovi dello
scanning vengono letti da `WORDLIST_PATH` (o `wordlist.txt` del package in
fallback) con prefisso `/`.

Dettaglio per famiglia:

- **injection**
  - facile: `GET /rest/products/search?q=<payload SQLi>&id=<nonce>`,
    `tipo=injection-facile`;
  - media: `sqlmap.sh` sul path di ricerca, `tipo=sql-injection-params-media`,
    `strumento=sqlmap`;
  - difficile: `POST /api/Feedbacks` con commento XSS/SQLi codificato e rating
    1–5, `tipo=sqli-xss-feedback-difficile`.
- **accesso-idor**
  - facile: `GET /rest/basket/<nonce>`, `tipo=idor-carrello-facile`;
  - media: `DELETE /api/BasketItems/<nonce>`, `tipo=verb-tampering-media`;
  - difficile: `GET /rest/basket/<nonce>` lento con nonce crescente per richiesta
    (`_request_for_index`), `tipo=idor-carrello-difficile`.
- **autenticazione**
  - facile: `POST /rest/user/login` con credenziali errate variate,
    `tipo=credential-failure-facile`;
  - media: `POST /rest/user/login` con payload variato,
    `tipo=auth-failure-media`;
  - difficile: `POST /rest/user/reset-password` con email/risposta/new dal
    catalogo `_RESET_*`, `tipo=auth-reset-difficile`.
- **scanning-rate**
  - facile: `ffuf.sh` sul path di ricerca con `?q=FUZZ&probe=<nonce>`,
    `tipo=scanning-ffuf-facile`;
  - media: `nikto.sh` sul path di ricerca, `tipo=scanning-nikto-media`;
  - difficile: `GET` su percorsi nuovi dalla wordlist, con `?probe=<nonce>`
    variato per richiesta da `_scanning_variazioni`, `tipo=scanning-rate-difficile`,
    low-and-slow.

Per gli episodi HTTP `varianti_lib/variazioni.py::_variazioni()` genera una coppia
`(path, payload)` distinta per ogni richiesta; per `sqlmap`/`nikto`/`ffuf` la
sequenza è delegata allo strumento. Le variazioni preservano la natura malevola
ma cambiano forma, per non ripetere identica la stessa richiesta.

### Challenge Juice Shop (`ATTACK_MODE=challenge`)

`varianti.episodi_challenge()` genera le **24 challenge** server-side, una sola
volta, da `challenges_lib/gruppi.py::GROUPS` (4 gruppi × 6), ordinate con
`random.Random(f"{seed}:challenge-order").shuffle`. Ogni episodio ha:
`id_episodio="challenge-<gruppo>-<slug>"`,
`tipo_attacco="juice-challenges-<gruppo>-<slug>"`,
`strumento="challenges"`, `runner="challenges.py"`, `path="/"`, `richieste=1`,
`shared_ip=True` (appendice hard fuori matrice: condivide gli IP attivi di Locust),
`history=False`, `difficolta="challenge"`.

Le challenge:

| gruppo (categoria) | slug | azione |
| --- | --- | --- |
| `config` (A02) | `confidential-document` | `GET /ftp/acquisitions.md` |
| | `metrics` | `GET /metrics` |
| | `unhandled-error` | `GET /rest/qwertz` |
| | `developer-backup` | `GET /ftp/package.json.bak%2500.md` |
| | `language-file` | `GET /i18n/tlh_AA.json` |
| | `access-log` | `GET /support/logs/`, trova `access.log` e lo scarica |
| `access` (A01) | `product-link` | `PUT /api/Products/9` con descrizione HTML |
| | `feedback-another-user` | `POST /api/Feedbacks` con `UserId=1` e captcha |
| | `all-orders` | `GET /rest/track-order/` con injection `|| true ||` |
| | `view-basket` | due account freschi: token A legge il carrello di B |
| | `put-product-other-basket` | HPP con due `BasketId` nel JSON |
| | `redirect-bypass` | `GET /redirect?to=...` senza seguire il redirect |
| `auth` (A07) | `admin-default-credentials` | login `admin@juice-sh.op` / `admin123` |
| | `mc-safesearch-credentials` | login con password del video |
| | `amy-credentials` | login con password padding `K1f...` |
| | `reset-jim-password` | security question + reset password di Jim |
| | `reset-bender-password` | security question + reset password di Bender |
| | `forge-unsigned-jwt` | JWT `alg:none` con email altrui su `/rest/user/whoami` |
| `injection` (A05) | `sqli-users-union` | UNION SELECT sulla ricerca prodotti (tabella `Users`) |
| | `sqli-schema-union` | UNION SELECT su `sqlite_master` |
| | `sqli-admin-login` | login con email `admin@juice-sh.op'--` |
| | `persisted-xss-client-bypass` | `POST /api/Users` con email `<iframe ...>` |
| | `persisted-xss-server-bypass` | `POST /api/Feedbacks` con commento XSS + captcha |
| | `update-reviews-nosql` | `PATCH /rest/products/reviews` con `$ne` |

`challenges_lib/runner.py` esegue tutte le challenge del gruppo (o solo lo slug
se passato), ripetendole `CHALLENGE_REPEATS` volte; ogni challenge usa solo
l'origine di `TARGET_URL`, `allow_redirects=False`, `X-Forwarded-For` con l'IP
dell'episodio, `User-Agent` da `ATTACK_USER_AGENT` (se impostato) e timeout
`CHALLENGE_TIMEOUT_SEC`. Il trasporto apre una sessione per i passi multi-step e
registra ogni richiesta in un log temporaneo
(`CHALLENGE_REQUEST_LOG_FILE`) che `strumenti.py::_collect_tool_requests()`
unisce al registro richieste. Gli account usati dalle challenge (`_fresh_user`)
sono deterministici per IP (`challenger-<suffix>-<ip>@example.com`, password
`Challenge-Passw0rd!`), così ripetizioni e run successive riusano gli stessi
account (201 alla prima, 400/409 poi).

### Generalizzazione (`ATTACK_MODE=generalizzazione`)

`varianti.episodi_generalizzazione()` genera `GENERALIZZAZIONE_EPISODI` (72)
episodi `gobuster`, con ID `"<run>-gobuster-<index:02d>"`, famiglia
`scanning-rate` (A02), difficoltà `media`, `tipo_attacco="scanning-gobuster"`,
`strumento="gobuster"`, `runner="gobuster.sh"`, `path="/"`, `shared_ip=False`
(IP proprio), `history=True`, wordlist `GOBUSTER_WORDLIST_PATH`. L'ordine è mescolato
con `random.Random(f"{seed}:generalizzazione-order")`. Serve a misurare i
rilevatori su richieste `gobuster` con una wordlist diversa da quella della
matrice (1000 voci contro 67).

---

## 5. Modalità, pianificazione e fasi

### `matrice`

`piano.main()` costruisce gli episodi, calcola il costo massimo per episodio con
`_required_for_episode()` (storia benigna + pause + budget dello strumento) e
verifica che la finestra disponibile basti:

- se il piano completo entra, ripete **cicli pieni** fino alla deadline, con
  nuovi ID e nuovo seed per ogni ciclo (`repeat_cycles`), controllando prima di
  ogni episodio `_assert_episode_fits()` (se non entra, la campagna si ferma
  pulita senza avviarlo);
- se la finestra non basta e il profilo è **dev**, sceglie un sottoinsieme
  esplicito `_dev_subset`: ordina per difficoltà (facile → media → difficile →
  challenge), poi per costo, e prende quanti più episodi entrano; stampa
  `DEVIZIONE dev`; in dev non ripete i cicli;
- se il profilo è **prod** e la finestra non basta, solleva `RuntimeError`.

### `challenge` e `generalizzazione`

Gli episodi vengono distribuiti nella finestra con `_challenge_schedule()`:
riserva il costo massimo di un episodio, usa l'88% del tempo utile
(`span = usable * 0.88`), divide la finestra in slot uguali e per ogni episodio
sceglie un offset casuale deterministico in `[0, 0.55 * slot]`; prima di ogni
episodio `_wait_until()` dorme fino al target. Anche qui se un episodio non entra
nella finestra residua si ferma.

### `completa` (run finale `test`)

`_complete_schedule()` divide la finestra in `FASI_CAMPAGNA` (4) fasi
consecutive:

1. partiziona i 72 episodi `gobuster` e le 24 challenge in 4 blocchi contigui
   (`_partition_episodes`) e alterna i due elenchi per fase
   (`_interleave_episodes`);
2. in ogni fase aggiunge **cicli pieni** della matrice (`_matrice_episodi` con
   ciclo incrementale) finché il costo del ciclo entra nello span della fase; se
   non entra, resta alla fase successiva senza troncamenti parziali;
3. alterna episodi matrice e blocco fisso (gobuster + challenge) e assegna a
   ciascun episodio un target temporale con offset deterministico
   (`f"{seed}:completa-fase:{fase}"`, offset in `[0, 0.55 * slot]`);
4. `_run_complete()` esegue le fasi in ordine, assegna gli IP una volta a tutti
   gli episodi, scrive il registro attacchi flushando ogni episodio e
   riscrive il registro richieste a fine di ogni fase (checkpoint).

In tutte le modalità la campagna si ferma prima di `ATTACK_DEADLINE_UTC`; la
finestra è già `planned_end_utc - ATTACK_END_MARGIN_<profilo>`, quindi ogni riga
del registro cade dentro la finestra del test.

---

## 6. Esecuzione di un episodio

`piano._run_episode()`:

1. calcola il tempo residuo alla deadline e crea il RNG delle pause;
2. se `episode.history` è vero, esegue prima `_benign_history()`: `N` richieste
   `GET` (N = `ATTACK_HISTORY_REQUESTS`) su path scelti a caso da
   `ATTACK_REALISTIC_PATHS` (o default), con lo stesso IP dell'episodio, **senza
   UA d'attacco** e con pause tra `LOCUST_WAIT_MIN_SEC` e `LOCUST_WAIT_MAX_SEC`;
   queste richieste simulano storia normale dello stesso IP e **non** entrano nel
   registro richieste;
3. registra `start = utc_now()`, costruisce `url = TARGET_URL + episode.path`,
   `user_agent = "cyberai-attack/<run>/<id_episodio>"` (`_episode_ua`), calcola il
   timeout (`_timeout_arg`: per HTTP il tempo residuo; per strumenti
   `min(remaining, budget)` con minimo 0.1 s) e chiama `execute()`;
4. restituisce `(start, end, url, user_agent)`; `piano` scrive la riga del
   registro attacchi.

### Episodi HTTP (`episodi._http_episode`)

- `count = max(1, episode.richieste)`;
- per ogni indice `i` sceglie `(path, payload)` da `episode.variazioni` (o usa
  path/payload dell'episodio, con l'incremento del numero per `accesso-idor` slow);
- invia con `_send_http()`: `X-Forwarded-For` = IP episodio, `User-Agent` =
  UA episodio, `allow_redirects=False`, timeout `min(remaining, CHALLENGE_TIMEOUT_SEC)`;
  `GET`/`POST`/`PUT`/`DELETE` con body JSON quando serve; errori di rete loggati
  su stderr senza interrompere la campagna;
- aggiunge ogni richiesta al sink del registro richieste (`_request_sink_add`:
  timestamp UTC, IP, metodo, path+query, UA);
- pausa tra richieste: se `episode.slow` usa `ATTACK_SLOW_MIN/MAX_PAUSE_SEC`, se
  difficoltà `media` usa `ATTACK_MIN/MAX_PAUSE_SEC`, se `facile`/burst nessuna
  attesa.

### Strumenti CLI e intercettore

`strumenti._wrapper()` invia lo strumento o la challenge con l'ambiente ereditato
+ `ATTACK_USER_AGENT`; per i runner `.sh`:

1. avvia `Intercettore(TARGET_URL, ip, user_agent, request_sink, timeout)`, un
   proxy su `127.0.0.1` che conosce solo l'origin di `TARGET_URL`;
2. passa allo script `TARGET_URL=<proxy_url>` e come argomento il path completo
   `<proxy_url><path>`; lo script verifica che il bersaglio sia il suo `TARGET_URL`
   o un sottopercorso;
3. il proxy:
   - accetta solo path relativi al proxy (`_validated_path`), rifiuta con 403
     path `//`, con CR/LF o URL assoluti con host diverso;
   - rimuove gli header hop-by-hop e sovrascrive `Host`, `User-Agent` e
     `X-Forwarded-For` con quelli dell'episodio;
   - inoltra verso l'origin reale di `TARGET_URL`, registra la richiesta nel sink
     e restituisce la risposta allo strumento;
4. `subprocess.run(..., timeout=timeout)`: timeout o exit code non zero vengono
   stampati su stderr ma non interrompono la campagna.

Dettagli degli script:

- `ffuf.sh`: `ffuf -u <target> -w WORDLIST_PATH -noninteractive -s`, header
  `User-Agent` (da `ATTACK_USER_AGENT`) e `X-Forwarded-For`;
- `gobuster.sh`: `gobuster dir -u <target> -w <wordlist> -q --no-progress -b 200,404`,
  `-a <UA>`, `-H "X-Forwarded-For: ..."`. Il `-b 200,404` evita che il controllo
  wildcard di gobuster si abbatta sulla SPA di Juice Shop (che risponde 200 ai
  path inesistenti) e lascia inviare tutte le richieste;
- `nikto.sh`: `nikto -h <target> -Plugins "@@DEFAULT;-httpoptions"` con
  `-useragent`, `-Add-header "X-Forwarded-For: ..."` e `timeout
  NIKTO_MAX_DURATION_SEC` più `-Pause NIKTO_PAUSE_SEC`; `httpoptions` è escluso
  perché i suoi probe TRACE/PROPFIND non applicherebbero l'header;
- `sqlmap.sh`: `sqlmap -u <target> --batch --flush-session --ignore-redirects`
  con `-A <UA>`, `--headers="X-Forwarded-For: ..."`, eventuale `--data`, e
  `timeout SQLMAP_MAX_DURATION_SEC`.

Ogni richiesta che attraversa proxy e challenge viene registrata nel registro
richieste; i comandi dei tool non producono righe sintetiche di fallback.

---

## 7. IP e User-Agent

- **User-Agent:** ogni episodio usa `cyberai-attack/<run>/<id_episodio>`
  (`_episode_ua`), propagato dalle richieste Python (`_send_http`), dalle challenge
  (`trasporto._request` via `ATTACK_USER_AGENT`), dagli script `.sh` (header/flag
  dedicati) e dal proxy dell'intercettore. La storia benigna precedente usa
  invece lo UA di default (nessun UA d'attacco). Così ogni richiesta d'attacco è
  attribuibile per-richiesta (D27) anche quando l'IP è condiviso.
- **IP:** `identita.py` carica il pool attivo di Locust da
  `IP_POOL_PATH` (`/work/results/ip_pool_<run>.json`), valida ogni IP dentro
  `IP_POOL_CIDR` e lo ordina. `_assign_ips()`:
  - per episodi con `shared_ip=True` (matrice difficoltà `difficile`, challenge)
    sceglie a rotazione da una copia mescolata degli IP Locust attivi
    (`f"{seed}:shared-ip"`); se non ce ne sono, errore;
  - per gli altri (facili/medi/generalizzazione) sceglie a rotazione tra gli host
    del CIDR **esclusi** gli IP Locust attivi, mescolati con
    `f"{seed}:own-ip"`.
  
  In questo modo facili/medi hanno un IP con storia benigna generata dalla
  campagna, i difficili e le challenge condividono un IP che ha anche traffico
  normale di Locust in parallelo (D26). Non esiste un prefisso IP separato per gli
  attaccanti: il pool è unico e l'IP resta solo chiave di raggruppamento.

---

## 8. Registri e output prodotti

Tutto viene scritto in `ATTACK_OUT_DIR` (default `/work/out`, volume
`attacker_out`); `02_attacchi.sh` copia i due CSV in `data/`.

### `registro_attacchi_<run>.csv`

Colonne esatte (`registri.py::CSV_COLUMNS`), una riga per episodio:

`id_episodio, inizio_utc, fine_utc, ip_attaccante, strumento, tipo_attacco, categoria_owasp, bersaglio, famiglia, difficolta, user_agent`

- `inizio_utc` e `fine_utc` sono gli istanti UTC (ISO 8601 con `Z`, precisione al
  secondo) presi immediatamente prima e dopo l'episodio;
- `ip_attaccante` è l'IP del pool assegnato all'episodio;
- `bersaglio` è l'URL completo (`TARGET_URL + path` dell'episodio);
- `categoria_owasp` è quella derivata da `_category_for()`;
- `user_agent` è `cyberai-attack/<run>/<id_episodio>`;
- il file viene scritto con intestazione e `flush()` dopo ogni riga, e chiuso
  correttamente anche su errore.

### `registro_richieste_<run>.csv`

Colonne esatte (`registri.py::REQUEST_COLUMNS`), una riga per richiesta
d'attacco (HTTP, proxy degli strumenti, challenge):

`timestamp_utc, ip, metodo, path, user_agent`

Il `path` contiene path+query; le richieste della storia benigna sono escluse.
In modalità `completa` il registro viene riscritto a ogni checkpoint di fase; in
tutte le modalità viene scritto al termine. Se un errore uccide la campagna, il
contenuto accumulato fino all'ultimo checkpoint è comunque scritto da
`_write_request_log()` al termine del blocco `with`.

### Altri dati

- `ip_pool_<run>.json` è un **input** prodotto da Locust, non dalla campagna;
- nessun file di stato persistente oltre ai registri: i log temporanei delle
  challenge (`/tmp/richieste-challenge-*.csv`) vengono rimossi dopo la raccolta;
- i messaggi di avanzamento/errore di strumenti e fasi vanno su stderr.

---

## 9. Bersaglio e isolamento

- Il bersaglio arriva da `TARGET_URL` (`http://nginx:8080`) e ogni richiesta
  Python di episodi e challenge usa `base_url`/`origin` derivati da lì;
- i wrapper `.sh` verificano che il target passato sia `TARGET_URL` o un
  sottopercorso (`"$base"|"$base"/*`), altrimenti escono con errore;
- l'intercettore accetta solo percorsi relativi all'origin configurato e rifiuta
  URL assoluti con host diverso, `//` iniziali e CR/LF;
- le challenge estraggono solo `scheme://netloc` dall'URL ricevuto
  (`trasporto._origin`) e non seguono redirect (`allow_redirects=False`);
- tutto avviene sulla rete `lab_net` (`internal: true`); `juice-shop` sta sulla
  rete backend `shop_net`, raggiungibile solo da Nginx. Non esistono chiamate a
  indirizzi esterni: gli URL esterni eventualmente presenti nei payload (es.
  `redirect-bypass`) sono solo dati/parametri, mai il bersaglio della richiesta.

---

## 10. Invarianti e controlli utili

- **Seed:** tutte le scelte casuali derivano da `SEED_ATTACK` (per la run `test`
  è `SEED_ATTACK_TEST=515`); due run con lo stesso seed e la stessa finestra
  producono lo stesso piano e le stesse varianti.
- **Deadline:** la finestra utile è
  `[start_run_utc + ATTACK_START_DELAY_<profilo>, planned_end_utc - ATTACK_END_MARGIN_<profilo>]`;
  nessun episodio viene avviato se il suo costo stimato non entra nel tempo
  residuo.
- **Riproducibilità degli output:** il registro attacchi elenca una riga per
  episodio; il registro richieste elenca una riga per ogni richiesta d'attacco
  (proxy, HTTP, challenge) con timestamp UTC e `User-Agent` dell'episodio.
- **Nessun accesso ai registri dai rilevatori:** i CSV sono consumati solo in
  `src/esperimento/valutazione/`.
