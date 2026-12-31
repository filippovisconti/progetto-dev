# Come funziona il traffico normale

Il traffico normale verso OWASP Juice Shop è generato da **Locust** con tre profili
utente pesati. Tutto quello che segue vive in `src/esperimento/traffico/` ed è
caricato nel container `locust` tramite `locustfile.py`; l'orchestrazione della
finestra di run resta in `scripts/01_genera_traffico.sh`.

Ogni utente virtuale riceve un **IP simulato fisso per tutta la run del processo
utente** dal pool unico `IP_POOL_CIDR` e lo invia via `X-Forwarded-For`: Nginx
promuove quell'header a `$remote_addr`, quindi il log non contiene l'IP della rete
Docker ma un IP del pool. Lo stesso pool è condiviso con la campagna di attacco
(D26); l'IP serve solo come chiave di raggruppamento e non è mai una feature dei
rilevatori.

---

## 1. File e responsabilità

- `locustfile.py` — entrypoint caricato da Locust con `-f /mnt/locust/locustfile.py`.
  Aggiunge la propria directory a `sys.path` e riesporta i tre profili e `BaseUser`.
- `traffico_normale/impostazioni.py` — legge e valida le variabili d'ambiente
  (caricate nel container da `config/config.env` e `config/config.esperimento.env`),
  definisce seed, pesi, pool IP, pause, user-agent, tempo di fine warmup e le
  costanti interne validate di sessioni, onde di carico, eterogeneità e raffiche.
- `traffico_normale/identita.py` — assegna in modo deterministico indice utente e IP
  utente dal pool e scrive atomicamente il pool attivo della run.
- `traffico_normale/catalogo.py` — termini di ricerca, path statici, pagine
  navigabili, commenti benigni e helper `search_path` / `pick_product_id`.
- `traffico_normale/utenti/base.py` — `BaseUser`: host, IP, RNG, sessioni esplicite,
  onde di carico, attese, login, refresh di sessione, richieste interne, raffiche
  correlate e rumore condiviso.
- `traffico_normale/utenti/navigatore.py` — `NavigatorUser`.
- `traffico_normale/utenti/acquirente.py` — `BuyerUser`.
- `traffico_normale/utenti/distratto.py` — `DistractedUser`.

`locustfile.py` non contiene logica: importa solo da `traffico_normale.utenti`
(`BaseUser`, `BuyerUser`, `DistractedUser`, `NavigatorUser`).

---

## 2. Configurazione, seed e warmup

Tutti i valori condivisi vengono da `config/config.esperimento.env` (e
`config/config.env` per `TARGET_URL`, `IP_POOL_CIDR`, i pattern dei file). I
default interni al generatore, non configurabili da config, stanno nelle costanti
validate di `traffico_normale/impostazioni.py`.

### Seed per run (D29)

`impostazioni.py` richiede `RUN_NAME` in `train`, `cal`, `test` e sceglie il seed
corrispondente:

| run | variabile | valore in config |
| --- | --- | --- |
| `train` | `SEED_TRAIN` | 101 |
| `cal` | `SEED_CAL` | 202 |
| `test` | `SEED_TEST` | 707 |

Il seed viene passato anche a `random.seed(SEED)` per le scelte interne di Locust.
Ogni utente ha poi il proprio RNG deterministico, derivato da `(SEED, indice)`.

### Profilo, durata e utenti

- `RUN_PROFILE` in `prod` o `dev`; `WARMUP_SECONDS` viene letto da
  `WARMUP_DURATION_<PROFILE>` con `parse_timespan` di Locust:
  `WARMUP_DURATION_PROD=60s`, `WARMUP_DURATION_DEV=10s`.
- `WARMUP_END_MONOTONIC = time.monotonic() + WARMUP_SECONDS` fissa la fine del
  warmup all'interno del processo Locust.
- `LOCUST_USERS_PROD=30`, `LOCUST_USERS_DEV=5`; le durate
  (`RUN_DURATION_TRAIN=4h`, `RUN_DURATION_CAL=180m`, `RUN_DURATION_TEST=8h`,
  `RUN_DURATION_DEV=5m`) sono lette dallo script di orchestrazione.
- `TARGET_URL` da `config/config.env` (`http://nginx:8080`); `--host` passato a
  Locust lo sovrascrive, altrimenti si usa quello.

Le pause tra richieste arrivano da `LOCUST_WAIT_MIN_SEC=1.0` e
`LOCUST_WAIT_MAX_SEC=4.0`; l'intervallo di refresh della sessione da
`LOCUST_SESSION_REFRESH_MIN_SEC=30` e `LOCUST_SESSION_REFRESH_MAX_SEC=120`.

### Costanti interne del generatore

In `impostazioni.py`:

- `PACE_MIN = 0.6`, `PACE_MAX = 1.8`: fattore di ritmo scelto per utente.
- `IDLE_PROB = 0.08`, `IDLE_MIN_SEC = 6.0`, `IDLE_MAX_SEC = 20.0`,
  `IDLE_SIGMA = 0.40`: probabilità e intervallo delle pause lunghe.
- `BURST_PROB = 0.12`, `BURST_MIN_SEC = 0.15`, `BURST_MAX_SEC = 0.50`:
  probabilità e intervallo breve dei burst.
- `WAIT_SIGMA = 0.55`: sigma della lognormale usata per le attese ordinarie.
- `SESSION_GAP_SEC` (default 300, oppure `PROGRESSIONE_SESSION_GAP_SEC` se
  presente nell'ambiente e intero > 0; allineato al default di
  `src/esperimento/impostazioni.py`), `SESSION_ACTIVE_MIN_SEC = 480`,
  `SESSION_ACTIVE_MAX_SEC = 1200`, `SESSION_PAUSE_MIN_SEC = 360`,
  `SESSION_PAUSE_MAX_SEC = 900`: ciclo di sessione (attiva 8–20 min, pausa
  6–15 min sempre oltre la soglia di progressione).
- `SESSION_PACE_MIN = 0.85`, `SESSION_PACE_MAX = 1.15`: variazione leggera del
  ritmo per sessione; `LOAD_BALANCE_FACTOR` (~0,78) compensa il duty cycle delle
  pause e la stima delle richieste extra delle raffiche
  (`duty_cycle * (1 + REQUEST_BURST_PROB * ((min+max)/2 - 1))`) per mantenere
  circa invariato il carico medio; è una stima per eccesso perché le raffiche
  scattano solo sui GET passati da `_page_get`.
- `USER_SPEED_SIGMA = 0.22`, `USER_SPEED_MIN = 0.70`, `USER_SPEED_MAX = 1.50`:
  eterogeneità stabile per utente (utenti più lenti/veloci, media ~1).
- `LOAD_WAVE_PRIMARY_PERIOD_SEC = 420`, `LOAD_WAVE_PRIMARY_AMP = 0.15`,
  `LOAD_WAVE_SECONDARY_PERIOD_SEC = 1380`, `LOAD_WAVE_SECONDARY_AMP = 0.10`:
  onde di carico dolci (7 e 23 minuti, fattore sempre positivo).
- `REQUEST_BURST_PROB = 0.18`, `REQUEST_BURST_MIN_REQUESTS = 2`,
  `REQUEST_BURST_MAX_REQUESTS = 4`, `REQUEST_BURST_GAP_MIN_SEC = 0.05`,
  `REQUEST_BURST_GAP_MAX_SEC = 0.25`: raffiche di caricamento pagina/API.
- `MAX_DERIVED_SEARCH_TERMS = 6`: tetto ai termini derivati dal catalogo reale.
- `NOISE_WEIGHT = 1`: peso della task di rumore condivisa in `BaseUser`.
- `WEIGHT_NAVIGATORE = 5`, `WEIGHT_ACQUIRENTE = 3`,
  `WEIGHT_DISTRATTO = 2`: pesi relativi dei tre profili Locust.
- `USER_AGENTS`: otto stringhe User-Agent di browser realistici; mai il prefisso
  `cyberai-attack/` riservato agli episodi d'attacco (D27).

---

## 3. Pool IP e identità dell'utente

`impostazioni.py` valida `IP_POOL_CIDR` come rete IPv4 (in config
`10.55.0.0/16`, circa 65k indirizzi), costruisce la lista degli host e la mescola
con `random.Random(SEED).shuffle(IP_POOL)`.

In `identita.py`, `allocate_user_slot()`:

1. protegge con un lock l'assegnazione, perché `on_start` gira in greenlet
   distinti e l'ordine di spawn è deterministico;
2. assegna `slot = _NEXT_USER_SLOT` e incrementa il contatore;
3. sceglie `ip = IP_POOL[slot % len(IP_POOL)]` e lo aggiunge all'insieme attivo;
4. riscrive atomicamente `/results/ip_pool_<run>.json` (`os.replace` da un `.tmp`)
   con il formato stabile:
   `{"run", "seed", "pool_cidr", "ips": [IP ordinati]}`.

Il file finisce nel volume `locust_results` e viene letto in sola lettura dalla
campagna di attacco (`/work/results/ip_pool_<run>.json`) per gli episodi che
condividono un IP Locust. Il file viene aggiornato prima che l'utente invii la
prima richiesta.

In `BaseUser.on_start()` ogni utente fissa i propri dati deterministici:

- `index` e `ip` da `allocate_user_slot()`;
- `rng = random.Random(f"{SEED}:{index}")`, indipendente dall'interleaving dei
  greenlet;
- `pace = rng.uniform(PACE_MIN, PACE_MAX)` e `speed` da una lognormale
  deterministico centrata su ~1 e clippata in `[USER_SPEED_MIN, USER_SPEED_MAX]`;
- `user_agent = USER_AGENTS[(SEED + index) % len(USER_AGENTS)]`, scritto
  nell'header `User-Agent`;
- header `X-Forwarded-For = self.ip`, che resta fisso per tutta la run del
  processo utente, attraverso tutte le sessioni di navigazione;
- credenziali deterministiche per utente e run:
  `locust.<run>.<seed>.<index>@example.com` e `Locust-<seed>-<index>!`, così non
  ci sono collisioni tra run o utenti;
- `_refresh_rng = random.Random(f"{SEED}:{index}:refresh")`, `_session_rng =
  random.Random(f"{SEED}:{index}:session")` e `_burst_rng =
  random.Random(f"{SEED}:{index}:burst")`: stream separati per refresh, cicli di
  sessione e raffiche, così il RNG condiviso con attese e scelte resta stabile;
- `_start_session()` programma durata attiva, pausa lunga e ritmo della prima
  sessione e azzera lo stato di flusso (`_current_product_id`).

---

## 4. Ciclo di vita di un utente e richieste comuni

### Registrazione e login

`on_start()` esegue sempre:

1. se `time.monotonic() < WARMUP_END_MONOTONIC`, chiama `_register()`;
2. chiama `_login()`; se fallisce, logga un warning, chiama `_register()` e
   riprova `_login()` (fallback per account mancante, riavvio o utente creato
   dopo il warmup);
3. programma il primo refresh con `_schedule_session_refresh()` e apre la prima
   sessione di navigazione con `_start_session()`.

`_register()` invia `POST /api/Users` con email, `password` e `passwordRepeat`.
Con 200/201 segna successo; con 409 o con 400 caratterizzato dal messaggio
"unique" (`_is_duplicate_email`) considera l'account già esistente un successo;
altrimenti segna fallimento.

`_login()` invia `POST /rest/user/login`; se la risposta è 200 estrae
`authentication.token` e `authentication.bid` e imposta l'header
`Authorization: Bearer <token>`. Token, `basket_id` e header vengono aggiornati
anche durante i refresh.

`_maybe_refresh_session()` viene chiamata da `_send()` prima di ogni richiesta
tranne `_AUTH_PATHS = {"/api/Users", "/rest/user/login"}` (per non ricorrere
durante il login stesso). Se è scaduto l'orario del prossimo refresh, riprogramma
prima dell'intervallo successivo con `_refresh_rng.uniform(MIN, MAX)` e rifà il
login; un errore viene loggato come warning e non blocca il traffico.

Ai fini del dataset, `dataset.py::load_events` legge il manifest della run e
scarta tutti gli eventi con timestamp anteriore a
`start_run_utc + WARMUP_DURATION_<profilo>`: le richieste di registrazione fatte
nel warmup (e gli eventuali login iniziali dentro la finestra di warmup) non
entrano nel dataset, mentre gli account creati restano nel database di Juice Shop
e le loro richieste successive (login, refresh, navigazione) sono traffico
normale a tutti gli effetti. Le email includono `RUN_NAME` e `SEED`, quindi run
diverse non riusano gli stessi account.

### Sessioni esplicite e flussi coerenti

`BaseUser` modella sessioni di navigazione separate da pause lunghe: in
`on_start()` `_start_session()` estrae dal `_session_rng` ritmo (`SESSION_PACE_*`),
durata attiva (`SESSION_ACTIVE_*`) e pausa (`SESSION_PAUSE_*`) della prima
sessione, e azzera lo stato di flusso. Quando `time.monotonic()` supera la fine
della sessione attiva, `wait_time()` restituisce direttamente la pausa pianificata
(360–900 s, sempre oltre `SESSION_GAP_SEC`): Locust dorme nella greenlet senza
generare richieste né bloccare il processo.

Alla prima richiesta utile dopo la pausa, `_send()` chiama
`_resume_session_after_pause()`: chiude la pausa, apre una nuova sessione con
nuovi ritmo/durata/pausa e invia un ingresso realistico con
`_send_session_entry()` (home `/`, lista `/api/Products` o ricerca catalogo).
Token, header `Authorization` e stato del carrello restano coerenti; eventuali
refresh di login scattano normalmente. Lo stato di flusso `_current_product_id`
riparte pulito a ogni sessione.

I profili mantengono sequenze coerenti:

- `NavigatorUser`: casa/lista/categorie e ricerca azzerano il contesto prodotto;
  `view_product` imposta `_current_product_id`; `view_product_reviews` se manca
  il dettaglio lo esegue prima sullo stesso prodotto e poi invalida il contesto;
  `product_detail_then_home` chiude dettaglio → home.
- `BuyerUser`: `view_products`/`search_products` azzerano il contesto;
  `view_product` lo imposta; `add_to_cart` preferisce il prodotto appena
  visionato se disponibile e non già nel carrello; `view_basket`, modifica e
  rimozione operano solo sugli item presenti; `checkout` parte solo con articoli
  nel carrello.

### Funnel unico delle richieste

Ogni richiesta passa da `BaseUser._send(method, path, name=None, **kwargs)`:

- se la sessione è in pausa e la pausa è finita, riapre la sessione e invia
  l'ingresso prima della richiesta vera (protetto da `_resuming_session`);
- accetta solo path interni che iniziano con `/` e non con `//`, altrimenti
  solleva `ValueError`;
- per i path non di autenticazione chiama `_maybe_refresh_session()`;
- se la coppia metodo+path coincide con l'ultima richiesta (`_last_request`),
  interpone un `GET` su una pagina pubblica diversa da `_pivot_path()` (scelta da
  `BROWSABLE_PAGES`, fallback `/`), evitando di rispedire subito lo stesso
  metodo+URI;
- delega a `self.client.<metodo>` passando eventualmente il `name` per le
  statistiche Locust.

`BaseUser._page_get()` è il wrapper per pagine/API normali: invia la richiesta
primaria e, con probabilità `REQUEST_BURST_PROB`, una raffica correlata di 2–4
richieste totali. Le risorse di seguito sono una lista fissa per tipo di path
(es. prodotto → recensioni dello stesso prodotto, home → `/api/Products`, ricerca
→ asset statici) e distanziate da una pausa breve `_brief_pause()` via
`gevent.sleep` (0,05–0,25 s); `_in_burst` evita raffiche annidate.

`BaseUser` carica pigramente la lista prodotti con `_ensure_products()`
(`GET /api/Products`, una volta per utente), ne ricava gli id e fino a
`MAX_DERIVED_SEARCH_TERMS=6` termini di ricerca dai nomi reali (lowercase,
ordinati e filtrati dai termini base). `_pick_product_id()` evita di ripetere
l'id appena usato; `_search()` combina `SEARCH_TERMS` con i termini derivati e
costruisce `/rest/products/search?q=<termine>&_=<nonce>` con
`catalogo.search_path`: il parametro `_` è un cache-buster che varia la query a
ogni richiesta.

### Tempi di attesa, onde di carico e raffiche

Onde di carico: `load_wave_factor(now)` è una funzione deterministica del tempo
dal caricamento del modulo (`WAVE_ORIGIN_MONOTONIC`), con fase derivata dal seed,
due sinusoidi dolci (periodi 420 s e 1380 s, ampiezze 0,15 e 0,10) e fattore
sempre positivo con media ~1. Un fattore più alto indica più carico, quindi
attese più corte.

`BaseUser.wait_time()`:

- se la sessione attiva è finita e non c'è già una pausa in corso, imposta e
  restituisce `_session_pause_planned` (pausa lunga > 300 s);
- altrimenti calcola `scale = self.pace * self._session_pace * self.speed *
  LOAD_BALANCE_FACTOR / load_wave_factor(now)`. `LOAD_BALANCE_FACTOR` (~0,78)
  combina il duty cycle delle sessioni (`durata attiva / ciclo`) con il
  moltiplicatore stimato delle raffiche
  (`1 + REQUEST_BURST_PROB * ((min+max)/2 - 1)`): moltiplicando l'attesa si
  compensano sia le pause sia le richieste extra, restando una stima per eccesso
  perché le raffiche scattano solo sui GET passati da `_page_get`; `speed` è
  l'eterogeneità stabile dell'utente e `_session_pace` il ritmo della sessione;
- con `roll < IDLE_PROB` (0,08) usa una lognormale clippata in `[6,0; 20,0]` s con
  `IDLE_SIGMA=0.40`;
- con `roll < IDLE_PROB + BURST_PROB` (0,20) usa `rng.uniform` in `[0,15; 0,50]`
  s (burst breve di attesa);
- altrimenti una lognormale clippata in `[LOCUST_WAIT_MIN_SEC;
  LOCUST_WAIT_MAX_SEC]` con `WAIT_SIGMA=0.55` (in config 1–4 s).

Tutti i rami vengono moltiplicati per `scale`.

La lognormale di `_clipped_lognormal` è centrata sulla media geometrica tra
minimo e massimo (`mu = 0.5 * (ln(low) + ln(high))`) e viene tagliata
nell'intervallo. Il risultato è un ritmo irregolare ma riproducibile per utente.

### Rumore condiviso

`BaseUser` espone `@task(NOISE_WEIGHT)` `noise` (peso 1), ereditata da tutti i
profili. `_noise_request()` sceglie con probabilità 0,45 un vero 404 su
`/api/Products/nonexistent?probe=<nonce>` (Juice Shop risponde 200 a path Angular
inventati, quindi serve un id prodotto inesistente), altrimenti una ricerca con
termine gibberish e nonce. Gli esiti 4xx voluti vengono marcati come successo da
`_settle_expected_4xx` (per il rumore: qualunque 4xx); i 5xx restano fallimenti.

---

## 5. I tre profili

In Locust il `weight` di classe decide la quota di utenti virtuali; i pesi delle
`@task` decidono la scelta della prossima azione dentro lo stesso utente.

### `NavigatorUser` (peso 5)

Utente che sfoglia il catalogo con sessione autenticata (`utenti/navigatore.py`):

- `view_home` (peso 2): `GET /`, azzera il contesto prodotto
- `list_products` (peso 3): `GET /api/Products`, azzera il contesto prodotto
- `search_products` (peso 4): ricerca catalogo variata, azzera il contesto
  prodotto
- `view_product` (peso 4): `GET /api/Products/:id` con id scelto dal catalogo;
  imposta `_current_product_id`
- `view_product_reviews` (peso 2): `GET /rest/products/:id/reviews`; se serve
  esegue prima il dettaglio dello stesso prodotto e poi azzera il contesto
- `view_tags` (peso 1): `GET /rest/tags`
- `browse_categories` (peso 2): `GET /rest/tags` → breve pausa → `GET /api/Products`
- `product_detail_then_home` (peso 2): dettaglio prodotto → breve pausa → `GET /`
- `view_static_asset` (peso 2): una delle `STATIC_PATHS`
- `submit_feedback` (peso 1): `POST /api/Feedbacks` con commento benigno di
  `FEEDBACK_COMMENTS` più nonce, rating 3–5 e campi captcha da `GET /rest/captcha/`
  (`_captcha_fields` tollera captcha non disponibile marcando la risposta come
  successo e saltando il feedback)

### `BuyerUser` (peso 3)

Utente autenticato che simula ricerca, carrello e checkout
(`utenti/acquirente.py`):

- `view_products` (peso 3): `GET /api/Products`, azzera il contesto prodotto
- `search_products` (peso 3): ricerca catalogo, azzera il contesto prodotto
- `view_product` (peso 3): `GET /api/Products/:id` con id scelto dal catalogo;
  imposta `_current_product_id`
- `view_basket` (peso 2): `GET /rest/basket/:id` con il `bid` del login
- `add_to_cart` (peso 4): `POST /api/BasketItems`; preferisce il prodotto appena
  visionato se disponibile, altrimenti ne sceglie uno tra quelli con quantità
  ≥ 1 e `limitPerUser` compatibile con 1 pezzo (`GET /api/Quantitys` via
  `_load_in_stock`), evita i ProductId già nel carrello e invia `quantity: 1`.
  Un 400 "out of stock" (stock esaurito da un altro acquirente tra il controllo
  e l'aggiunta) è considerato esito normale e
  invalida la cache
- `update_basket_item` (peso 2): `PUT /api/BasketItems/:id` con `quantity` 1 o 2;
  200 e 400 sono accettati come successo
- `remove_basket_item` (peso 2): `DELETE /api/BasketItems/:id`; 200 e 404 sono
  accettati e rimuovono l'item dalle mappe locali
- `checkout` (peso 2): `POST /rest/basket/:id/checkout` solo se il carrello ha
  prodotti; con 200 svuota le mappe e invalida la cache dello stock

### `DistractedUser` (peso 2)

Utente che genera 404 reali, ricerche sbagliate e URL ripetuti
(`utenti/distratto.py`), con la lista locale `visited`:

- `missing_product` (peso 3): `GET /api/Products/nonexistent?probe=<nonce>`
- `empty_search` (peso 3): una sola volta per utente `GET /rest/products/search?q=`,
  poi ripiega su `gibberish_search`; il 404 non si applica qui
- `gibberish_search` (peso 2): ricerca con termini di `GIBBERISH_TERMS` variati
- `back_forward` (peso 3): ripete un URL già visitato (evita l'ultimo se può),
  simulando avanti/indietro del browser
- `open_page` (peso 2): una pagina di `BROWSABLE_PAGES`

Per questo profilo `_settle_expected_4xx(..., only_404=True)` tratta come successo
solo i 404 voluti; gli altri 4xx e i 5xx fanno fallire la richiesta.

### Catalogo (`catalogo.py`)

- `SEARCH_TERMS`: 39 termini di prodotti Juice Shop;
- `GIBBERISH_TERMS`: 25 termini plausibili ma sbagliati;
- `STATIC_PATHS = ("/favicon.ico", "/robots.txt", "/assets/i18n/en.json")`;
- `BROWSABLE_PAGES = ("/", "/api/Products", "/rest/tags", *STATIC_PATHS)`;
- `NOT_FOUND_PATH = "/api/Products/nonexistent"`;
- `FEEDBACK_COMMENTS`: 6 commenti benigni;
- termini aggiuntivi (fino a `MAX_DERIVED_SEARCH_TERMS`) derivati a runtime dai
  nomi dei prodotti restituiti da `/api/Products`.

---

## 6. Come si svolge una run normale

Lo script host `scripts/01_genera_traffico.sh <train|cal|test>`:

1. valida run e profilo (`resolve_profile`, `resolve_run` da `scripts/lib.sh`);
   se `RUN_PROFILE=dev` usa `RUN_DURATION_DEV`, altrimenti
   `RUN_DURATION_<RUN_GROUP>`; calcola la durata in secondi con
   `manifest_traffico durata`; legge seed (`SEED_<RUN_UPPER>`) e utenti
   (`LOCUST_USERS_<PROFILE>`);
2. avvia `juice-shop` e `nginx` con Compose e attende la readiness di
   `TARGET_URL` (`attendi_nginx`);
3. tronca il log di accesso Nginx (`ACCESS_LOG`), prepara i permessi del volume
   `/results` per l'utente non root `locust`, crea la directory `results/` e il
   manifest `results/run_<run>.json` con `run`, `profile`, `seed`, `users`,
   `start_run_utc`, `planned_end_utc`;
4. lancia il container Locust `--profile traffic` con:
   `-f /mnt/locust/locustfile.py`, `--host <TARGET_URL>`, `--headless`,
   `--users <USERS>`, `--spawn-rate 2` (costante locale dello script),
   `--run-time` (in `TEST` durata massima più un'ora di tolleranza, chiusa con
   `SIGINT` dallo script alla fine della run o della campagna; negli altri casi
   `<RUN_DURATION>`), `--csv /results/<run>`. Le variabili
   `RUN_NAME` e `RUN_PROFILE` vengono passate esplicitamente al container;
5. se il gruppo della run è `TEST`, attende `ATTACK_START_DELAY_<profilo>`
   secondi da `start_run_utc`
   tramite `manifest_traffico attendi`, poi lancia in parallelo
   `scripts/02_attacchi.sh <run>` e termina entrambi i processi se uno dei due
   fallisce;
6. alla fine (anche in cleanup) chiama `manifest_traffico finalizza`: aggiunge
   `end_run_utc` al manifest e copia il log di accesso di Nginx in
   `data/<run>_nginx.log`.

Durante la run il container Locust scrive:

- `ip_pool_<run>.json` nel volume `locust_results` (`/results`): pool attivo
  della run usato dalla campagna;
- i CSV standard di Locust con prefisso `/results/<run>` (statistiche, history,
  failures, exceptions).

Il manifest `results/run_<run>.json` è il punto di riferimento per:
`dataset.py::load_events` (cutoff del warmup e percorso del log),
`scripts/02_attacchi.sh` (deadline = `planned_end_utc - ATTACK_END_MARGIN_<profilo>`
e attesa di `ATTACK_START_DELAY_<profilo>`).

---

## 7. Parametri principali

Da `config/config.esperimento.env` (letti da `impostazioni.py` o dallo script):

| variabile | valore in config | uso |
| --- | --- | --- |
| `RUN_PROFILE` | `prod` | sceglie durata warmup, utenti e suffissi di delay/margine |
| `RUN_DURATION_TRAIN` / `RUN_DURATION_CAL` / `RUN_DURATION_TEST` | `4h` / `180m` / `8h` | durata run |
| `RUN_DURATION_DEV` | `5m` | durata run di prova |
| `WARMUP_DURATION_PROD` / `WARMUP_DURATION_DEV` | `60s` / `10s` | durata warmup |
| `SEED_TRAIN` / `SEED_CAL` / `SEED_TEST` | `101` / `202` / `707` | seed della run |
| `LOCUST_USERS_PROD` / `LOCUST_USERS_DEV` | `30` / `5` | utenti virtuali |
| `LOCUST_WAIT_MIN_SEC` / `LOCUST_WAIT_MAX_SEC` | `1.0` / `4.0` | pausa base tra richieste |
| `LOCUST_SESSION_REFRESH_MIN_SEC` / `LOCUST_SESSION_REFRESH_MAX_SEC` | `30` / `120` | intervallo refresh login/sessione |
| `ATTACK_START_DELAY_PROD` / `ATTACK_START_DELAY_DEV` | `300` / `30` | ritardo campagna da `start_run_utc` |
| `ATTACK_END_MARGIN_PROD` / `ATTACK_END_MARGIN_DEV` | `120` / `10` | margine di fine per la deadline campagna |

Da `config/config.env`: `TARGET_URL=http://nginx:8080`, `IP_POOL_CIDR=10.55.0.0/16`,
`IP_POOL_FILE_PATTERN=ip_pool_<run>.json`, `MANIFEST_FILE_PATTERN=run_<run>.json`,
`LOG_FILE_PATTERN=<run>_nginx.log`, `NGINX_ACCESS_LOG`, `RESULTS_DIR=results`,
`DATA_DIR=data`, i pattern dei file di run e `RUNS_*`.

---

## 8. Invarianti da tenere presenti

- **Bersaglio unico:** `TARGET_URL` (`http://nginx:8080`) sulla rete interna;
  nessun path esterno viene mai accettato da `_send`.
- **IP:** un IP del pool per utente, fisso per tutta la run del processo utente e
  inviato in `X-Forwarded-For`; il pool attivo è condiviso con gli episodi
  difficili e con le challenge della campagna.
- **Riproducibilità:** seed per run, RNG per utente derivati da `(SEED, index)`,
  stream separati per refresh, sessioni e raffiche; onde di carico deterministiche
  con fase dal seed e tempo dal caricamento del modulo; l'ordine di assegnazione
  degli IP è deterministico finché non si supera la capienza del pool.
- **Warmup:** i timestamp precedenti a `start_run_utc + WARMUP_DURATION_<profilo>`
  sono esclusi da `dataset.py`; le registrazioni degli account avvengono dentro
  quella finestra (con fallback post-warmup se il login iniziale fallisce).
- **Separazione dati:** il traffico normale non usa il registro attacchi né
  differenzia il proprio comportamento in base ai rilevatori.
