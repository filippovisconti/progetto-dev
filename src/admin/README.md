# `src.admin` — utilità dell'host e strumenti di supporto

Contiene l'implementazione di comandi che girano **sull'host** (fuori dai
container di traffico/attacco): compilazione della relazione, conteggio parole,
formattazione condivisa, download del dataset, sweep dei parametri e strumenti
di verifica dell'infrastruttura. Gli entrypoint rivolti all'utente sono in
`src/comandi/`; questo package resta importabile e testabile.

Implementazioni richiamate da `src.comandi`:

- `src/admin/scarica_dati.py` → `python3 -m src.comandi.scarica_dati`
- `src/admin/conteggio.py` → `python3 -m src.comandi.conteggio`
- `src/admin/sweep_parametri.py` → `python3 -m src.comandi.sweep_parametri`
- `src/admin/compila_relazione.py` → `python3 -m src.comandi.compila_relazione`

---

## `compila_relazione.py`

Compila `docs/relazione.md` sostituendo i marcatori che richiamano frammenti
prodotti dalla pipeline (tabelle, criteri, figura) e scrive
`results/relazione_compilata.md`.

- Riconosce due marcatori:
  - `<!-- TABELLA: <percorso> -->` — inserisce il contenuto del file;
  - `<!-- TABELLA_ORIZZONTALE: <percorso> -->` — inserisce lo stesso contenuto
    avvolto in un ambiente LaTeX `landscape` (con `\begingroup`,
    `\scriptsize`, `\setlength{\tabcolsep}{4pt}`, ecc.).
- Il percorso dentro il marcatore è relativo alla radice del repository
  (`ROOT`). I file referenziati sono l'unica fonte dei numeri: lo script non
  genera valori numerici.
- `_contenuto_tabella` segnala con errore esplicito un file mancante.
- `compila(sorgente, destinazione, root)` sostituisce tutti i marcatori,
  scrive con newline LF e restituisce quanti marcatori ha sostituito; `main()`
  stampa il riepilogo.
- Input: `docs/relazione.md` + file in `results/`; output:
  `results/relazione_compilata.md`.

Uso tipico: dopo `valuta` / `elusione` / `sweep_parametri`, prima di
`conteggio` e della conversione PDF in `scripts/04_rigenera.sh`.

```bash
python3 -m src.comandi.compila_relazione
```

---

## `conteggio.py`

Controlla il limite di parole della relazione compilata.

- Legge `results/relazione_compilata.md` (oppure il percorso passato come primo
  argomento: `python3 -m src.comandi.conteggio <file>`).
- Rimuove i commenti HTML (`<!-- ... -->`) e taglia tutto ciò che segue il primo
  titolo di sezione `Appendice`/`Appendici` o `Riferimenti`.
- Conta le parole con `wc -w`; stampa `parole/limite` dove il limite è
  `MAX_REPORT_WORDS` da `config/config.env` (default `4000` in
  `src/esperimento/impostazioni.py`).
- Se il limite è superato stampa `ERRORE: ...` su stderr e restituisce exit
  code 1; altrimenti 0.

---

## `formattazione.py`

Formattazione condivisa di tutti i valori mostrati in tabelle, criteri ed
esempi (`valutazione/tabelle.py`, `spiegazione.py`, CLI `spiega`). I formatter
cambiano solo la resa per il lettore, non i numeri.

- `formatta_metrica(valore)`: metriche, tassi, punteggi e soglie a 2 decimali
  (`METRIC_DECIMAL_PLACES = 2`); `None` → `—`, booleani → `sì`/`no`.
- `formatta_probabilita(valore)`: p-value, probabilità e parametri di smoothing a
  4 decimali (`PROBABILITY_DECIMAL_PLACES = 4`), con `«<0.0001»` per i valori
  sotto `PROBABILITY_DISPLAY_FLOOR = 10^-4` (compreso lo zero esatto di un
  bootstrap finito, che non significa probabilità nulla).
- Le costanti di formattazione stanno qui: un'unica definizione per tutto il
  progetto.

---

## `scarica_dati.py`

Scarica da una release GitHub gli asset del dataset, ne verifica le impronte
SHA-256 e li distribuisce in `data/` e `results/`. Non richiede `gh` né
autenticazione: usa URL HTTPS diretti
`https://github.com/<GITHUB_REPO>/releases/download/<RELEASE_TAG>/<file>`.

- Input di configurazione (letto da `config/config.env` con un parser locale):
  `GITHUB_REPO`, `RELEASE_TAG`, `CHECKSUM_FILE` (`dati.sha256`), `DATA_DIR`,
  `RESULTS_DIR`, `RUNS_TRAIN`, `RUNS_CAL`, `RUNS_TEST`, `LOG_FILE_PATTERN`,
  `MANIFEST_FILE_PATTERN` e, per la sola run `test`, `ATTACK_LOG_PATTERN` e
  `REQUEST_LOG_PATTERN`.
- `distribuzione_attesa(config)` costruisce l'insieme atteso dei nomi in
  `data/` e `results/` a partire dai pattern `<run>`; i registri attacchi e
  richieste esistono solo per la run di test.
- `leggi_impronte(checksum_path)` legge righe `<sha256>  <nome-file>` e solleva
  `ValueError` su righe malformate o file vuoto.
- `verifica_impronte(checksum_path, directory)` verifica ogni impronta contro i
  file presenti (utile anche senza rete): `FileNotFoundError` se un file manca,
  `ValueError` se un byte è cambiato.
- `scarica_asset(url, dest, apri=None)` scarica un asset; `apri` è iniettabile
  nei test offline. `scarica_release` scarica gli asset in ordine ordinato.
- `main()`: verifica che `dati.sha256` esista, che `GITHUB_REPO` non sia il
  segnaposto, scarica in una directory temporanea, verifica le impronte e copia
  i file solo se il nome è previsto dai pattern; stampa
  `OK    dataset verificato e distribuito in ...`.

---

## `sweep_parametri.py`

Sweep di **un parametro alla volta** su `train`/`cal`/`test` fissi, per mostrare
come variano le metriche al variare di una soglia o di un iperparametro.

- Coppie modulo/parametro in `COPPIE_SWEEP`:
  - `rilevatore_01_base` → `BASE_MAD_K` (griglia `SWEEP_BASE_MAD_K`);
  - `rilevatore_02_char_distribution` →
    `CHAR_DISTRIBUTION_SMOOTHING_ALPHA` (griglia
    `SWEEP_CHAR_DISTRIBUTION_SMOOTHING_ALPHA`).
- `parse_griglia(raw)` divide una griglia CSV di `config/config.env` in valori
  testo senza riconvertirli.
- `main()` carica una sola volta `train`, `cal` e le run di test, poi chiama
  `esegui_sweep`; per ogni valore fa una copia superficiale della config,
  cambia solo il parametro e riusa gli stessi eventi.
- Per ogni valore chiama `modulo.rileva(train, cal, eventi_test, config)` e
  `compatibilita.valuta(..., dettagli=True)`; aggrega falsi allarmi su ore
  normali (`falsi/ora`) e episodi rilevati su totale (`recall`).
- Scrive in `RESULTS_DIR` un CSV e un PNG per coppia, con nome
  `sweep_<modulo>_<parametro>.csv` e `.png`; il grafico richiede `matplotlib`.
- Input: dati delle run + `config/config.env`; output:
  `results/sweep_*.csv`, `results/sweep_*.png`.

```bash
python3 -m src.comandi.sweep_parametri
```

---

## `strumenti/`

Strumenti Python eseguiti dall'host o iniettati in container effimeri; non
hanno un entrypoint comune.

### `config_host.py`

`load_config(path)` legge le coppie `KEY=VALUE` da `config/config.env`
ignorando commenti e righe vuote; è la versione leggera usata dagli helper
dell'host (senza i default di `impostazioni.py`).

### `confronta_nginx.py`

Confronta i valori rilevanti di `config/config.env` con le direttive attive di
`deploy/nginx/nginx.conf` (usato da `scripts/00_prepara.sh`):

- estrae i valori da Nginx con `nginx_value(conf_text, key)`;
- controlla la coerenza dei parametri di log/body (p.es.
  `CLIENT_BODY_BUFFER_SIZE` vs `client_body_buffer_size`, `MAX_BODY_LOG_BYTES`);
- converte dimensioni Nginx (`128k`, `1m`, ...) in byte con `size_to_bytes`;
- stampa `OK ...` per ogni corrispondenza e restituisce esito non nullo al
  primo errore.

```bash
python3 -m src.admin.strumenti.confronta_nginx
```

### `attendi_nginx.py`

Attende che `TARGET_URL` risponda con HTTP `< 500` sulla rete isolata. Non si
invoca direttamente dall'host: `scripts/01_genera_traffico.sh` lo passa via
stdin a un container Python effimero sulla rete interna:

```bash
python - <url> <timeout_sec> <poll_sec> < src/admin/strumenti/attendi_nginx.py
```

`attendi_pronto(url, timeout_sec, poll_sec)` fa polling con timeout per singola
richiesta (`HTTP_TIMEOUT_SEC = 5`) e interrompe con exit code 1 allo scadere del
tempo complessivo.

### `manifest_traffico.py`

Operazioni su manifest e tempi delle run di traffico e della campagna
(usato da `scripts/01_genera_traffico.sh` e `scripts/02_attacchi.sh`):

```bash
python3 -m src.admin.strumenti.manifest_traffico <durata|crea|attendi|scadenza|finalizza> ...
```

- `durata <valore>`: converte `60s`/`2m`/`1h` in secondi (`parse_timespan_seconds`);
- `crea <manifest> <run> <profile> <seed> <users> <duration_sec>`: scrive il
  manifest JSON con `start_run_utc` e `planned_end_utc` in UTC (`write_manifest`
  con indentazione stabile e newline finale);
- `attendi <manifest> <delay_sec>`: attende `start_run_utc + delay` — la finestra
  della campagna parte dal manifest (`wait_attack_start`);
- `scadenza <manifest> <margin_sec>`: stampa la deadline ISO UTC
  (`compute_deadline`);
- `finalizza <manifest> <container> <access_log> <dest_path> <display_path>`:
  chiude il manifest e copia il log Nginx dal container se attivo
  (`finalize_run`); se la copia fallisce stampa un avviso ma non nasconde
  l'errore.

### `verifica_log.py` e `verifiche_log/`

Controllo **T1.4** sul log JSON di Nginx con lo stack già acceso:

```bash
docker compose -f deploy/docker-compose.yml --env-file config/config.env up -d juice-shop nginx
python3 -m src.admin.strumenti.verifica_log
```

Il modulo è un entrypoint sottile che orchestra `verifiche_log/`:

- `ambiente.py`: carica `config/config.env`, definisce `REQUIRED_FIELDS`
  (`timestamp`, `ip`, `method`, `uri`, `status`, `bytes_sent`, `user_agent`,
  `request_time`, ...), `VERIFY_IP = "192.0.2.10"` (fuori dal pool `10.55/16`) e
  l'accesso a Docker/rete con `run_cmd`;
- `richieste.py`: `build_test_requests(max_body_bytes)` costruisce 10 richieste
  di prova (GET normali, 404, POST JSON di login, payload lunghi, payload sopra
  il buffer); `send_requests_from_network` le invia da un container effimero
  sulla rete isolata;
- `controlli.py`: `estrai_voci` seleziona le righe dell'UA di prova, sanifica
  `\xNN` e decodifica il JSON; `valida_voci` controlla struttura, campi e
  `X-Forwarded-For`;
- `cli.py` compone il flusso, legge `NGINX_ACCESS_LOG`, stampa i risultati per
  User-Agent e l'esito `PASS` o l'elenco delle anomalie.

`verifiche_log/` contiene l'implementazione interna del controllo; non ha un
entrypoint separato.

### Test e controlli

- `python3 -m unittest discover -s tests -p 'test_*.py'` dalla radice.
- Test specifici: `test_compila_relazione.py`, `test_conteggio.py`,
  `test_fase8.py` (download/impronte), `test_sweep_parametri.py`.
- `bash -n` resta il controllo per gli script shell che richiamano questi
  strumenti.
