# Pulizia del codice

Data: 2026-12-19. Worktree dedicato `pulizia-codice`, branch omonimo, partito dall'ultimo
commit con tutte le modifiche non committate copiate.

## Obiettivo e limiti

Rendere il progetto più snello e leggibile senza modificarne il comportamento:

- rimossi commenti che riscrivono il codice e riferimenti al piano di lavoro interno
  (fasi, codici task, documenti di pianificazione);
- conservati i commenti e le docstring che spiegano il **perché** di scelte statistiche,
  vincoli di rete e determinismo;
- nessuna logica, soglia, seed, firma, asserzione o stringa funzionale toccata;
- i valori di `config.env` sono invariati, tranne le due righe già presenti prima della
  pulizia (`MATPLOTLIB_VERSION`, `GRAFICI_IMAGE`).

Non sono stati toccati: documenti interni di pianificazione e tracciamento (se non per
aggiornare i nomi dei file rinominati), `AGENTS.md`, la configurazione dei subagent in
`.opencode/agents/`, e `relazione.md`, che è in lavorazione in un altro worktree.

## Rinomi dei file (approvati)

| Prima | Dopo |
| --- | --- |
| `tests/test_fase2_traffico.py` | `tests/test_traffico.py` |
| `tests/test_fase3_attacchi.py` | `tests/test_attacchi.py` |
| `tests/test_fase4_dataset.py` | `tests/test_dataset.py` |
| `tests/test_fase5_rilevatori.py` | `tests/test_rilevatori.py` |
| `scripts/verifica_t14.py` | `scripts/verifica_log.py` |
| `note su anomaly detection.md` | `note_anomaly_detection.md` |

Il rinome del file di appunti è stato eseguito come gli altri; se debba restare nella
consegna è ancora in discussione (voce A12).

Rinomi anche le classi di test, per togliere la numerazione di fase dai nomi che
compaiono nell'output: `Fase2TrafficoTest` → `TrafficoTest`, `Fase3AttacchiTest` →
`AttacchiTest`, `Fase4DatasetTest` → `DatasetTest`, `Fase5RilevatoriTest` →
`RilevatoriTest`.

Riferimenti ai vecchi nomi aggiornati in: `README.md`, `docs/log_fasi.md`,
`tests/test_attacchi.py` (import), `tests/test_traffico.py`, `scripts/verifica_log.py`.
Non resta alcun riferimento ai vecchi nomi.

## Modifiche per dominio

- **`src/*.py` e test:** rimossi dai commenti/docstring riferimenti a documenti interni,
  fasi e codici task; preservate le spiegazioni su mediana/MAD, calibrazione su `val`,
  determinismo e divieto di data leakage.
- **`config.env`, `requirements.txt`, `Dockerfile*`, `docker-compose.yml`, `nginx/*`,
  `scripts/*`, `scarica_dati.py`:** ripuliti i commenti, preservati tutti i valori e la
  portabilità bash; nessuna build Docker eseguita.
- **`locust/*`, `attacchi/*`:** ripuliti commenti e docstring di metadati; profili di
  traffico, campagna e asserzioni invariati.
- **`README.md`:** riscritta la sezione iniziale senza riferimenti al piano interno;
  intitolazioni numeriche sostituite da nomi descrittivi (`Avvio dell'ambiente`,
  `Generazione del traffico`, `Campagna di attacco`, `Dataset e release`, `Rilevatori`);
  i quattro passi dell'esperimento sono ora in un unico elenco.
- **Rifinitura finale:** tolti i riferimenti a slide didattiche e a documenti interni
  rimasti in `src/tentativo0_soglia.py`, `src/tentativo_c_sequenze.py`, `src/dataset.py`
  e `attacchi/sqlmap.sh`.

## Semplificazioni di contenuto

Dopo la pulizia "di superficie" sono state applicate modifiche reali alla logica,
sempre a comportamento invariato:

- `src/tentativo0_soglia.py`: rimossa la closure `score()` e il doppio calcolo della
  lunghezza della URI; il punteggio è calcolato una sola volta dallo scarto già noto.
- `src/valutazione.py`: estratta la condizione di matching di `recall_per_episodio`
  nella funzione privata `_allarme_copre_episodio`, con la stessa logica booleana.
- `src/dataset.py`: deduplicazione di `_filter_and_sort` con `dict.setdefault` invece
  di insieme+lista; prima occorrenza e ordinamento finale invariati.
- `scripts/lib.sh`, `scripts/01_genera_traffico.sh`, `scripts/02_attacchi.sh`: il
  blocco di risoluzione e validazione di `RUN_PROFILE`, identico nei due script, è
  stato consolidato nell'helper `resolve_profile`. Messaggi, `exit 2`, mapping
  `prod→PROD`/`dev→DEV` e override da shell invariati.

`@traffico` ha invece lasciato `locust/locustfile.py` e `attacchi/campagna.py`
invariati: un helper generico per `_env`/`_env_int`/`_env_float` avrebbe aggiunto
parametrizzazione e wrapper (più codice, non meno) e i messaggi di errore sono
vincolati e diversi tra i due container. Nessuna semplificazione sicura disponibile.

## Verifiche eseguite

- `python3 -m py_compile` su tutti i file Python toccati: OK.
- `bash -n` su tutti gli script shell toccati: OK.
- Confronto AST semantico tra lo stato iniziale e quello finale su 22 file `.py`,
  escludendo docstring e commenti (e normalizzando i soli nomi rinominati): **identico**
  (verifica valida per la fase di pulizia; il successivo refactoring cambia la forma
  del codice, quindi è stato verificato con il fingerprint qui sotto).
- **Fingerprint funzionale** (`caratterizza.py`) su funzioni pure di `src/`, eseguito
  prima e dopo il refactoring di contenuto: **output JSON identico**.
- `python3 -m unittest tests.test_traffico tests.test_attacchi tests.test_dataset
  tests.test_rilevatori tests.test_sweep_parametri tests.test_fase6_valutazione`:
  46 test, 0 errori, 2 skip (il conteggio include i test della valutazione e i
  subtest dipendenti dagli artefatti `data/` generati dalla run).
- `@revisore` sul diff della pulizia: 1° giro nessun rilievo; 2° giro un MEDIA su
  `docs/pulizia.md`, corretto. Non ho fatto un 3° giro, avendo raggiunto il limite
  di 2 previsto dalle regole del repo.
- `@revisore` sul refactoring di contenuto (confronto con lo snapshot precedente):
  **nessun rilievo ALTA/MEDIA**.

## Integrazione con `main` (2026-12-20)

Importati in questo worktree, su autorizzazione, sia il commit `72038f1` sia le modifiche
non committate presenti nella repo principale:

- `attacchi/campagna.py`: nuovi episodi low-and-slow e helper `_run_slow` (+58 righe);
- `README.md`: comandi Docker per lo sweep, riga `TB_MAX_SAMPLES` aggiornata, sezione
  «Grafici al variare dei parametri», paragrafo sulle run `prod`;
- `docs/log_fasi.md`: voce sull'estensione grafici e sweep.

Il merge a tre vie ha usato `2ea80e8` come base: `campagna.py` e `docs/log_fasi.md` si
sono fusi senza conflitti; `README.md` aveva 3 conflitti, risolti mantenendo i nomi dei
test rinominati e la formulazione phase-free, più i nuovi contenuti di `main`. Nei nuovi
commenti di `campagna.py` sono stati tolti due riferimenti interni residue.

**Buco risolto (A13):** il nuovo codice usava tre chiavi `ATTACK_SLOW_*` assenti in
`config.env`; l'utente le ha aggiunte (`5`, `30`, `60`) e sono state committate. Nessun
valore è stato inventato.

**Decisione su `ATTACK_SLOW_REQUESTS` (A14):** su richiesta dell'utente la validazione è
stata rafforzata a `>= 2`, perché `_run_slow` registra un episodio solo con almeno due
richieste eseguite: con valore 1 i due attacchi slow non scrivevano righe nel CSV, senza
errori. `_run_slow` non è stato toccato e il valore configurato (`5`) resta valido; cambia
solo il comportamento per configurazioni non valide.

## Non applicato

Gli interventi che toccano testo stampato o che richiedono una decisione sono elencati in
`docs/domande_aperte.md` (voci aperte A7, A8, A10, A11 e A12). Non sono stati applicati
senza approvazione.
