# Backup storico dei Tentativi B e C

Archivio di sicurezza richiesto il 2026-12-24. I Tentativi B e C sono stati
rimossi dal progetto attivo perché non fanno parte della terna finale
01_base/02_char_distribution/03_hybrid e i loro vecchi numeri non erano più rigenerabili dalla
valutazione. Le informazioni restano qui nel caso si decidesse di
reintrodurli. Stato del codice prima della rimozione: commit `4051a3b`.

## Tentativo B

- **Definizione**: Isolation Forest applicata a feature aggregate per IP in
  finestre temporali di 60 s. Modello non parametrico usato come controprova
  opaca, senza omologo diretto nel paper di Kruegel e Vigna.
- **Feature (7)**: numero di richieste, quota di risposte 4xx, quota di
  risposte 5xx, lunghezza media dei parametri, quota di caratteri speciali,
  entropia del path, numero di path distinti.
- **Parametri**: `TB_N_ESTIMATORS=200`, `TB_MAX_SAMPLES=256`,
  `TB_CONTAMINATION=auto`, `TB_N_JOBS=1`, `TB_VAL_PERCENTILE=99.5`,
  `SEED_MODEL=505`; soglia calibrata su validazione.
- **File**: `src/tentativo_b_iforest.py` (eliminato); test e sweep
  `tests/test_rilevatori.py`, `tests/test_fase5_rilevatori.py`,
  `src/sweep_parametri.py` aggiornati/rimossi.
- **Fonti**: Liu, Ting e Zhou (2008), *Isolation Forest*, ICDM, DOI
  <https://doi.org/10.1109/ICDM.2008.17>;
  <https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html>.
- **Risultati storici non riproducibili dalla valutazione attuale** (da
  `docs/log_fasi.md`, fase 2026-12-19/22):
  - sweep su dati del 2026-12-19: al 95° percentile circa 45,5 falsi
    allarmi/ora con recall 1,0; al 99,9° circa 2,1 falsi allarmi/ora con
    recall 0,72;
  - campagna realistica: circa 6,20 falsi incidenti/allarmi ora con recall
    0,64–1,00; restava fuori budget;
  - la fusione OR con C ereditava i falsi allarmi di B; l'AND con C ufficiale
    non reggeva sulla campagna realistica.
  - Nota di verifica: i vecchi file `results/esperimenti/*` non fanno più
    parte del repository; questi numeri sono solo storici.

## Tentativo C

- **Definizione**: modello di sequenza degli endpoint interni. Apprende dal
  training gli ingressi (primo path di ogni sessione/IP) e l'insieme dei path
  normali; conta endpoint interni visitati senza ingresso e path mai visti.
  Nella versione ufficiale la whitelist dei path normali creava un artefatto
  di realismo, discusso e documentato nel log storico.
- **File**: `src/tentativo_c_sequenze.py` (eliminato); la funzione necessaria
  `apprendi_flusso` è stata spostata in `src/progressione.py` per il solo
  componente di progressione di 03_hybrid.
- **Parametri storici**: `TC_VAL_PERCENTILE=99.5`, `WINDOW_SIZE_SEC=60`; la
  progressione usa `C_ORDER_SUPPORT`, `C_ORDER_TOLERANCE`,
  `C_ORDER_MIN_INTERIOR` (rinominati in chiavi neutre dopo la rimozione).
- **Risultati storici non riproducibili**:
  - campagna realistica con path noti: C ufficiale passava da 0 falsi
    allarmi/ora e recall 1,0 (whitelist) a circa 4,14 falsi allarmi/ora e
    recall 0,269 nella variante realistica;
  - `C-progressione`, oggi componente di 03_hybrid: circa 0 falsi allarmi/ora
    e recall 1,0 su campagna realistica e path nuovi, costo di calcolo
    indicativo ~0,035 s (valori storici da `docs/log_fasi.md`, non
    rigenerabili dalla valutazione attuale);
  - `BC-prog-AND` azzerava i falsi allarmi di B ma non superava recall e
    costo di C-progressione;
  - note: all'epoca il matching accettava anche il solo timestamp e i
    registri potevano essere incompleti; quei risultati non sono quindi
    comparabili con la valutazione D28/D27 corretta.

## Contesto di rimozione

- La terna ufficiale è **01_base, 02_char_distribution, 03_hybrid**; B e C erano controprove/ablazioni
  storiche fuori dalla matrice primaria.
- `C-progressione` non è un tentativo separato nella terna: è il componente
  di progressione di 03_hybrid e resta nel codice in `src/esperimento/rilevatori/progressione.py`.
- Le fonti e le voci di glossario relative a B, C, Isolation Forest e modello
  opaco sono state rimosse dai documenti attivi e conservate qui.
- Per recuperare il codice storico completo:
  `git show 4051a3b:src/tentativo_b_iforest.py`,
  `git show 4051a3b:src/tentativo_c_sequenze.py`, e i test corrispondenti
  nello stesso commit.
