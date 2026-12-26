# AGENTS.md

Istruzioni di riferimento per OpenCode in questo repository («Attacco e difesa di un'applicazione web»).

## Fonti di verità

Prima di agire, consulta:

1. `docs/PLAN.md` — decisioni chiuse (sez. 2), vincoli piattaforma (sez. 2b), fasi e controlli (sez. 5).
2. `docs/log_fasi.md` — stato attuale del progetto.
3. `config/config.env` — unica sorgente di parametri, seed, digest, durate, tag e percorsi (D6).

Se una decisione è aperta (`docs/PLAN.md` sez. 3) o incontri una deviazione dal piano, scrivila in `docs/domande_aperte.md` e fermati su quel punto.

## Delega automatica (regola di orchestrazione)

L'agente principale **non esegue direttamente** modifiche di implementazione quando il task ricade in uno dei domini sottostanti: **delega automaticamente** al subagente corrispondente passando contesto minimo (obiettivo, fase di `docs/PLAN.md`, file coinvolti e vincoli rilevanti).

| Dominio / file coinvolti | Delega a | Quando |
| --- | --- | --- |
| `deploy/Dockerfile`, `deploy/Dockerfile.attacker`, `deploy/docker-compose.yml`, `deploy/nginx/*`, `config/config.env`, `config/config.esperimento.env`, `requirements.txt`, `scripts/04_rigenera.sh`, `src/admin/scarica_dati.py`, `src/comandi/scarica_dati.py`, `src/admin/strumenti/*`, `scripts/*.sh`, `scripts/attacco/*.sh`, `.gitattributes`, `.gitignore` | `@infra` | Qualsiasi modifica di build, rete, Nginx, parametri o script bash |
| `src/esperimento/traffico/*`, `src/esperimento/attacchi/*`, test sulla distribuzione del traffico | `@traffico` | Qualsiasi modifica a profili Locust, warmup, campagne di attacco o `registro_attacchi.csv` |
| `src/esperimento/*`, `src/admin/*`, `src/comandi/*`, test su parsing/soglie/modelli/valutazione | `@ml` | Preprocessing, rilevatori 01_base/02_char_distribution/03_hybrid, progressione, metriche, spiegazione, elusione, compilazione relazione |
| Diff prima di chiudere una fase o dopo modifiche non banali | `@revisore` | **Sempre**, in automatico, prima di aggiornare `docs/log_fasi.md`; legge il diff con Git e non rilegge l'intero repository |

**Come gestire i task trasversali:**

1. Scomponi il task in sottotask indipendenti per dominio.
2. Delega ciascun sottotask al subagente giusto (in parallelo se non ci sono dipendenze; altrimenti in sequenza, es. `@infra` → `@traffico` → `@ml`).
3. Quando le modifiche sono pronte, invoca **automaticamente** `@revisore`, che legge il diff con Git; non fargli rivedere l'intero repository.
4. Se `@revisore` segnala problemi `ALTA` o `MEDIA`, riassegna la correzione allo stesso subagente specialista e riesegui `@revisore` sul diff aggiornato. Massimo 2 giri di revisione, poi fermati e riporta al gruppo.
5. Solo l'agente principale gestisce le decisioni trasversali, `docs/PLAN.md`, `docs/domande_aperte.md` e l'aggiornamento finale di `docs/log_fasi.md`.

**Eccezioni (nessuna delega necessaria):** domande di sola lettura, spiegazioni rapide, o correzioni di typo su un singolo file di documentazione.

**Regola per ogni delega:** il prompt al subagente ricorda esplicitamente di usare solo i tool `read`/`grep`/`edit`/`write` e mai `cat`/`sed`/`grep` tramite shell. I profili in `.opencode/agents/*.md` devono restare allineati a questa regola.

## Stile operativo (ponytail)

- **Minimo necessario:** leggi solo i file utili al task (ricerche mirate, niente scansioni complete); riusa helper e strutture esistenti; la modifica più piccola che risolve, senza refactoring o astrazioni non richieste.
- **Strumenti di file:** per leggere, cercare e modificare i file usare esclusivamente i tool dedicati (`read`, `grep`, `edit`, `write`); mai `cat`, `sed` o `grep` tramite shell per leggere o modificare file. La shell serve per eseguire comandi, test e diagnostica.
- **Controlli mirati:** esegui solo il controllo minimo sufficiente; evita build o run complete se un test mirato basta.
- **Stop sui dubbi:** decisioni aperte, ambiguità o deviazioni dal piano: fermati e riporta il dubbio senza indovinare.
- **Tracciamento:** ogni subagente chiude con un report breve (massimo ~10 righe): esito, file modificati, controlli eseguiti e risultato, dubbi. L'agente principale riporta l'esito in `docs/log_fasi.md` alla chiusura della fase; i subagenti non modificano quel file.

## Standard di codice e lingua

Base: Google Python Style Guide adattata al progetto, più buone pratiche shell. Obiettivo: codice che il gruppo possa leggere, spiegare e difendere senza dover chiedere all'agente.

- **Lingua:** documentazione, README, relazione, log e **commenti che spiegano il *perché* di una scelta** in **italiano**. Nomi di variabili, funzioni, classi e identificatori tecnici chiari (italiano o inglese coerente con il modulo); niente abbreviazioni oscure.
- **Responsabilità e dimensione:** un modulo = una responsabilità, di norma entro ~250 righe; una funzione = un compito, con return anticipati e di norma entro ~40 righe. Se un file cresce, si separa in un piccolo pacchetto (moduli per configurazione, dominio, I/O, CLI) con entrypoint sottile (`__main__.py` o script di poche righe). Le classi con stato o responsabilità distinte stanno in file distinti (es. un file per profilo Locust).
- **DRY reale:** prima di scrivere logica nuova cerca un helper già esistente (in `src/esperimento/dataset.py`, `src/esperimento/rilevatori/comuni.py`, `scripts/lib.sh`, ecc.). Niente copia-incolla di parsing, config o metriche. L'astrazione si crea solo quando toglie duplicazione vera, non per flessibilità immaginata.
- **Configurazione leggibile:** `config/config.env` contiene SOLO valori condivisi tra più componenti/linguaggi, parametri di consegna/infrastruttura o knob di protocollo/esperimento che ha senso variare senza toccare codice. Le costanti interne a un singolo componente stanno nel modulo Python che le usa, come costanti nominate in cima al file o in un modulo di impostazioni dedicato (una sola definizione, niente doppioni tra config e codice). I file di config restano corti, commentati in italiano e raccolti per sezione.
- **Python pulito (Google-style):** 4 spazi, righe entro 100 colonne, import in gruppi (stdlib, terze parti, locali), `from __future__ import annotations`, type hint sulle funzioni pubbliche, docstring sintetiche in italiano, `pathlib` al posto di stringhe di percorso, dataclass per i dati, guard clause invece di annidamenti, eccezioni esplicite con messaggio utile (mai `except: pass` o errori scartati), nessuno stato globale mutabile salvo lock/contatori esplicitamente motivati. Preferire funzioni pure e moduli piccoli; evitare gerarchie di classi e metaprogrammazione.
- **Bash pulito e portabile (Linux GNU + macOS BSD):** script brevi (di norma entro ~150 righe), `set -euo pipefail`, funzioni per i blocchi ripetuti, `local`, variabili quotate, messaggi di stato chiari; vietati `sed -i` senza estensione, `date -d`, `readlink -f`, `stat -c`, `mapfile` e array associativi. Ogni logica non banale va in Python. Gli SHA-256 lato host si calcolano con `hashlib`, mai con `sha256sum`/`shasum` (ammessi solo dentro `RUN` di Dockerfile `linux/amd64`).
- **Test e controlli:** `unittest` standard (pytest non è installato); ogni logica nuova non banale lascia un test mirato o un assert di controllo; prima di chiudere un task si compila il codice Python, si esegue `bash -n` sugli script toccati e i test pertinenti.

## Regole non negoziabili

1. **Piattaforma unica `linux/amd64`:** ogni `FROM`, servizio Compose, `docker build` e `docker run` dichiara `--platform linux/amd64` (da `PLATFORM` in `config/config.env`).
2. **Nessun data leakage:** i rilevatori in `src/esperimento/rilevatori/*.py` non leggono mai `registro_attacchi.csv`. Il registro entra solo in `src/esperimento/valutazione/` (matching per singolo episodio). `ip` e `user_agent` non sono mai feature dei modelli.
3. **Determinismo tra PC diversi:** `random`, `numpy` e `random_state` usano i seed di `config/config.env`; ordinamento esplicito per `(timestamp_utc, request_id)` prima di finestre, `fit` e `scoring`. Nessun `set` non ordinato in cicli critici.
4. **Sicurezza e isolamento:** gli attacchi puntano solo a `nginx` nella rete Docker interna (`internal: true`). Mai verso indirizzi esterni.
5. **Dati fuori da Git:** log, CSV generati e output in `data/` o `results/` non vanno committati. I dataset ufficiali passano da GitHub Release e `dati.sha256`.
6. **Numeri nella relazione:** mai scrivere risultati numerici a mano in `docs/relazione.md`. Passano dai marcatori compilati da `src/admin/compila_relazione.py`.
7. **Fine riga e timestamp:** solo LF (`.gitattributes`), tutti i timestamp in UTC.
8. **Lettura e scrittura dei file:** usare i tool dedicati (`read`, `grep`, `edit`, `write`); non usare `cat`, `sed` o `grep` via shell per leggere o modificare file.

## Piano preventivo e gestione dei dubbi (obbligatorio)

1. **Piano prima di agire:** prima di delegare o modificare qualsiasi file per un task/fase, presenta all'utente un **piano sintetico di lavoro** con:
   - obiettivo e fase di `docs/PLAN.md`;
   - file che verranno creati o modificati;
   - subagenti che verranno coinvolti e ordine di esecuzione;
   - controllo di uscita previsto.
   **Fermati e attendi approvazione esplicita** prima di eseguire modifiche.
2. **Stop immediato sui dubbi:** se incontri ambiguità, decisioni aperte (`docs/PLAN.md` sez. 3), trade-off architetturali, vincoli in conflitto o una deviazione dal piano:
   - **non indovinare e non procedere**;
   - fermati subito, poni domande concise e mirate (con le opzioni possibili e la tua raccomandazione) e registra la questione in `docs/domande_aperte.md` solo se resta sospesa tra più sessioni.
3. **Anche nei subagenti:** quando l'agente principale delega a `@infra`, `@traffico` o `@ml`, deve istruirli esplicitamente a restituire eventuali dubbi senza scrivere soluzioni arbitrarie.

## Flusso di lavoro per ogni task

1. Lavora su **una sola fase** alla volta.
2. Verifica lo stato in `docs/log_fasi.md`.
3. Presenta il piano di lavoro e **attendi l'approvazione dell'utente** (chiedendo chiarimenti se ci sono dubbi).
4. Delega l'implementazione al/ai subagente/i competente/i.
5. Esegui il controllo di uscita previsto in `docs/PLAN.md` (o i test in `tests/`).
6. Invoca automaticamente `@revisore` sul diff e risolvi eventuali rilievi `ALTA`/`MEDIA`.
7. Aggiorna `docs/log_fasi.md` con data, esito ed eventuali deviazioni.
