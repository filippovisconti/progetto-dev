# Log delle fasi

Stato sintetico del progetto. Le decisioni chiuse sono in `docs/PLAN.md`; al 2026-12-27 non restano domande aperte (`docs/domande_aperte.md`). Il dettaglio cronologico precedente resta nella storia Git.

## Stato delle fasi

| Fase | Stato | Data | Esito |
|---|---|---|---|
| **Fase 0 — Preparazione** | Chiusa | 2026-12-18 | Digest `linux/amd64` fissati in `config/config.env`, wheel Python 3.13 e strumenti `attacker` verificati (ffuf con SHA-256); scheletro repo, `AGENTS.md` e subagenti. |
| **Fase 1 — Ambiente** | Chiusa | 2026-12-19 | Due reti interne (`lab_net`, `shop_net`), Nginx con log JSON su file regolari (`access.jsonl`/`error.txt`), `00_prepara.sh` verifica immagini e configurazione. T1.4 PASS: `$request_body` integro. |
| **Fase 2 — Traffico normale** | Chiusa | 2026-12-19 | Locust con tre profili pesati, seed per run, IP unico dal pool via `X-Forwarded-For`; account registrati nel warmup e scartati dal dataset; manifest `results/run_<run>.json`. |
| **Fase 3 — Attacchi e registro** | Chiusa | 2026-12-19 | Container `attacker` unico (ffuf, Nikto, sqlmap, requests) e campagna a 18 tipi (inclusi 2 slow), IP dal pool, registri attacchi/richieste; categorie OWASP edizione 2025. |
| **Fase 4 — Dataset e impronte** | Chiusa | 2026-12-19 | Pipeline deterministica (sanitizzazione, dedup, ordinamento, finestre, warmup escluso), `ip`/`user_agent` solo metadati non-feature; `03_pubblica.sh` genera `dati.sha256`, `scarica_dati.py` lo verifica. |
| **Fase 5 — Rilevatori** | Chiusa | 2026-12-19 | Rilevatori `01_base`, `02_char_distribution`, `03_hybrid`; nessuno legge il registro attacchi; soglie calibrate solo su validazione (`01_base` a regola fissa `BASE_MAD_K`). |
| **Fase 6 — Valutazione** | Chiusa | 2026-12-22 | Protocollo multi-run D25–D30, matching a incidenti, bootstrap appaiato e criteri D28; risultati correnti sotto. |
| **Fase 7 — Spiegazione allarmi** | Chiusa | 2026-12-22 | Modulo di spiegazione deterministico e `results/allarmi_esempi.md` con esempi per tipo, falsi allarmi e tipi mancanti dichiarati. |
| **Fase 7b — Elusione** | Estensione facoltativa | — | In standby (D23); stub `elusione.py` invariato. |
| **Fase 8 — Riproducibilità** | Implementata, verifica end-to-end bloccata | 2026-12-22 | `rigenera.sh`, download HTTPS con verifica impronte, `Dockerfile.consegna` e `tests/test_fase8.py`; mancano release pubblicata e verifica reale del container/clone pulito. |
| **Fase 9 — Relazione** | Chiusa | 2026-12-22 | `docs/relazione.md` con marcatori compilati da `compila_relazione.py`, PDF rigenerato; revisioni chiuse. |
| **Revisione audit — bugfix trasversali** | Chiusa | 2026-12-25 | Corretti gli 8 rilievi dell'audit (clone di consegna, uscite premature Locust, sweep O(n log n), sweep e compatibilità su `RUNS_TEST`, riuso modelli, fallback matching, ordine timestamp, test vuoto). |
| **Fase 0 — Pulizia riferimenti interni** | Chiusa | 2026-12-27 | Rimossi riferimenti a fasi/decisioni dai messaggi di script e test (A7/A8); chiuse A6, A10, A11, A12. |
| **Fase 1 — Traffico normale e preparazione generalizzazione** | Chiusa | 2026-12-28 | Login/refresh di sessione in tutti i profili Locust durante tutto il traffico normale; ID episodi e varianti indipendenti per `test1..3`; supporto `gobuster` 3.8.2 pinnato. Rigenerazione completata: 6 run (`train` 90m, `val` 180m, `test1..3` 75m, `challenge` 15m), `carica_contesto` OK, login normali post-warmup > 0 (train 2049, val 4095, test ~1700), ID disgiunti tra test, 0 IP fuori pool, `dati.sha256` aggiornato (20 impronte). |
| **Fase 2 — Valutazione, baseline, elusione, relazione** | Chiusa | 2026-12-28 | Sui dati rigenerati: `01_base` recall 0,26 / 125,65 falsi incidenti/h; `02_char_distribution` 0,55 / 0,00; `03_hybrid` 0,93 / 0,54 (budget compatibile), criteri D28 sì. Baseline `04_isolation_forest` fuori D28: recall 0,39, 0,27 falsi incidenti/h, challenge 0. Elusione: `03_hybrid` 0,93→0,69 (rotazione IP) / 0,82 (diluizione), payload stabile; `01_base` e `02_char_distribution` invariati. 223 test OK nel container, `ruff` pulito, relazione 3911/4000 parole e PDF rigenerato. |
| **Fase 3 — Run conferma 6h e generalizzazione** | Chiusa | 2026-12-28 | Run `lunga` completata per l'intera durata (5,98 h esposte, 30 utenti, 18 episodi `gobuster` con ground truth coerente, 0 IP fuori pool; 783 risposte 5xx su ~169k richieste, 0,46%, quindi Locust ha chiuso con codice 1 pur completando i 6h). Valutazione con modelli/soglie/criteri congelati, nessun ritaramento: `03_hybrid` recall `gobuster` 1,00 [0,81–1,00] (18/18), 4,85 falsi incidenti/h [0,81–6,96]; `02_char_distribution` recall 0,00 (0/18), 4,85 [0,81–6,96]; cumulativo test1..3 + `lunga` (9,68 h) `03_hybrid` 3,20 falsi incidenti/h [0,33–4,54], recall 0,93 [0,89–0,96]. `dati.sha256` aggiornato (24 impronte incluse le 4 di `lunga`); relazione 3997/4000 parole, PDF 20 pagine; 232 test OK nel container, `ruff` pulito. |

## Stato attuale (2027-01-01)

- **Dati ufficiali finali:** run disgiunte `train` (4h, solo normale), `cal` (3h, solo normale) e `test` (8h, traffico normale e campagna in 4 fasi) rigenerate con il traffico aggiornato e i rilevatori correnti. `test` ha eseguito 240 episodi su 240 (144 matrice, 24 challenge, 72 `gobuster`); dopo il warmup sono state registrate 269124 richieste, con 1,2% tra risposte 5xx e timeout (2075 5xx, 1205 timeout 408/504). Il primo avvio del test era fallito per l'immagine `attacker` obsoleta (`ATTACK_MODE` mancante): immagine ricostruita e test riavviato.
- **Valutazione:** tabelle di valutazione, precisione, criteri, bootstrap, confronti per difficoltà/famiglie/challenge/`gobuster`, qualità della run, figura ed `elusione.md` rigenerati. Criteri: `easy` e `medium` soddisfatti, `hard` non soddisfatto con bootstrap non significativo; `03_hybrid` resta il recall complessivo più alto. Elusione: la rotazione non riduce il recall complessivo di `03_hybrid` né della progressione, la diluizione lo riduce, il payload resta invariato.
- **Controlli:** 154 test mirati OK nel container (traffico, rilevatori, elusione, valutazione, qualità run, conteggio, relazione, diagnostica), `ruff` pulito su `src` e `tests`; conteggio relazione 3995/4000 sul solo sorgente.
- **Relazione:** `docs/relazione.md` riscritta (struttura, metodo, scelte, risultati, discussione, limiti, riproducibilità, riferimenti) e allineata ai nuovi dati; `results/relazione_compilata.md` e `results/relazione.pdf` rigenerati. Il comando `python3 -m src.admin.conteggio` (e `--sorgente`) conta solo il sorgente; `--compilata` conserva il vecchio conteggio della compilata. `scripts/04_rigenera.sh` usa la modalità sorgente.
- **Da committare:** modifiche fase 1–4 (conteggio parallelo, tabelle/note, qualità run, elusione, relazione, PDF e script) restano nel working tree in attesa di revisione e commit.
- **Pendenti:** pubblicazione release e verifica end-to-end di `Dockerfile.consegna`/clone pulito (segnaposto `GITHUB_REPO`, `REPO_URL`, `DELIVERY_TAG`); Fase 4 (nuova repo, release, consegna) in attesa di conferma esplicita.

## Decisioni e deviazioni da ricordare

- **Nginx e log:** `$request_body` con buffer da `config/config.env` basta (D14); log su file regolari perché quelli ufficiali sono symlink a stdout/stderr.
- **Topologia:** due reti interne `internal: true`; Juice Shop non raggiungibile da Locust/attacker.
- **Protocollo dati:** `X-Forwarded-For` con IP simulati dal pool unico; `ip`/`user_agent` esclusi dalle feature; warmup scartato in `dataset.py`; determinismo con seed di config, `n_jobs=1` e ordinamento `(timestamp_utc, request_id)`.
- **Rilevatori:** la progressione deriva dalla sequenza di endpoint delle slide (ex deviazione approvata); `B` e `C` sono ablazioni archiviate in `docs/archivio/backup_b_c.md` (fusione B+C sperimentata e scartata). In `03_hybrid` le soglie sono empiriche per componente con budget ripartito, più componente enumerazione e costo dei nomi di parametro (P0–P2).
- **Rete in valutazione:** Opzione B, `scarica_dati.py` gira dentro `rigenera.sh` e richiede accesso in uscita a GitHub durante `docker run`.
- **Deviazione A15:** congelamento dati v3 in ritardo (~2h17) per sospensione del Mac, confermato dall'utente senza modificare protocollo; dati poi superati dalla v5.
- **Estensioni escluse dalla consegna:** `docs/archivio/note_anomaly_detection.md` resta interno (A12); `.opencode/agents/*.md` restano fuori dalla consegna (A10); Tentativo D (ARIMA) è in standby facoltativo (A3).
