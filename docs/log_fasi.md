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
| **Fase 1 — Traffico normale e preparazione generalizzazione** | In corso (rigenerazione avviata) | 2026-12-27 | Login/refresh di sessione in tutti i profili Locust durante il traffico normale; ID episodi e varianti indipendenti per `test1..3`; supporto `gobuster` 3.8.2 pinnato in config, `Dockerfile.attacker`, wrapper e campagna (nessuna run di generalizzazione). Controlli: 189 test OK (2 skip), `ruff` e `git diff --check` puliti, build attacker e `00_prepara.sh` PASS, sanity `dev` con login post-warmup > 0; rigenerazione notturna avviata in background (`results/rigenerazione_fase1.log`), esito da verificare al termine. |

## Stato attuale (2026-12-27)

- **Dati ufficiali v5** (20 asset in `dati.sha256`): `train` 90m, `val` 180m, `test1..3` 75m, `challenge` 15m; versioni v4 e precedenti superate.
- **Valutazione v5 con rilevatori aggiornati (P0–P2):** `01_base` recall 0,2727 (144/198 mancati), 123,22 falsi incidenti/h (fuori budget); `02_char_distribution` 0,5455 (90/198), 0,00 falsi incidenti/h; `03_hybrid` 0,92 (16/198), 0,27 falsi incidenti/h (entro budget), precisione 0,99. Delta hard 0,43 e macro 0,38 significativi; challenge `03_hybrid` 0,71, `01_base` 0,25.
- **Controlli:** 182 test OK (2 skip in locale senza matplotlib; test grafico verificato nel container), `ruff check` e `git diff --check` puliti.
- **Relazione:** `docs/relazione.md`, `results/relazione_compilata.md` e `results/relazione.pdf` (16 pagine); conteggio parole oltre il limite di 4000 (4493), superamento temporaneamente autorizzato dall'utente.
- **Pendenti:** pubblicazione release e verifica end-to-end di `Dockerfile.consegna`/clone pulito (segnaposto `GITHUB_REPO`, `REPO_URL`, `DELIVERY_TAG`); riduzione parole della relazione; Fase 7b in standby.

## Decisioni e deviazioni da ricordare

- **Nginx e log:** `$request_body` con buffer da `config/config.env` basta (D14); log su file regolari perché quelli ufficiali sono symlink a stdout/stderr.
- **Topologia:** due reti interne `internal: true`; Juice Shop non raggiungibile da Locust/attacker.
- **Protocollo dati:** `X-Forwarded-For` con IP simulati dal pool unico; `ip`/`user_agent` esclusi dalle feature; warmup scartato in `dataset.py`; determinismo con seed di config, `n_jobs=1` e ordinamento `(timestamp_utc, request_id)`.
- **Rilevatori:** la progressione deriva dalla sequenza di endpoint delle slide (ex deviazione approvata); `B` e `C` sono ablazioni archiviate in `docs/archivio/backup_b_c.md` (fusione B+C sperimentata e scartata). In `03_hybrid` le soglie sono empiriche per componente con budget ripartito, più componente enumerazione e costo dei nomi di parametro (P0–P2).
- **Rete in valutazione:** Opzione B, `scarica_dati.py` gira dentro `rigenera.sh` e richiede accesso in uscita a GitHub durante `docker run`.
- **Deviazione A15:** congelamento dati v3 in ritardo (~2h17) per sospensione del Mac, confermato dall'utente senza modificare protocollo; dati poi superati dalla v5.
- **Estensioni escluse dalla consegna:** `docs/archivio/note_anomaly_detection.md` resta interno (A12); `.opencode/agents/*.md` restano fuori dalla consegna (A10); Tentativo D (ARIMA) è in standby facoltativo (A3).
