# Log delle fasi

Registro cronologico dello stato di avanzamento del progetto.
Ogni voce riporta: fase, data, esito del controllo di uscita ed eventuali deviazioni.

| Fase | Stato | Data | Esito / Note |
|---|---|---|---|
| **Fase 0 — Preparazione** | Chiusa | 2026-12-18 | T0.1–T0.5 completati. Digest `linux/amd64` verificati e fissati in `config.env` (Juice Shop `v20.5.0`, Python `3.13.18`, Nginx `1.27.5`, Locust `2.48.0`); wheel Python 3.13 verificati (`numpy==2.5.3`, `pandas==3.0.6`, `psutil==7.2.2`, `scikit-learn==1.9.1`, `scipy==1.18.1`, `requests==2.34.2`); versioni strumenti `attacker` fissate (`ffuf` `2.3.0` + SHA-256, `Nikto` `2.6.1`, `sqlmap` `1.10.12`). Scheletro repo, `.gitattributes`, `.gitignore`, `AGENTS.md` e subagenti `.opencode/agents/` creati. |
| **Fase 1 — Ambiente** | Chiusa | 2026-12-19 | T1.1–T1.4 chiusi. Stack su due reti `internal: true`: `lab_net` (nginx, locust, attacker) e `shop_net` (juice-shop, nginx); juice-shop non raggiungibile da locust/attacker. `scripts/00_prepara.sh` implementato: pull e verifica `linux/amd64` delle 4 immagini, piano B njs, confronto `nginx/nginx.conf` ↔ `config.env` (subnet, listen, `real_ip_header`, buffer/byte, max body, access log), build `cyberai-valutazione:local` con build-arg `PYTHON_SLIM_IMAGE`, salto esplicito attacker finché `Dockerfile.attacker` è vuoto (T3.1). `docker-compose.yml` rivisto: rimosso `command` Locust (D20). Controllo di uscita PASS: 10/10 richieste nel log, 0 JSON non validi, tutti i campi e IP `X-Forwarded-For`; 4 POST con body loggato (43, 57, 4135, 135211 caratteri; oltre buffer risposta 413 ma body presente). |
| **Fase 2 — Traffico normale** | In attesa | — | Pronta per partire (Fase 1 chiusa). |
| **Fase 3 — Attacchi e registro** | In attesa | — | Richiede chiusura Fase 1. |
| **Fase 4 — Dataset e impronte** | In attesa | — | Richiede chiusura Fasi 2 e 3. |
| **Fase 5 — Quattro tentativi** | In attesa | — | Richiede chiusura Fase 4. |
| **Fase 6 — Valutazione** | In attesa | — | Richiede chiusura Fase 5. |
| **Fase 7 — Spiegazione allarmi** | In attesa | — | Richiede chiusura Fase 6. |
| **Fase 7b — Elusione** | Estensione facoltativa | — | In standby finché il nucleo non è completo (D23). |
| **Fase 8 — Riproducibilità** | In attesa | — | Richiede chiusura Fasi 4–7. |
| **Fase 9 — Relazione** | In attesa | — | Richiede chiusura Fase 8. |

## Deviazioni e decisioni registrate
- **D14 / A2:** `nginx/nginx.conf` parte con `$request_body`, `escape=json` e `client_body_buffer_size 128k`; `njs` (`ngx_http_js_module.so`) resta pronto come piano B in base all'esito di T1.4.
- **IP simulati e metadati:** adozione di `X-Forwarded-For` (`set_real_ip_from` sulla subnet interna Docker) per distinguere gli utenti virtuali Locust e `attacker`; `ip` e `user_agent` esclusi dalle feature dei modelli.
- **Warmup:** registrazione dinamica degli account su Juice Shop dentro `WARMUP_DURATION`, scartata poi in `src/dataset.py`.
- **Rete container di valutazione:** Opzione B — `scarica_dati.py` gira in `rigenera.sh` (richiede accesso in uscita a GitHub durante `docker run`).
- **Determinismo tra PC diversi:** `n_jobs=1` per `IsolationForest`, ordinamento deterministico `(timestamp_utc, request_id)` e tempi di calcolo esclusi dal confronto di uguaglianza esatta.
- **Decisioni D15–D21 (2026-12-18):** attacchi solo nella run di test e in parallelo al traffico normale; manifest `results/run_<run>.json` e copia dei log per run; `X-Forwarded-For` in ogni strumento di attacco; repo pubblico di sviluppo e repo nuovo per la consegna; Dockerfile di consegna con `git clone` al tag `consegna`; override di Locust passati dallo script; pool di IP attaccante `10.55.2.10–20` (`ATTACKER_IP=10.55.2.10` sostituito da `ATTACKER_IP_PREFIX/START/END` in `config.env`).
- **config.env modificato:** rimosso `ATTACKER_IP`, aggiunti `ATTACKER_IP_PREFIX/START/END`, `ATTACK_START_DELAY_PROD/DEV`, `ATTACK_END_MARGIN_PROD/DEV`, `VERIFY_IP`, `DELIVERY_TAG`, `CLIENT_MAX_BODY_SIZE`, `NGINX_ACCESS_LOG` e `MAX_FA_PER_HOUR`; `scripts/verifica_t14.py` usa `VERIFY_IP`, `TARGET_HOST` e `NGINX_ACCESS_LOG`.
- **T1.4 / A2 (2026-12-18): PASS.** 10/10 richieste nel log con tutti i campi e IP di verifica; `$request_body` integro su tutti i POST (43, 57, 4135 e 135211 caratteri; il payload oltre buffer risponde 413 dal backend ma il body compare nel log). `njs` non serve.
- **A3 chiusa (2026-12-18):** nucleo a quattro tentativi (0, A, B, C); Tentativo D (ARIMA) escluso e lasciato come estensione facoltativa in standby.
- **Ambiente macOS arm64:** Docker Engine `29.10.1`, `5` CPU, RAM Docker Desktop `8320098304` byte (~7.75 GiB), macOS `27.2.1` (sezione 2b di `PLAN.md` aggiornata).
- **Log Nginx su file regolari:** `access.log`/`error.log` dell'immagine ufficiale sono symlink a `/dev/stdout` e `/dev/stderr`, quindi `docker exec cat` resta bloccato e il volume `nginx_logs` non conteneva file. `nginx.conf` ora scrive `/var/log/nginx/access.jsonl` e `/var/log/nginx/error.txt`.
- **Decisioni D22–D24 e override D19 (2026-12-18):** scelta del modello con budget falsi allarmi/ora (`MAX_FA_PER_HOUR`) poi recall; elusione per replay del test pubblicato con moltiplicatore; `01_genera_traffico.sh test` orchestra Locust e campagna; il Dockerfile di consegna (`Dockerfile.consegna`) è inviato al docente via email e all'avvio clona il repo al tag `consegna`, installa i requirements e lancia `rigenera.sh`.
- **Chiusura Fase 1 (2026-12-19):** topologia a due reti interne per rispettare T1.1 (solo Nginx raggiungibile dagli altri servizi): `lab_net` (nginx, locust, attacker, subnet `DOCKER_INTERNAL_SUBNET`) e `shop_net` (juice-shop, nginx, subnet nuova `DOCKER_BACKEND_SUBNET=172.29.0.0/16`). Aggiunti in `config.env` `DOCKER_BACKEND_SUBNET`, `VALUTAZIONE_IMAGE`, `ATTACKER_IMAGE`; `Dockerfile` prende l'immagine base da `--build-arg PYTHON_SLIM_IMAGE` (niente digest cablati, D2/D6); aggiunti `.dockerignore` (esclude `.git`, `data`, `results`, cache Python) e `.gitattributes` (P8); `.gitignore` esteso a `data/*`, `results/*` (con `.gitkeep`) e `registro_attacchi.csv`. `verifica_t14.py` richiede la rete `*lab_net` e conta errore una POST con body vuoto. `README.md` creato con i passi manuali della Fase 1 e segnaposto per le fasi successive. Build attacker rimandata a T3.1 (file ancora vuoto).
