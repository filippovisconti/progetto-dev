# `src.admin`

Moduli di supporto amministrativo e report. Di norma non si lanciano
direttamente: gli entrypoint pubblici sono in `src/comandi/` (e quindi in
`scripts/04_rigenera.sh`). Il comando va eseguito dalla radice del repository.

## Tramite `src.comandi`

- `src/admin/scarica_dati.py` → `python3 -m src.comandi.scarica_dati`
- `src/admin/sweep_parametri.py` → `python3 -m src.comandi.sweep_parametri`
- `src/admin/compila_relazione.py` → `python3 -m src.comandi.compila_relazione`
- `src/admin/conteggio.py` → `python3 -m src.comandi.conteggio`

`formattazione.py` contiene solo helper condivisi, senza CLI.

## Strumenti richiamati dagli script

Tutti in `src/admin/strumenti/`, eseguibili con `python3 -m` dalla radice:

```bash
# Confronta config/config.env con deploy/nginx/nginx.conf (usato da 00_prepara.sh)
python3 -m src.admin.strumenti.confronta_nginx

# Durate, manifest e tempi delle run (usato da 01_genera_traffico.sh e 02_attacchi.sh)
python3 -m src.admin.strumenti.manifest_traffico <durata|crea|attendi|scadenza|finalizza> ...

# Verifica log JSON, X-Forwarded-For e body con lo stack già acceso
docker compose -f deploy/docker-compose.yml --env-file config/config.env up -d juice-shop nginx
python3 -m src.admin.strumenti.verifica_log
```

`attendi_nginx.py` non si invoca dall'host: `01_genera_traffico.sh` lo passa
via stdin a un container Python effimero sulla rete interna:

```bash
python - <url> <timeout_sec> <poll_sec> < src/admin/strumenti/attendi_nginx.py
```

`verifiche_log/` contiene l'implementazione interna del controllo T1.4; non ha
un entrypoint separato.
