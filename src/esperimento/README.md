# `src.esperimento`

Dominio scientifico dell'esperimento: traffico normale, campagna di attacco,
rilevatori e valutazione. Non è pensato per essere lanciato direttamente
dall'host, ma tramite gli script e i container (oppure con i comandi qui sotto
dalla radice del repository). Parametri e seed arrivano da
`config/config.env` e `config/config.esperimento.env`.

## Sottopacchetti e come si avviano

### `traffico/`

`locustfile.py` viene montato nel container Locust e caricato con
`-f /mnt/locust/locustfile.py`. Si esegue tramite:

```bash
bash scripts/01_genera_traffico.sh <train|cal|test>
```

`train` e `cal` eseguono solo Locust; `test` avvia anche la campagna di attacco
in modalità `completa` (D24). Gli utenti sono in `traffico/traffico_normale/`;
seed, durata e numero di utenti sono gestiti dallo script.

### `attacchi/`

Gira nel container `attacker` durante `bash scripts/02_attacchi.sh <run>`.
Nella run finale `test` `campagna.py` esegue la modalità `completa` (4 fasi con
matrice, 24 challenge e 72 gobuster); le modalità `matrice`, `challenge` e
`generalizzazione` restano disponibili via `ATTACK_MODE`. `varianti.py` e i
wrapper `scripts/attacco/*.sh` sono usati dalla campagna.

```bash
# dentro l'immagine attacker (entrypoint di default)
python /opt/campagna/campagna.py

# singolo gruppo di challenge
python /opt/campagna/challenges.py <url> <ip> <gruppo> [challenge]
```

### `rilevatori/`

Implementa i rilevatori `01_base`, `02_char_distribution` e `03_hybrid`. È una libreria senza CLI: si
esegue indirettamente con la valutazione. Sezione di lettura consigliata:
`comuni.py`, `rilevatore_01_base.py`, `rilevatore_02_char_distribution.py`, `progressione.py`, `enumerazione.py`, `rilevatore_03_hybrid.py`, `rilevatore_04_isolation_forest.py` (quarto rilevatore della matrice, opaco).

### `valutazione/`

Si avvia con:

```bash
python3 -m src.comandi.valuta
```

che chiama `src.esperimento.valutazione.esecuzione.main()` e scrive tabelle ed
esempi in `results/`. Da qui passano anche `dataset.py`, `elaborazione` e la
spiegazione degli allarmi (`src/esperimento/spiegazione.py`).

## Controlli

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```
