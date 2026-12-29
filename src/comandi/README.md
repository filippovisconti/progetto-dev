# `src.comandi` — entrypoint CLI

Entrypoint CLI sottili del progetto. Ogni modulo delega a un'implementazione in
`src/admin/` o `src/esperimento/` e non contiene logica propria; vanno lanciati
come moduli dalla **radice del repository** (`python3 -m ...`), perché
importano `src.*` e leggono `config/config.env` e i percorsi relativi.

## Tabella comando → implementazione → output

| Comando | Implementazione | File prodotti | Opzioni / prerequisiti |
| --- | --- | --- | --- |
| `python3 -m src.comandi.valuta` | `src.esperimento.valutazione.esecuzione.main` | `results/tabella_valutazione.md`, `tabella_precisione.md`, `criteri_accettazione.md`, `bootstrap_appaiato.md`, `confronto_difficolta.md`, `confronto_famiglie.md`, `confronto_challenge.md`, `confronto_gobuster.md`, `confronto_figura.md`, `allarmi_esempi.md`; `confronto_punti_operativi.pdf` se `matplotlib` è installato | Nessun argomento. Serve il dataset delle run in `RUNS_TRAIN`/`RUNS_CAL`/`RUNS_TEST` (log, manifest; registri attacchi/richieste per `test`). Stampa criteri e tabella principale. |
| `python3 -m src.comandi.elusione` | `src.esperimento.elusione.main` | `results/elusione.md` | Nessun argomento. Stessi dati delle run; esperimento offline deterministico (rotazione IP e diluizione temporale). |
| `python3 -m src.comandi.spiega` | `src.esperimento.valutazione.spiega.main` | Solo stdout (nessun file) | `--run <run>`, `--rilevatore <nome>` (`01_base`, `02_char_distribution`, `03_hybrid`, `04_isolation_forest`) e, in alternativa, `--indice <n>` o `--request-id <id>`; `--elenco` mostra l'elenco compatto con gli indici. Non legge i registri attacchi. Ricalcola gli allarmi con lo stesso punto operativo della valutazione. |
| `python3 -m src.comandi.sweep_parametri` | `src.admin.sweep_parametri.main` | `results/sweep_<modulo>_<parametro>.csv` e `.png` | Nessun argomento. Serve il dataset delle run e `matplotlib` (per i PNG); le griglie sono `SWEEP_*` in `config/config.env`/`impostazioni.py`. |
| `python3 -m src.comandi.scarica_dati` | `src.admin.scarica_dati.main` | File verificati in `data/` e `results/` | Nessun argomento. Serve `dati.sha256` (`CHECKSUM_FILE`), `GITHUB_REPO` valorizzato (non il segnaposto), `RELEASE_TAG` e accesso HTTPS a GitHub Releases. I nomi devono corrispondere ai pattern di `config/config.env`. |
| `python3 -m src.comandi.compila_relazione` | `src.admin.compila_relazione.main` | `results/relazione_compilata.md` | Nessun argomento. Serve `docs/relazione.md` con marcatori `<!-- TABELLA: ... -->` / `<!-- TABELLA_ORIZZONTALE: ... -->` e i file referenziati in `results/`. |
| `python3 -m src.comandi.conteggio` | `src.admin.conteggio.main` | Solo stdout (`parole/limite`), exit code 1 se supera il limite | Argomento opzionale `<percorso>` (default `results/relazione_compilata.md`). Rimuove commenti HTML e appendice/riferimenti; limite `MAX_REPORT_WORDS`. |

## Esempi

```bash
# Esegue rilevatori e valutazione sulla run di test, scrive tabelle, grafico ed esempi in results/
python3 -m src.comandi.valuta

# Esperimento offline di elusione (rotazione IP e diluizione temporale), scrive results/elusione.md
python3 -m src.comandi.elusione

# Sweep dei parametri dei rilevatori attivi (CSV e PNG in results/)
python3 -m src.comandi.sweep_parametri

# Scarica e verifica il dataset della release
python3 -m src.comandi.scarica_dati

# Compila docs/relazione.md con i risultati e controlla il limite di parole
python3 -m src.comandi.compila_relazione
python3 -m src.comandi.conteggio

# Spiega un singolo allarme di una run (non esporta frasi per tutti gli allarmi)
python3 -m src.comandi.spiega --run test --rilevatore 01_base --elenco
python3 -m src.comandi.spiega --run test --rilevatore 01_base --indice 2
python3 -m src.comandi.spiega --run test --rilevatore 01_base --request-id <id>
```

## Strumenti senza wrapper in `src/comandi`

Gli strumenti operativi di `src/admin/strumenti/` si invocano direttamente
(usati dagli script in `scripts/`):

```bash
python3 -m src.admin.strumenti.confronta_nginx
python3 -m src.admin.strumenti.verifica_log
python3 -m src.admin.strumenti.manifest_traffico <durata|crea|attendi|scadenza|finalizza> ...
```

`attendi_nginx.py` è passato via stdin a un container effimero, non lanciato
con `python3 -m`.

## Ordine tipico della pipeline

```
scarica_dati → valuta → (sweep_parametri) → compila_relazione →
conteggio → PDF
```

`elusione` e `spiega` sono passi separati: `elusione` dopo `valuta` (o in
parallelo, usa gli stessi train/cal/test), `spiega` quando serve capire un
singolo allarme. `docs/PLAN.md` e `scripts/README.md` descrivono l'intero
flusso con Docker; questi moduli servono per eseguire un singolo passo
dall'host o dentro il container di valutazione.

Dettagli delle implementazioni: [`src/admin/README.md`](../admin/README.md),
[`src/esperimento/README.md`](../esperimento/README.md) e
[`src/esperimento/valutazione/README.md`](../esperimento/valutazione/README.md).
