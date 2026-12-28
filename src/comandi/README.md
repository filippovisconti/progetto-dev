# `src.comandi`

Entrypoint CLI sottili del progetto. Ogni modulo delega a un'implementazione in
`src/admin/` o `src/esperimento/` e si lancia dalla radice del
repository con `python3 -m`. Di norma non accettano argomenti: fanno eccezione
`spiega` (opzioni `--run`, `--rilevatore` e selettore dell'allarme) e `conteggio`
(percorso opzionale come primo argomento). Parametri e percorsi arrivano da
`config/config.env` e `config/config.esperimento.env`.

## Comandi

```bash
# Scarica gli asset della release e verifica dati.sha256
python3 -m src.comandi.scarica_dati

# Esegue rilevatori e valutazione, scrive tabelle, grafico ed esempi in results/
python3 -m src.comandi.valuta

# Valuta il baseline 04_isolation_forest come riferimento di confronto (scrive results/baseline_04.md)
python3 -m src.comandi.valuta_baseline

# Valuta la run di conferma con modelli/soglie congelati (scrive results/generalizzazione_<run>.md e la sintesi per la relazione)
python3 -m src.comandi.valuta_generalizzazione

# Esperimento offline di elusione (rotazione IP e diluizione temporale), scrive results/elusione.md
python3 -m src.comandi.elusione

# Sweep dei parametri e figure (richiede matplotlib)
python3 -m src.comandi.sweep_parametri

# Compila docs/relazione.md nei documenti generati
python3 -m src.comandi.compila_relazione

# Verifica il limite di parole della relazione compilata
python3 -m src.comandi.conteggio

# Spiega un singolo allarme di una run (non esporta frasi per tutti gli allarmi)
python3 -m src.comandi.spiega --run test1 --rilevatore 01_base --elenco
python3 -m src.comandi.spiega --run test1 --rilevatore 01_base --indice 2
```

## Ordine tipico

`scarica_dati` → `valuta` → (`sweep_parametri`) → `compila_relazione` →
`conteggio`. È la stessa sequenza orchestrata da `scripts/04_rigenera.sh`;
questi moduli servono per eseguire un singolo passo o dentro il container di
valutazione (`cyberai-valutazione:local`).
