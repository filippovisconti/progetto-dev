# `src.comandi`

Entrypoint CLI sottili del progetto. Ogni modulo delega a un'implementazione in
`src/admin/` o `src/esperimento/valutazione/` e si lancia dalla radice del
repository con `python3 -m`. Non accettano argomenti; parametri e percorsi
arrivano da `config/config.env` e `config/config.esperimento.env`.

## Comandi

```bash
# Scarica gli asset della release e verifica dati.sha256
python3 -m src.comandi.scarica_dati

# Esegue rilevatori e valutazione D28/D22, scrive tabelle, grafico ed esempi in results/
python3 -m src.comandi.valuta

# Sweep dei parametri e figure (richiede matplotlib)
python3 -m src.comandi.sweep_parametri

# Compila docs/relazione.md nei documenti generati
python3 -m src.comandi.compila_relazione

# Verifica il limite di parole della relazione compilata
python3 -m src.comandi.conteggio
```

## Ordine tipico

`scarica_dati` → `valuta` → (`sweep_parametri`) → `compila_relazione` →
`conteggio`. È la stessa sequenza orchestrata da `scripts/04_rigenera.sh`;
questi moduli servono per eseguire un singolo passo o dentro il container di
valutazione (`cyberai-valutazione:local`).
