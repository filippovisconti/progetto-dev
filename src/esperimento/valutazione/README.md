# Come funziona la valutazione (protocollo D28)

Questo package è l'unico punto del progetto autorizzato a leggere i registri degli
attacchi e delle richieste (`__init__.py`). I rilevatori in
`src/esperimento/rilevatori/` non vedono mai `registro_attacchi_<run>.csv` né
`registro_richieste_<run>.csv`; la verità sugli episodi entra solo qui.

Il protocollo è quello fissato dalla decisione **D28** di `docs/PLAN.md`: la metrica
primaria è il **recall per episodio a un budget comune di falsi incidenti/ora**, non
il numero grezzo di falsi allarmi/ora (che dipende dalla granularità richiesta vs
finestra). Gli allarmi servono a decidere se un episodio è rilevato; gli incidenti
servono a contare i falsi allarmi in modo operativo.

```
data/<run>_nginx.log ──> dataset.load_events ──> eventi normalizzati
data/run_<run>.json  ──> dataset.load_manifest ──> ore normali, profilo, warmup
data/registro_attacchi_<run>.csv  ──┐
data/registro_richieste_<run>.csv ──┴─> caricamento.carica_contesto
                                                │
   train ──> fit/stato rilevatore             │
   cal   ──> candidati + soglie (punto operativo)
   test  ──> allarmi con soglie congelate ────┴─> metriche / bootstrap / tabelle
```

---

## 1. Moduli e responsabilità

| Modulo | Responsabilità |
| --- | --- |
| `dati.py` | Costanti condivise, colonne attese dei CSV, ordine fisso `RILEVATORI_MATRICE`, dataclass `RichiestaAttacco` e `ContestoRun`, classificazione `tipo_episodio`, motivazioni di spiegabilità. |
| `caricamento.py` | Legge i registri, costruisce le richieste d'attacco e il `ContestoRun` riusando la pipeline di `dataset.py`. |
| `incidenti.py` | Raggruppa gli allarmi in incidenti e verifica la copertura di un episodio (richiesta singola o sovrapposizione di finestra). |
| `soglie.py` | Sceglie il punto operativo su `cal` sotto il budget di falsi incidenti/ora e calcola la curva recall–falsi incidenti/ora. |
| `metriche.py` | Metriche D28 di una run (`valuta_run`), riepilogo per tier/famiglia/categoria, aggregazione su più run (`aggrega_run`). |
| `intervalli.py` | Intervalli di confidenza esatti: Garwood per tassi Poisson, Clopper-Pearson per proporzioni. |
| `bootstrap.py` | Bootstrap appaiato a cluster per ciclo degli episodi difficili (stima descrittiva, senza soglie di accettazione). |
| `compatibilita.py` | Metriche storiche D22 senza prefissi IP, usate da sweep e tabelle; helper di lettura e di spiegabilità. |
| `esecuzione.py` | Orchestrazione completa della valutazione e entrypoint CLI (`python3 -m src.esperimento.valutazione.esecuzione`). |
| `tabelle_valutazione.py` | Tabelle di valutazione, precisione e bootstrap in prosa in `results/`. |
| `tabelle_confronto.py` | Confronti per difficoltà, richiamo alla figura famiglie, challenge, `gobuster`, figura e didascalie LaTeX. |
| `qualita_run.py` | Controllo qualità della run `test` in `results/qualita_run.md`: copertura episodi, risposte 5xx/timeout, durata e warmup (informativo, non è un gate). |
| `esempi.py` | Selezione degli allarmi rappresentativi e scrittura di `results/allarmi_esempi.md`. |
| `grafici.py` | Grafici vettoriali `results/confronto_punti_operativi.pdf` e `results/confronto_famiglie.pdf` (matplotlib). |
| `grafici_elusione.py` | Grafici radar vettoriali `results/elusione_recall.pdf` e `results/elusione_falsi_incidenti.pdf` (matplotlib). |
| `spiega.py` | CLI `python3 -m src.esperimento.valutazione.spiega`: spiega un singolo allarme di una run. |
| `diagnostica_traffico.py` | CLI informativa `python3 -m src.esperimento.valutazione.diagnostica_traffico`: rappresentatività del traffico normale tra `train`/`cal`/`test`. |
| `elusione.py` | Esperimento offline di rotazione IP e diluizione temporale, con radar e sintesi in `results/elusione.md`. |
| `sweep_parametri.py` | Sweep degli iperparametri e del budget di falsi incidenti/ora su `train`/`cal`/`test` con contesti completi e metriche D28 ufficiali (`valuta_run`+`aggrega_run`+`metriche_per_tipo`), CSV, PDF vettoriali e tabella riepilogativa. |

---

## 2. Dati e verità di una run

### Colonne attese

- `COLONNE_ATTACCO` (in `dati.py`): `id_episodio`, `inizio_utc`, `fine_utc`,
  `ip_attaccante`, `strumento`, `tipo_attacco`, `categoria_owasp`, `bersaglio`,
  `famiglia`, `difficolta`, `user_agent`.
- `COLONNE_RICHIESTE`: `timestamp_utc`, `ip`, `metodo`, `path`, `user_agent`.

La verità di un episodio nella run di test viene classificata da `tipo_episodio`:
`strumento == "challenges"` → `challenge`, `strumento == "gobuster"` → `gobuster`,
altrimenti `matrice`. L'ordine di difficoltà è `ORDINE_DIFFICOLTA =
("facile", "media", "difficile")`.

### `caricamento.py`

- `carica_registro_attacchi(run, base, config)`: legge
  `registro_attacchi_<run>.csv` con le colonne attese; solleva errore esplicito se
  manca intestazione o colonne.
- `carica_registro_richieste(run, base, config)`: legge
  `registro_richieste_<run>.csv`.
- `_ua_episodio(run, episodio)` costruisce lo UA univoco
  `cyberai-attack/<run>/<id_episodio>`; non esiste più alcun prefisso IP come
  criterio di attribuzione.
- `_costruisci_richieste_attacco` fa da **verifica di coerenza** tra log e registro:
  conta le righe per `(ip, metodo, path, user_agent)` (senza timestamp, perché
  l'orologio del client/proxy e quello di Nginx possono differire di secondi),
  controlla che ogni UA d'episodio sia nel registro attacchi, che l'UA sia
  univoco nella run e che l'IP coincida con `ip_attaccante`; le differenze
  mancanti/extra del registro sono segnalate come avviso su stderr e non bloccano
  la valutazione (le richieste vengono prese dal log). Restano errori UA/IP
  invalidi o duplicati.
- `carica_contesto(run, root, config, con_attacchi=True)`: carica eventi con la
  **stessa pipeline** di `dataset.load_events`, manifest e ore normali; se
  `con_attacchi=True` aggiunge episodi e richieste. Con `con_attacchi=False`
  non legge alcun registro attacchi (usato da `spiega.py`).

`ContestoRun` contiene `run`, `eventi`, `manifest`, `ore` (ore normali), `episodi`
e `richieste`.

---

## 3. Matching per singolo episodio e incidenti (`incidenti.py`)

### Regole di copertura

- **Allarme per richiesta** (`01_base`, payload di `02`/`03`): l'allarme copre
  l'episodio se il suo `request_id` coincide con una richiesta d'attacco
  dell'episodio e l'IP è lo stesso. Il `request_id` è il criterio stretto; il
  timestamp da solo non basta.
- **Allarme a finestra** (progressione, rate, enumerazione): l'allarme copre
  l'episodio se la finestra `[finestra_start, finestra_end]` si sovrappone
  all'intervallo dell'episodio (o a una richiesta d'attacco in esso) e l'IP è lo
  stesso.
- Un episodio è **rilevato** appena un allarme lo copre; non serve coprire tutte
  le richieste. Il ritardo è la distanza tra il primo allarme utile e l'inizio
  dell'episodio (o la richiesta coperta).

Le richieste d'attacco possono comparire sia nel log Nginx sia nel registro
richieste; il matching usa il `request_id` del log e l'IP solo per raggruppare.

### Incidenti

`raggruppa_incidenti(allarmi, gap_sec)` fonde in un unico incidente gli allarmi
dello stesso IP con distanza temporale tra allarmi consecutivi **≤
`INCIDENT_GAP_SEC`** (default 300 s, da `src/esperimento/impostazioni.py`). Un
incidente è **vero** se contiene almeno un allarme che copre un episodio (o una
richiesta d'attacco); altrimenti è **falso**. Un attacco che genera molti allarmi
ravvicinati conta come un incidente, non molti.

---

## 4. Punto operativo e soglie (`soglie.py`)

Il punto operativo viene scelto **solo su `cal`** e poi congelato su `test`:

1. Si prepara lo stato del rilevatore su `train` (fit, statistiche normali).
2. Si generano su `cal` i candidati grezzi (allarmi con score, senza soglia).
3. Per ogni rilevatore si sceglie la **soglia più bassa** (cioè più sensibile) tra
   i candidati di `cal` che tiene i falsi incidenti/ora entro
   `MAX_FALSE_INCIDENTS_PER_HOUR` (default **1.0**).
4. `02_char_distribution` e `04_isolation_forest` hanno una soglia scalare.
   `01_base` non si calibra: usa una regola fissa (`BASE_MAD_K`, default 5.0) e
   dichiara i falsi/ora misurati (`punto_operativo_regola_fissa`).
5. `03_hybrid` ha quattro componenti; il budget di 1 falso incidente/ora è
   ripartito in parti uguali tra i componenti e, se l'unione degli allarmi supera
   comunque il limite complessivo, le soglie vengono alzate di un passo alla volta
   (`_stringi_soglie`) finché il limite rientra.

`_scegli_soglia` usa uno sweep discendente con un albero di Fenwick per aggiornare
incrementualmente il numero di incidenti al variare della soglia: evita di
ricostruire tutti i gruppi a ogni candidato e resta deterministico.

### Curva recall–falsi incidenti/ora

`calcola_curva` ripete la scelta dei percentili di calibrazione elencati in
`CURVA_VAL_PERCENTILE` (default `95,99,99.5,99.9,99.99`), filtra i candidati di
`test` e aggrega con `aggrega_run`. È il supporto per la curva di confronto;
l'orchestrazione principale usa invece il punto operativo scelto a budget fisso.

---

## 5. Metriche (`metriche.py`)

`valuta_run(allarmi, contesto, config)` calcola su una singola run:

- **incidenti**: `incidenti_veri`, `incidenti_falsi`, `falsi_incidenti_ora`
  (`incidenti_falsi / ore`), `falsi_allarmi_ora`, `precision_incidenti`
  (`incidenti_veri / incidenti`) e il suo IC, `falsi_allarmi_per_1000_richieste_normali`.
  Le richieste normali sono `max(0, len(eventi) - richieste_attacco_log)`; il
  conteggio dei falsi non esclude richieste d'attacco, così nessuna richiesta
  d'attacco esce dai falsi.
- **episodi**: `episodi_rilevati`, `episodi_non_rilevati`, `episodi_totali`,
  `recall_episodio` con IC Clopper-Pearson, recall e conteggi per tier
  (`facile`/`media`/`difficile`), per famiglia, per categoria OWASP, per tipo di
  attacco; in più il dettaglio per episodio (`episodi_valutati`) usato da
  bootstrap e tabelle.
- **ritardo**: `ritardo_medio`, `ritardo_mediano`, `ritardo_p95` (secondi) sugli
  episodi rilevati.
- **spiegabilità**: `spiegabilita` da `dati.py` (testo del motivo).

`_riepilogo_episodi` calcola percentili con interpolazione lineare (stessa
definizione di `numpy.percentile`) senza dipendere da NumPy.

`metriche_per_tipo(metriche, tipo, config)` ricalcola solo il riepilogo episodi
per un sottoinsieme (`challenge`, `gobuster`, `matrice`), tenendo incidenti,
falsi e allarmi dell'intera run: così nessuna richiesta d'attacco esce dal
conteggio dei falsi.

`aggrega_run(risultati_run, config)` somma ore, richieste e incidenti su più run
(p.es. più run di test configurate in `RUNS_TEST`), unisce gli episodi ordinati
per `(run, id_episodio)` e ricalcola recall, precision, falsi/ora, intervalli
esatti (`intervallo_poisson` per i tassi, `intervallo_binomiale` per le
proporzioni) e `minuti_per_falso_incidente` (`ore * 60 / incidenti_falsi`, `None`
se non ci sono falsi incidenti). Il livello di confidenza è `BOOTSTRAP_ALPHA`
(default 0.05).

### Intervalli (`intervalli.py`)

- `intervallo_poisson(eventi, ore, alpha)`: IC esatto di **Garwood** per un tasso
  di eventi su ore esposte, con `scipy.stats.chi2.ppf`.
- `intervallo_binomiale(successi, totali, alpha)`: IC esatto di **Clopper-Pearson**,
  con `scipy.stats.beta.ppf`.
- Le CDF e i quantili vengono da `scipy`, fissato in `requirements.txt`: niente
  bisezione o funzioni speciali reimplementate a mano.

Gli intervalli esatti sono preferiti alle approssimazioni normali perché con pochi
eventi (o zero) l'approssimazione normale darebbe limiti invalidi o troppo stretti.

---

## 6. Bootstrap appaiato (`bootstrap.py`)

### Bootstrap

`bootstrap_appaiato(metriche_per_rilevatore, config, ...)` lavora sugli **episodi
difficili** della matrice, appaiati per `(run, id_episodio)`. I cluster sono i
**cicli della matrice**, ricavati dall'`id_episodio` con `_CICLO_RE`: episodi
dello stesso ciclo condividono seed e condizioni e non vanno trattati come
indipendenti. Si ricampionano i cluster con `random.Random(SEED_BOOTSTRAP)`
(default 707) per `BOOTSTRAP_RESAMPLES` (default 2000) ripetizioni; la statistica
è `recall(03_hybrid) - max(recall(altri tre))`. Dagli intervalli bootstrap si
ricavano `ic_inf`, `ic_sup` (percentili `alpha/2` e `1-alpha/2` con la stessa
interpolazione lineare dei punteggi) e `p_value` (frazione di ricampionamenti con
delta ≤ 0, arrotondata a 4 decimali e mostrata come `<0.0001` se sotto la
precisione di visualizzazione). Servono almeno 2 cluster, altrimenti errore
esplicito.

### Bootstrap descrittivo

Il bootstrap non applica soglie di accettazione: la tabella riporta delta e
intervallo come stime descrittive del confronto tra `03_hybrid` e il migliore tra
`01_base`, `02_char_distribution` e `04_isolation_forest`.

---

## 7. Orchestrazione (`esecuzione.py`)

`esegui_valutazione(config=None, root=None)` è la pipeline completa:

1. `prepara_train_cal(cfg, base)` carica `train` e `cal` aggregati e il contesto
   `cal` **senza richiedere registri attacchi** (`con_attacchi=False`): la
   calibrazione avviene solo su traffico normale.
2. Per ogni rilevatore in `RILEVATORI_MATRICE` (ordine fisso: `01_base`,
   `02_char_distribution`, `03_hybrid`, `04_isolation_forest`):
   - `prepara_rilevatore` costruisce lo stato su `train` e il punto operativo su
     `cal` (`scegli_punto_operativo` o `punto_operativo_regola_fissa`);
   - su ogni run di `RUNS_TEST` si generano i candidati di test con lo stato e le
     soglie congelati (`punteggi_test` / `allarmi_per_contesti`);
   - si calcolano le metriche D28 (`valuta_run`, `metriche_per_tipo`) per test,
     gobuster e challenge.
3. Si calcola il bootstrap appaiato sugli episodi difficili come stima
   descrittiva, senza verifiche di accettazione.
4. `scrivi_tabelle_valutazione` scrive le tabelle principali; poi
   `scrivi_bootstrap_appaiato`, `scrivi_tabelle_confronto`,
   `genera_esempi_allarmi`.
5. `main()` invoca anche `disegna_confronto_punti_operativi` (se matplotlib è
   disponibile) e stampa il bootstrap e `tabella_valutazione`.

I rilevatori senza `punteggi` (ossia `01_base`) non producono candidati di
calibrazione: la loro voce di curva è gestita da `_voce_curva_senza_candidati`.

---

## 8. Compatibilità e metriche storiche (`compatibilita.py`)

Il modulo mantiene le metriche storiche D22 senza i vecchi prefissi IP:

- `_run_predefinita(cfg, run)` usa la prima run di `RUNS_TEST` se non è indicata
  una run esplicita (niente più `"test"` cablato).
- `carica_registro(...)` e `_conteggi_valuta(...)` leggono i registri con la
  pipeline di `caricamento.py`.
- `falsi_allarmi_per_ora`, `recall_per_episodio`, `ritardo_medio` sono usate da
  `sweep_parametri.py` e dalle tabelle di confronto.
- `spiegabilita(nome_modulo)` restituisce `(spiegabile, motivo)` da
  `_SPIEGABILITA` in `dati.py`.
- `valuta(...)` è l'helper che `sweep_parametri.py` usa per ottenere in un colpo
  solo metriche e dettagli su una run, inclusi falsi incidenti/ora e recall per
  difficoltà (`dettagli=True`).

Lo sweep raccoglie una riga per valore con `falsi_allarmi_ora`,
`falsi_incidenti_ora`, `recall_episodio` e recall per difficoltà; per il budget
`MAX_FALSE_INCIDENTS_PER_HOUR` ricalibra il punto operativo su `cal` a ogni valore
e scrive anche `results/sweep_punti_operativi.md`.

Queste funzioni esistono per continuità con le tabelle storiche e per lo sweep;
la metrica ufficiale resta quella a incidenti di `metriche.py`.

---

## 9. Tabelle, grafici ed esempi

### File prodotti in `results/`

| File | Contenuto |
| --- | --- |
| `tabella_valutazione.md` | Tabella principale per rilevatore (nome esplicito): soglie adottate, ore esposte (h), falsi incidenti/ora con IC e conteggio falsi/totale incidenti, tasso in calibrazione, recall episodi con mancati/totale e IC, ritardo medio/mediano/p95 in secondi (`n.d.` senza episodi rilevati) e nota unica di metodo. |
| `tabella_precisione.md` | Precisione sugli incidenti (con IC e veri/totale), precisione sugli allarmi (veri/allarmi), falsi allarmi/1000 richieste normali (falsi/normali), falsi allarmi/ora con IC e conteggio, con nota di metodo. |
| `bootstrap_appaiato.md` | Delta osservato e intervallo bootstrap per il confronto difficile (stima descrittiva). |
| `confronto_difficolta.md` | Confronto per difficoltà degli episodi, con nota su quota di recall e unità dei falsi allarmi/ora. |
| `confronto_famiglie.md` | Richiamo alla figura vettoriale `confronto_famiglie.pdf` con il recall per famiglia di attacco. |
| `confronto_challenge.md` | Esiti sulle challenge, con nota su IC esatto e conteggi rilevati/totale. |
| `confronto_gobuster.md` | Riepilogo episodi gobuster, con note su IC, conteggi, unità e `n.d.` quando il ritardo non è applicabile. |
| `confronto_figura.md` | Didascalia e riferimento alla figura vettoriale. |
| `confronto_punti_operativi.pdf` | Grafico delle prestazioni al punto operativo per difficoltà (matplotlib). |
| `qualita_run.md` | Copertura di episodi attesi/eseguiti/mancanti per matrice, challenge e gobuster, risposte 5xx/timeout, durata e finestra warmup; non modifica i dati e non è un gate. |
| `allarmi_esempi.md` | Esempi spiegati: criteri di selezione deterministici e distinzione tra verità di riferimento (solo per selezione/visualizzazione) e spiegatori/rilevatori che non leggono i registri; un allarme per tipo (fino a dieci tipi in ordine alfabetico) e tre falsi allarmi. |

I nomi e i percorsi dei file sono quelli scritti da `tabelle_valutazione.py`,
`tabelle_confronto.py`, `qualita_run.py`, `esempi.py`, `grafici.py` ed
`esecuzione.py` in `RESULTS_DIR`.

### Formattazione

Tabelle ed esempi usano `src/esperimento/formattazione.py`:

- metriche, tassi, punteggi e soglie: 2 decimali (`formatta_metrica`);
- p-value, probabilità e parametri di smoothing: 4 decimali con `<0.0001` sotto la
  precisione di visualizzazione (`formatta_probabilita`), compreso lo zero esatto
  di un bootstrap finito, che non significa probabilità nulla;
- `None` → `—`, booleani → `sì`/`no`.

### Grafici (`grafici.py`)

`disegna_confronto_famiglie(risultati, config, base)` disegna il recall per famiglia
di attacco e salva `results/confronto_famiglie.pdf`; `disegna_confronto_punti_operativi(risultati, config, base)` disegna per i quattro
rilevatori della matrice le serie di recall per difficoltà e salva
`results/confronto_punti_operativi.pdf`. Se `matplotlib` non è installato, la
chiamata viene saltata da `esecuzione.main()` con un messaggio, mentre la
didascalia di `confronto_figura.md` viene comunque scritta.

### Esempi (`esempi.py` e `rilevatori/spiegazione.py`)

`genera_esempi_allarmi(risultati, test_contexts, cfg, base)` raccoglie gli allarmi
di test e seleziona gli esempi con `seleziona_esempi`:
- un allarme per ogni tipo di attacco presente, fino a dieci tipi in ordine
  alfabetico (`N_ESEMPI_ATTACCO = 10`);
- i primi tre falsi allarmi (`N_FALSI_ESEMPI = 3`) in ordine deterministico.

Ogni esempio riporta timestamp, IP, richiesta, feature che hanno contribuito,
confronto col riferimento normale e frase in italiano. Il file è scritto in
`results/allarmi_esempi.md`.

---

## 10. Spiegazione di un singolo allarme (`spiega.py`)

Entrypoint: `python3 -m src.esperimento.valutazione.spiega`.

- Ricarica gli eventi della run e ricalcola gli allarmi con lo stesso stato e
  punto operativo della valutazione; **non legge il registro attacchi**
  (`carica_contesto(..., con_attacchi=False)`).
- Opzioni: `--run`, `--rilevatore` (uno dei quattro), `--indice` oppure
  `--request-id`, e `--elenco` per l'elenco compatto degli allarmi con gli indici.
- Se `--request-id` è ambiguo (più allarmi sullo stesso `request_id`) chiede di
  usare `--indice`.
- Stampa la spiegazione del singolo allarme con campi tempo, IP, richiesta,
  feature, riferimento e frase.

Vedi anche `src/esperimento/rilevatori/spiegazione.py` nel README superiore per la logica di
formattazione.

---

## 11. Diagnostica rappresentatività del traffico (`diagnostica_traffico.py`)

Entrypoint: `python3 -m src.esperimento.valutazione.diagnostica_traffico`.

- Stampa Markdown su stdout (nessun file scritto) confrontando `train`, `cal` e
  la porzione normale di `test` (richieste d'attacco escluse via episodi/UA del
  contesto).
- Metriche: eventi/durata/rate, finestre da 1 minuto per IP con quantili e quota
  attive/vuote, sessioni (`PROGRESSIONE_SESSION_GAP_SEC`), path/metodi, valori
  distinti dei parametri query, classi di status e stabilità prima/seconda metà.
- Puramente informativa: nessun gate né exit code diverso da zero per
  differenze tra run; errore solo se i file mancano.

## 12. Comandi e test

```bash
# Valutazione completa D28 (scrive tabelle, esempi e bootstrap; grafico se matplotlib)
python3 -m src.esperimento.valutazione.esecuzione

# Spiega un singolo allarme di una run
python3 -m src.esperimento.valutazione.spiega --run test --rilevatore 01_base --indice 2
python3 -m src.esperimento.valutazione.spiega --run test --rilevatore 03_hybrid --elenco

# Diagnostica informativa del traffico normale (Markdown su stdout)
python3 -m src.esperimento.valutazione.diagnostica_traffico

# Solo bootstrap tramite API
python3 -c "from src.esperimento.valutazione.esecuzione import esegui_valutazione; \
from pathlib import Path; r=esegui_valutazione(root=Path('.')); print(r['bootstrap'])"
```

Prerequisiti: log, manifest e registri delle run configurate in
`config/config.env` (`RUNS_TRAIN`, `RUNS_CAL`, `RUNS_TEST`), più `matplotlib` solo
per il PDF. I test del package sono in `tests/test_fase6_valutazione.py`,
`tests/test_spiega.py`, `tests/test_grafici.py` e coprono matching, incidenti,
punto operativo, intervalli, bootstrap, tabelle e spiegazione.

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```
