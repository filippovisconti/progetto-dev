# Attacco e difesa di un'applicazione web

## Domanda di fondo

Un rilevatore di anomalie addestrato soltanto su traffico normale può riconoscere attacchi web? E quanto è facile eluderlo? Per rispondere si costruisce un laboratorio riproducibile: un negozio vulnerabile dietro un proxy, utenti virtuali che generano traffico, una campagna di attacco e alcuni rilevatori addestrati senza vedere alcun attacco. L'idea di fondo è semplice: se il modello impara com'è fatto il traffico legittimo, tutto ciò che se ne discosta può meritare un allarme. La tesi dell'esperimento finale è che il rilevatore migliore non sia quello che vince sugli attacchi facili, ma quello che degrada meno sui difficili. Tutto il laboratorio e l'esperimento sono guidati da `config.env`, unica sorgente dei parametri e dei percorsi dell'esperimento; i valori di consegna del container si fissano invece nel `Dockerfile.consegna`.

## Ambiente

Lo stack gira con Docker Compose sulla piattaforma `linux/amd64` e comprende OWASP Juice Shop (l'applicazione vulnerabile), Nginx (il proxy che registra le richieste), Locust (gli utenti virtuali) e un container `attacker` con gli strumenti di attacco. Le reti sono due, entrambe `internal: true`: Juice Shop e Nginx stanno su una rete chiusa, mentre Locust e l'attaccante vedono solo Nginx sull'altra. Juice Shop non è raggiungibile direttamente e nessun attacco esce verso Internet.

Nginx scrive un log JSON con timestamp UTC, indirizzo IP del client ricavato da `X-Forwarded-For` (con `set_real_ip_from` sulla subnet interna), metodo, URI, stato, byte inviati, user-agent, tempo di richiesta, `request_id` e body (troncato a `MAX_BODY_LOG_BYTES`). `scripts/verifica_log.py` controlla che i campi siano presenti e coerenti. Lo sviluppo avviene su macOS arm in emulazione: più lento, limite noto.

## Traffico e attacchi

Il traffico normale nasce da Locust con tre profili pesati in configurazione — Navigatore, Acquirente e Distratto — che alternano navigazione, acquisti e richieste fuori fuoco. Il warmup iniziale serve a registrare account e popolare il negozio, poi viene scartato. Le run sono distinte: `train` per addestrare, `val` per calibrare le soglie, `test1..3` con seed diversi come insieme di prova e `challenge` per l'appendice delle challenge.

Tutti gli IP vengono da un unico pool (`IP_POOL_CIDR`): utenti normali e attaccanti condividono lo stesso spazio, e gli IP attaccanti hanno una storia benigna. Un pool unico e la storia benigna degli IP attaccanti impediscono che un IP mai visto prima o la mancanza di traffico precedente diventino da soli un indizio: il rilevatore deve basarsi sul comportamento. Né l'IP né lo user-agent sono mai feature dei modelli: l'IP serve solo come chiave di raggruppamento, valutazione e spiegazione, lo user-agent solo ad attribuire le richieste in fase di valutazione.

La campagna parte dal container `attacker` e usa Nikto, ffuf, sqlmap e richieste Python contro il solo Nginx interno. La matrice combina quattro famiglie di attacco (injection, accesso/IDOR, autenticazione, scanning/rate), tre difficoltà (facile, media, difficile) e tre episodi per cella in ogni run di test. Le tre run di test hanno seed indipendenti e i risultati si aggregano, così una singola run o un singolo episodio pesa meno. La difficoltà si modula cambiando leve concrete: path noto o nuovo, payload evidente o codificato, burst o moderato o low-and-slow, e storia benigna dell'IP (generata per facili e medi, condivisa con Locust nei difficili). Ogni episodio forza sugli strumenti lo stesso user-agent univoco `cyberai-attack/<run>/<id>`, e la campagna scrive `registro_attacchi_<run>.csv` e `registro_richieste_<run>.csv`: sono i registri che permettono di sapere quale richiesta appartiene a quale episodio. I rilevatori non li leggono mai.

Nella run `challenge` la campagna esegue anche ventiquattro challenge di OWASP Juice Shop (gruppi configurazione, accesso, autenticazione e injection), trattate come appendice hard separata. Sono state scelte perché risolvibili via HTTP lato server; restano fuori browser/DOM, blockchain, servizi esterni e UI. Il volume di richieste per episodio è letto da `config.env`.

## Rilevatori

I tre rilevatori della matrice principale sono T0 (scarso), A (medio) e l'ibrido (candidato migliore), mentre B e C restano componenti e ablazioni per capire da dove viene il guadagno e non sono i tre confrontati nei criteri. Tutti i rilevatori condividono la stessa pipeline di caricamento (`src/dataset.py`): sanificazione delle sequenze `\xNN`, contatore delle righe malformate, timestamp in UTC, deduplica per `request_id`, ordinamento stabile `(timestamp_utc, request_id)`, scarto del warmup e taglio in finestre di `WINDOW_SIZE_SEC`. Nessun modello usa IP o user-agent come feature, e tutti espongono lo stesso formato di allarme, così la valutazione aggrega senza codice duplicato.

T0 è una regola fissa: misura la lunghezza dell'URI e allarma se si discosta dalla mediana di più di `T0_MAD_K` volte la MAD del training. Mediana e MAD al posto di media e deviazione standard perché sono robuste agli outlier: un attacco non deve allargare la banda che serve a rilevarlo. Resta una baseline diagnostica, non calibrata su `val`.

A modella i caratteri dei parametri secondo Kruegel & Vigna, con smoothing `TA_SMOOTHING_ALPHA` e soglia da `val`: riconosce i payload anomali ma non vede accessi indebiti, IDOR o ritmi di richieste. B è una Isolation Forest su feature aggregate per IP e finestra (`n_jobs=1`, seed da configurazione): coglie anomalie statistiche ma paga in falsi allarmi. La progressione (`C-progressione`) impara dal solo training gli ingressi e i path interni del flusso normale; il suo punteggio è il tempo trascorso in ingresso finché la sessione non ha visitato `C_ORDER_MIN_INTERIOR` endpoint interni distinti. Non usa n-grammi né la semplice novità dei path perché nella campagna realistica i path nuovi non separano bene il normale dall'attacco; la progressione guarda invece la struttura della sessione ed è complementare rispetto al contenuto delle richieste.

L'ibrido fonde tre componenti eterogenei — payload (A), progressione (`C-progressione`) e tasso deviante di finestra — calcolando p-value empirici solo sulla distribuzione di `val` e combinando con il minimo p (massimo dell'evidenza). Si usa min-p e non Fisher: i componenti hanno scale diverse e non sono indipendenti, mentre Fisher assume indipendenza e somma le evidenze; il minimo prende invece la prova più forte e la corregge per confronti multipli con Šidák (`alpha = 1 - (percentile/100)^(1/n)`). I p-value empirici nascono su `val`; il punto operativo dell'ibrido (la soglia sul punteggio) viene poi scelto in valutazione da `scegli_punto_operativo` su `val`, rispettando `MAX_FALSE_INCIDENTS_PER_HOUR`, come per A. Ogni allarme conserva i p-value e i valori grezzi dei tre componenti, che servono alla spiegazione. Anche l'ibrido non legge i registri.

## Valutazione

Il protocollo: addestramento su `train`, calibrazione delle soglie su `val` normale, uso di `test1..3` una sola volta, per non adattare la scelta delle soglie agli attacchi. T0 resta regola fissa; per A e per l'ibrido, `scegli_punto_operativo` sceglie su `val` la soglia più sensibile che rispetta il budget di falsi incidenti/ora (`MAX_FALSE_INCIDENTS_PER_HOUR`), senza mai tarare nulla sul test.

Un episodio è una sessione d'attacco registrata. Un allarme è una segnalazione puntuale (una richiesta) o a finestra. Un incidente è un gruppo massimale di allarmi dello stesso IP la cui distanza tra allarmi consecutivi non supera `INCIDENT_GAP_SEC`; è un incidente vero se contiene almeno una richiesta d'attacco, falso altrimenti. Il recall per episodio vale se almeno un allarme copre una richiesta d'attacco dello stesso episodio (matching puntuale per richiesta o sovrapposizione di finestra): non serve intercettare tutto l'episodio. Il ritardo è il tempo medio dall'inizio dell'episodio al timestamp del primo allarme che lo copre. I falsi incidenti/ora dividono i falsi incidenti per le ore di traffico normale senza warmup, aggregando le tre run di test. Precision a livello di incidente e allarmi per 1000 richieste normali completano il quadro; la colonna D22 (falsi allarmi per ora) resta per continuità ma non decide. La metrica primaria è a incidenti perché l'analista gestisce incidenti, non singoli allarmi ripetuti, e raggrupparli evita di penalizzare più segnalazioni ravvicinate dello stesso attacco.

I criteri D28 chiedono che l'ibrido batta il migliore tra T0 e A sulla difficoltà difficile (margine `MARGINE_HARD_MIN`) e in media sulle difficoltà (`MARGINE_MACRO_MIN`; «macro» è la media dei recall sui tre livelli di difficoltà), non peggiori su facile e media oltre `DEGRADO_MAX`, e rispetti il budget; T0 è diagnostico. La significatività si stima con bootstrap appaiato sugli episodi: si ricampiona lo stesso campione di episodi per entrambi i rilevatori, con seed `SEED_BOOTSTRAP`, `BOOTSTRAP_RESAMPLES` repliche e livello `BOOTSTRAP_ALPHA`, ottenendo intervalli di confidenza e p-value.

Le tabelle sono generate da `src/valutazione.py` e inserite da `src/compila_relazione.py` al posto dei marcatori: nessun risultato è scritto a mano.

<!-- TABELLA: results/tabella_valutazione.md -->

L'ibrido copre tutti i livelli e tutte le famiglie, colma i buchi di A su accesso/IDOR e scanning/rate e soddisfa i criteri; T0 è scarso, A è intermedio. I falsi incidenti dell'ibrido restano contenuti nel budget. Allarmi per 1000 richieste normali e D22 sono più alti per l'ibrido perché i componenti a finestra segnalano anche richieste normali vicine all'attacco, ma il raggruppamento in incidenti li ricompone e la precision a livello di incidente resta alta.

<!-- TABELLA: results/tabella_confronto.md -->

La tabella di confronto riporta la matrice 3×3 rilevatore × difficoltà, il dettaglio per famiglia OWASP, l'esito sulle challenge e la curva per percentile.

## Spiegazione degli allarmi

`src/spiegazione.py` produce, per ogni allarme, timestamp UTC, IP, richiesta, feature che hanno contribuito, valori normali di riferimento, soglia e una frase in italiano semplice. È deterministico e non legge i registri: riceve l'allarme e i valori già calcolati dai rilevatori. `results/allarmi_esempi.md` raccoglie almeno un allarme per ogni tipo d'attacco presente, due falsi allarmi e la dichiarazione esplicita dei tipi senza allarmi. Utile per triage e audit.

<!-- TABELLA: results/allarmi_esempi.md -->

## Limiti

Dati sintetici da un solo laboratorio, non siti reali. La copertura si ferma ai log Nginx, con il body troncato oltre `MAX_BODY_LOG_BYTES`. Gli strumenti e gli attacchi sono un sottoinsieme (Nikto, ffuf, sqlmap, script Python; ZAP escluso; ventiquattro challenge server-side su centoventi, senza browser/DOM, blockchain, servizi esterni o UI; le challenge di security misconfiguration non vengono rilevate). Le soglie sono calibrate su `val` normale, quindi sul test può esserci uno scarto. L'ibrido ha D22 alto e più allarmi per richiesta normale per costruzione dei componenti a finestra, anche se la metrica primaria resta gli incidenti. La granularità temporale è `WINDOW_SIZE_SEC`, con casi limite come sessioni legittime di una sola pagina o un attaccante che imita un utente interno. I tempi di calcolo restano esclusi dal determinismo. Il container di consegna richiede rete in uscita HTTPS in build e avvio; la pubblicazione della release e del repository pubblico è il passo manuale: `GITHUB_REPO` e `RELEASE_TAG` in `config.env` servono alla pubblicazione della release, mentre `REPO_URL` e `DELIVERY_TAG` sono `ENV` di `Dockerfile.consegna` fissati a mano alla pubblicazione.

## Riproducibilità

La release pubblicata (individuata in `config.env` da `GITHUB_REPO` e `RELEASE_TAG`) contiene i log di `train`, `val`, `test1..3` e `challenge`, i manifest `run_<run>.json`, i registri degli attacchi e delle richieste e `dati.sha256`. `scarica_dati.py` scarica gli asset tramite URL HTTPS diretti della release, senza `gh` né autenticazione, verifica ogni byte con SHA-256 e si ferma con errore se qualcosa non corrisponde. `rigenera.sh` esegue solo il download, `python3 -m src.valutazione` (addestramento, scoring, valutazione, tabelle e spiegazione), lo sweep opzionale dei parametri e delle figure con `--figures`, `python3 src/compila_relazione.py`, la conversione PDF con pandoc e xelatex e infine `src/conteggio.py`: non avvia Docker Compose, Locust né l'attaccante.

`Dockerfile.consegna` usa `linux/amd64` con un digest Python fissato e installa git, pandoc, tini e il supporto LaTeX italiano; crea l'utente `lab`, clona il tag `DELIVERY_TAG` da `REPO_URL` (due `ENV` del Dockerfile fissati a mano alla pubblicazione, non chiavi di `config.env`), installa `requirements.txt` con versioni fisse, esegue `rigenera.sh` e monta un volume `results`. Il determinismo deriva da seed e config, ordinamento stabile, `n_jobs=1`, UTC e fine riga LF; i tempi di calcolo non entrano nel confronto. Una run `challenge`, congelata in ritardo dopo una sospensione dell'host (registrata nei documenti), non cambia il metodo.

## Appendici

Comando per generare il PDF:

```bash
pandoc relazione_compilata.md -o results/relazione.pdf --pdf-engine=xelatex -V lang=it --toc --number-sections
```

Rigenerazione completa: `bash rigenera.sh [--figures]`, che esegue a sua volta `python3 scarica_dati.py`, `python3 -m src.valutazione`, `python3 src/compila_relazione.py`, la conversione PDF e `python3 src/conteggio.py` (aggiungendo `python3 -m src.sweep_parametri` se è richiesto `--figures`).

## Riferimenti

- OWASP Juice Shop (progetto didattico OWASP).
- OWASP Top 10:2025.
- Kruegel & Vigna, *Anomaly Detection of Web-based Attacks*, 2003.
- Repository del progetto: `PLAN.md`, `config.env`, `docs/log_fasi.md`.
