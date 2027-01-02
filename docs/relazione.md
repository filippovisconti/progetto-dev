---
title: "Attacco e difesa di un'applicazione web"
author: "Filippo Visconti"
---

# Sintesi

Questo esperimento studia se rilevatori addestrati solo sul traffico normale possano riconoscere attacchi web simili al comportamento legittimo per contenuto, percorsi e ritmo, contenendo i falsi allarmi e rendendo spiegabili le decisioni. Il laboratorio isola OWASP Juice Shop dietro Nginx, e il log del proxy costituisce l'unica fonte dei dati per i rilevatori, mentre i registri della campagna di attacco vengono impiegati solo in sede di valutazione.

Sono stati confrontati quattro rilevatori, ovvero `01_base` sulla lunghezza degli URI, `02_char_distribution` sulla distribuzione dei caratteri, `03_hybrid`, che combina un controllo per richiesta sui parametri di query e body (payload, lo stesso del rilevatore 02) con segnali su finestre di un minuto (progressione, tasso ed enumerazione), e `04_isolation_forest` su caratteristiche aggregate per IP in finestre di un minuto. Il traffico è generato tramite tre run separate, nelle quali i modelli apprendono su `train`, le soglie si calibrano su `cal` e restano congelate su `test` per la valutazione delle prestazioni dei rilevatori, senza che alcuna etichetta di attacco entri nell'addestramento. La valutazione misura recall, falsi incidenti/ora, ritardi e intervalli, insieme a prove "offline" di elusione che alterano artificialmente il traffico generato con rotazione IP e diluizione temporale, e il risultato è un confronto riproducibile e spiegabile tra i quattro rilevatori.

Le tabelle del test riportano, come atteso, per `03_hybrid` il recall più alto su tutti i livelli di difficoltà. Le challenge sono coperte in prevalenza da `02_char_distribution` e `03_hybrid`, mentre `04_isolation_forest` ne rileva una parte minore.

# Introduzione

La difesa di un'applicazione web si affida a segnali raccolti dal reverse proxy, dove un log con metodo, percorso, parametri, stato e contenuto delle richieste offre una vista completa, ma la variabilità del comportamento legittimo rende impraticabili regole manuali e rigide. L'anomaly detection impara i pattern del traffico normale e segnala gli scostamenti, ma il confine tra richiesta insolita e attacco non è necessariamente netto, perché un payload con caratteri insoliti è facile da separare mentre un percorso numerico, una scansione lenta o una richiesta con termini del catalogo assomigliano a un utente ordinario; inoltre i falsi incidenti devono restare limitati, poiché anche essi richiedono una verifica dedicata che sottrae tempo e può rendere il sistema inutilizzabile.


La domanda sperimentale è se rilevatori complessi addestrati in maniera non supervisionata riconoscano più attacchi difficili rispetto a rilevatori più semplici senza peggiorare sui casi facili e medi, e a quale costo in falsi incidenti e ritardo. Ne derivano tre ipotesi, ovvero che la combinazione di segnali di `03_hybrid` superi i concorrenti sugli episodi difficili, che `02_char_distribution` colga injection e autenticazione ma non percorsi legittimi, e che i rilevatori a finestra soffrano la rotazione degli IP e la diluizione mentre i segnali per richiesta restano invariati.

Il contributo consiste in un protocollo riproducibile che separa osservazione, addestramento, calibrazione e dati di riferimento; in un confronto controllato tra i quattro rilevatori; in una campagna per difficoltà crescente con challenge e generalizzazione; e in una valutazione con intervalli esatti, bootstrap, ritardi, elusione e spiegazioni, mentre il documento prosegue con stato dell'arte, metodo, implementazione, risultati, discussione, limiti e conclusioni.

# Contesto e stato dell'arte

L'anomaly detection comprende approcci supervisionati, che imparano dagli esempi di attacco etichettati come tali, e non supervisionati, che dispongono solo del traffico normale. La scelta di perseguire un apprendimento non supervisionata è motivata dal fatto che gli attacchi cambiano più rapidamente dei modelli e che l'assenza di etichette misura la sola capacità di generalizzare dal normale.

Kruegel e Vigna hanno proposto la rilevazione di attacchi web mediante distribuzioni di carattere e modelli sui parametri; `02_char_distribution` si ispira al loro paper e stima frequenze per nome di parametro e globali, applica smoothing per i caratteri mai visti e aggiunge un costo per i nomi nuovi, con il limite che percorsi o identificativi di caratteri legittimi non producono distribuzioni anomale.

Isolation Forest isola osservazioni anomale con alberi casuali e lavora su caratteristiche multivariate senza assumere una distribuzione; il punteggio non indica quale caratteristica abbia determinato l'allarme. `04_isolation_forest` osserva numero di richieste, quote di 4xx e 5xx, lunghezza media dei parametri, quota di caratteri non alfanumerici, entropia e percorsi distinti, ma non dispone della capacità di spiegare chiaramente gli allarmi degli altri.

Su questa base il confronto adotta log comuni, attacchi di difficoltà crescente, challenge di Juice Shop, prove di generalizzazione e una verifica di elusione, così che i rilevatori siano valutati sulle stesse condizioni e sugli stessi dati.

# Metodo

## Laboratorio, osservabilità e riferimento della valutazione

Il laboratorio usa due reti Docker interne e isolate da Internet, nelle quali `lab_net` collega Nginx, Locust e l'attaccante, mentre `shop_net` collega solo Nginx e Juice Shop, irraggiungibile dall'esterno e dagli attaccanti. La figura seguente mostra l'architettura, nella quale Nginx ascolta su `nginx:8080`, ripristina l'IP del client da `X-Forwarded-For` e scrive un log JSON con timestamp, IP, metodo, URI, stato, byte, `user_agent`, tempo di risposta, `request_id` e body delle POST entro 128 KiB; il `request_id` collega log, rilevatori ed etichette di valutazione.

I rilevatori leggono solo log e manifest; non leggono i registri della campagna, non usano `ip` né `user_agent` come caratteristiche e non conoscono le etichette, che restano metadati di raggruppamento e attribuzione. Le etichette di valutazione risiedono in `registro_attacchi_<run>.csv` e `registro_richieste_<run>.csv`, esistono solo per il test e servono a valutazione, precisione ed esempi; nessuna informazione sugli attacchi filtra in `train` o `cal`.

![Architettura del laboratorio](docs/architettura.svg){width=98%}

## Traffico normale

Locust genera il traffico normale con seed fissati e tre run separate, con `train` di quattro ore, `cal` di tre ore e `test` di otto ore. Le prime due contengono solo traffico normale, mentre `test` esegue anche la campagna di attacco. Gli utenti virtuali hanno profili distinti, cioè navigatore, acquirente e distratto, con flussi verosimili che comprendono catalogo e sessione, carrello e checkout, pagine inesistenti, richieste ripetute e ricerche sbagliate, mentre percorsi e termini vengono da un catalogo reale e da varianti plausibili.

Nel corso dell'esperimento sono emersi problemi corretti nella versione finale, poiché il traffico Locust iniziale era troppo regolare, con pause brevi e pochi confini di sessione; per risolverlo sono state introdotte sessioni separate da pause oltre cinque minuti, raffiche correlate di pagine e chiamate API, ritmo variabile e onde deterministiche.
## Campagna di attacco

La campagna del test usa una matrice di quattro famiglie (injection, accesso e IDOR, autenticazione, scanning e rate) per tre difficoltà con tre episodi per cella; un ciclo comprende trentasei episodi e si ripete fino alla scadenza. La difficoltà combina più leve operative, dal momento che il livello facile usa percorsi noti, payload in chiaro e raffiche, quello medio impiega payload codificati, strumenti come sqlmap o Nikto e un ritmo moderato, e quello difficile adotta percorsi nuovi, payload codificati e un ritmo low-and-slow con pause di uno o tre secondi e IP condivisi con il normale. Gli episodi HTTP inviano più richieste con variazioni deterministiche, mentre quelli con strumento passano da wrapper che normalizzano agente utente e IP.

La campagna include inoltre challenge su vulnerabilità documentate di Juice Shop, ripetute cinque volte, e diversi episodi di `gobuster` con una wordlist di mille voci.
La campagna di attacco e il traffico normale condividono lo stesso pool di indirizzi IP. Gli episodi facili e medi vengono eseguiti da un IP dedicato, non usato da Locust nello stesso intervallo, e prima dell'attacco l'IP invia cinque richieste normali agli stessi endpoint del traffico ordinario, senza `user_agent` d'attacco, costruendo così una breve storia benigna. Gli episodi difficili e le challenge, invece, usano un IP già attivo in Locust e mescolano le proprie richieste al traffico normale che quell'IP genera nello stesso periodo. Ogni episodio contrassegna le richieste d'attacco con un `user_agent` univoco `cyberai-attack/<run>/<id_episodio>`, mentre le richieste di storia benigna compaiono nel log Nginx ma non nel registro degli attacchi. Errori o timeout degli strumenti vengono registrati e la campagna prosegue, così che nel log e nel registro restano solo le richieste effettivamente inviate; un episodio parziale conserva le sole richieste partite, mentre uno non eseguito non produce righe artificiali ma risulta mancante nella qualità della run. Le risposte 5xx restano eventi del log e vengono conteggiate dalla diagnostica.

## Preprocessing e dataset

Le righe del log vengono normalizzate e il body delle POST è troncato se supera un dato limite. I timestamp sono accettati solo in UTC; il manifest fornisce durata e profilo e il warmup (sessanta secondi in produzione, dieci in sviluppo) viene scartato. Gli eventi sono deduplicati per `request_id` e ordinati per `(timestamp_utc, request_id)`; le finestre sono intervalli di sessanta secondi per IP, emessi solo se non vuoti.

Le etichette di valutazione sono ricostruite dal registro degli attacchi, dove lo `user_agent` univoco dell'episodio collega ogni richiesta all'episodio corrispondente e il `request_id` collega la richiesta nel log agli allarmi. Per i rilevatori che lavorano sulla singola richiesta l'intersezione usa lo stesso `request_id`; per i componenti a finestra si confronta invece l'intervallo della finestra con quello dell'episodio. Il solo timestamp non basta, perché due richieste possono cadere nello stesso secondo. Un evento è una richiesta normalizzata, una finestra è un aggregato di sessanta secondi di richieste attribuite a uno stesso IP e un incidente è un gruppo massimale di allarmi dello stesso IP separati da non più di trecento secondi.

## Rilevatori

### 01_base

`01_base` è concepito come riferimento semplice a soglia fissa e non calibrata, e stima su `train` la mediana e la MAD della lunghezza dell'URI, emettendo un allarme quando la distanza dalla mediana supera cinque unità di MAD. Mediana e MAD sostituiscono media e deviazione standard perché il traffico normale può presentare code lunghe e outlier, sui quali la MAD non è influenzata dagli estremi. Il rilevatore opera per richiesta e riporta valore, mediana e soglia, così la spiegazione mostra da quali riferimenti nasce l'allarme.

### 02_char_distribution

`02_char_distribution` stima da `train` la frequenza dei caratteri nei valori dei parametri di query e body, separatamente per ogni nome di parametro e sull'insieme di tutti i valori. Per evitare probabilità nulle aggiunge a ogni carattere una piccola quota fissa `alpha` (0,001) e un'analoga quota per i caratteri mai comparsi; tratta allo stesso modo i nomi dei parametri, che formano un vocabolario appreso da `train`. Il punteggio di una richiesta somma la rarità dei caratteri dei suoi valori; per un nome noto usa la distribuzione di quel nome, mentre per uno sconosciuto usa quella globale e aggiunge una sola volta il costo del nome mai visto. Coglie injection e autenticazione con credenziali insolite, ma è debole su percorsi nuovi legittimi, identificativi numerici e scansioni che cambiano solo il valore di un parametro noto; lo stesso punteggio è riusato come componente `payload` di `03_hybrid`.

### 03_hybrid

`03_hybrid` unisce quattro componenti eterogenei. Il `payload` coincide con `02_char_distribution` e valuta la singola richiesta. La `progressione` apprende da `train` i pochi percorsi d'ingresso esclusivi e i percorsi interni; quando un IP continua a richiedere percorsi non interni dopo l'ultimo percorso interno, il punteggio misura i secondi trascorsi dall'inizio di quella sequenza, azzerandosi quando compare un percorso interno o quando il gap tra eventi dello stesso IP supera trecento secondi. Il `rate` misura di quanto le richieste di un IP in una finestra superano il valore abituale, stimato sulle ultime dodici finestre attive precedenti. La storia è riassunta con mediana e MAD. L'`enumerazione` sostituisce nei percorsi i segmenti numerici con `{n}`, ottenendo un template, e somma cinque indizi per finestra e IP. Conta il maggior numero di percorsi distinti che condividono un template, sommando le tre finestre recenti dello stesso IP per cogliere l'IDOR lento, i template mai visti in `train`, e il maggior numero di valori diversi assunti da uno stesso parametro di query. Dà poi un peso a ogni combinazione di metodo e template pari a `1/(1+occorrenze in train)`, quindi 1 per le combinazioni mai viste. Infine misura di quanto le risposte 401, 403 e 404 di un template superano, al massimo, la quota normale appresa da `train`. Un 404 già frequente nel traffico normale non conta finché resta entro quella quota, e conta soltanto l'eccesso. La soglia operativa resta calibrata su `cal`.

Il `rate` di una finestra usa solo le finestre attive precedenti dello stesso IP, mai quelle successive. La persistenza, che richiederebbe almeno due delle ultime tre finestre attive anomale, resta un'informazione diagnostica e non determina il punteggio, poiché il valore efficace rimane lo scostamento grezzo dalla storia e azzerarlo quando la persistenza manca cancellava i primi picchi delle raffiche brevi. I componenti di `03_hybrid` producono candidati separati e ciascuno riceve una soglia calibrata su `cal` con una quota di un quarto del limite di falsi incidenti/ora, mentre l'allarme scatta se almeno un componente supera la propria soglia. Se l'unione su `cal` supera comunque il limite, la soglia del componente con più allarmi attivi viene alzata di un passo fino a rientrare. Allarmi di progressione, rate ed enumerazione nella stessa finestra e per lo stesso IP si fondono in uno solo, tenendo il componente con il maggiore scarto tra punteggio e propria soglia. Il confronto è stretto, perciò una soglia pari a zero non verrebbe superata dai punteggi nulli di `cal`, ma allarmerebbe al primo punteggio positivo in `test`; un componente senza punteggi positivi su `cal` viene quindi disabilitato con soglia infinita, mentre punteggi e soglie sono arrotondati a quattro decimali prima del confronto.

### 04_isolation_forest

`04_isolation_forest` opera su finestre di sessanta secondi con sette caratteristiche, ovvero numero di richieste, quota di 4xx e 5xx, lunghezza media dei parametri, quota di caratteri non alfanumerici, entropia di Shannon dei percorsi e numero di percorsi distinti. Esse colgono volume ed errori per flood e scansioni, lunghezza e caratteri speciali per injection, entropia e percorsi distinti per enumerazione. Il modello è un Isolation Forest con duecento alberi, contaminazione automatica, seed dalla configurazione e `n_jobs=1` per il determinismo. È addestrato solo sulle finestre normali di `train`, produce un punteggio per finestra e IP e usa una soglia calibrata su `cal`. Il punteggio non dice quale caratteristica abbia prodotto lo scarto, quindi il rilevatore non entra negli esempi esplicativi.

## Metriche, incidenti e incertezza

Un allarme è considerato vero quando copre almeno una richiesta d'attacco, dove i rilevatori che operano sulla singola richiesta usano lo stesso `request_id` e quelli a finestra richiedono che la finestra contenga la richiesta dello stesso IP. Più allarmi dello stesso IP con allarmi consecutivi entro trecento secondi formano un incidente, definito come gruppo massimale e considerato vero se contiene almeno un allarme vero, falso altrimenti. Da questi criteri derivano i falsi incidenti e i falsi allarmi per ora, la precisione sugli incidenti, la quota di allarmi non falsi, i falsi allarmi per mille richieste normali di Locust e il ritardo del primo allarme dall'inizio dell'episodio, che per i modelli a finestra viene misurato a fine finestra; il recall complessivo è infine una micro-media tra episodi rilevati ed episodi totali.

Gli intervalli di confidenza esatti sono calcolati al 95% e il bootstrap appaiato confronta sugli episodi difficili il recall di `03_hybrid` con il massimo degli altri rilevatori, ricampionando con reimmissione interi cicli della matrice duemila volte con seed fissato e riportando la differenza osservata insieme al suo intervallo centrale al 95%. Poiché un ciclo condivide carico e condizioni della run, ricampionarlo intero evita di sottostimare l'incertezza, mentre differenza e intervallo mantengono un valore descrittivo.

L'elusione è offline e riapplica modelli e soglie congelati agli episodi della matrice, cambiando solo IP e tempi. Nello scenario originale restano invariati; nella rotazione ogni richiesta d'attacco riceve un IP sintetico a rotazione su otto indirizzi fuori dal pool di Locust; nella diluizione la sequenza viene allungata in modo progressivo, fino a dieci passi con fattore 1,15 e almeno tre finestre di ampiezza, per ridurre la densità degli allarmi a finestra. I payload non cambiano, e la quantità Δ indica la differenza rispetto all'originale, così un valore negativo segnala un peggioramento; anche in questo caso si misurano i falsi incidenti per rilevatore e componente.

# Implementazione e riproducibilità

L'implementazione è divisa in pacchetti specializzati, nei quali `dataset.py` gestisce caricamento, normalizzazione, deduplica, ordinamento e finestre, `rilevatori/` contiene modelli e componenti, `valutazione/` si occupa di matching, incidenti, metriche, intervalli, bootstrap, soglie, elusione, esempi, tabelle e figura, `attacchi/` e `traffico/` realizzano campagna e profili, e `admin/` gestisce download, compilazione e conteggio. Tutte queste parti condividono una pipeline unica, che garantisce sanificazione, esclusione del warmup, deduplica e ordinamento.

I parametri sono distribuiti su tre livelli, con `config/config.env` che raccoglie i valori condivisi tra componenti e linguaggi, come rete, immagini, digest, pattern e gruppi di run, `config/config.esperimento.env` che contiene durate, seed, profili e campagna, e `src/esperimento/impostazioni.py` che definisce i valori predefiniti Python sovrascrivibili. In quest'ultimo file stanno anche il seed del bootstrap, i percentili, il limite di calibrazione e i parametri dello sweep, mentre i punteggi sono arrotondati a quattro decimali e gli ordinamenti critici usano chiavi esplicite.

Il ciclo di esecuzione si appoggia a `scripts/00_prepara.sh`, `01_genera_traffico.sh train|cal|test`, `02_attacchi.sh test`, `03_pubblica.sh` e `04_rigenera.sh`, mentre la valutazione si avvia con `python3 -m src.esperimento.valutazione.esecuzione`, la relazione si compila con `python3 -m src.admin.compila_relazione` e il conteggio usa `python3 -m src.admin.conteggio --sorgente`. I dati ufficiali, costituiti da tre log, tre manifest e i due registri del test, sono ospitati in una release GitHub e scaricati in HTTPS da `src/admin/scarica_dati.py`, che verifica `dati.sha256` e fallisce se manca o cambia un byte. La piattaforma è `linux/amd64` con immagini fissate per digest, e i test `unittest` coprono parsing, matching, intervalli, bootstrap, rilevatori, elusione, compilazione e download, oltre alla diagnostica del traffico e al comando `spiega`. Lo sweep esteso di `sweep_parametri.py` varia infine un parametro o il limite di falsi incidenti su `train`, `cal` e `test` fissi, producendo curve di trade-off e grafici per parametro.

Rigenerare senza nuovo traffico significa riscaricare i dati e rieseguire addestramento, calibrazione, valutazione, tabelle, figura ed esempi senza avviare lo stack, Locust o la campagna; il risultato dipende soltanto dai file pubblicati, dalla configurazione, dal seed e dall'arrotondamento, e la rigenerazione verifica così che tabelle e affermazioni corrispondano ai dati.

# Risultati

Il bootstrap appaiato per ciclo fornisce una stima descrittiva della differenza di recall sugli episodi difficili, senza definire una soglia normativa; nella run l'intervallo non contiene lo zero, mentre il numero di episodi e di cluster indica il limite dell'inferenza.

<!-- TABELLA: results/bootstrap_appaiato.md -->

Le figure seguenti riportano, per i quattro rilevatori, il recall per difficoltà, i falsi incidenti/ora, i mancati rilevamenti per difficoltà e il ritardo di rilevamento; `03_hybrid` ha il valore più alto su tutti i livelli e i suoi mancati si concentrano in scanning-rate, mentre per `04_isolation_forest` il livello facile non è il più semplice.

<!-- TABELLA: results/confronto_figura.md -->

Per mostrare come si presenta il traffico visto da `04_isolation_forest`, la figura affianca due viste complementari. Il pannello sinistro riporta la distribuzione dei punteggi di anomalia delle finestre del test, distinte tra finestre normali e finestre che contengono richieste d'attacco, con la soglia calibrata su `cal` come linea verticale. Il pannello destro usa coordinate parallele: ogni asse corrisponde a una delle sette caratteristiche, standardizzata con la distribuzione di `train`, e ogni linea unisce i valori mediani di un gruppo di finestre, cioè le finestre normali, le quattro famiglie della matrice e il raggruppamento di challenge e gobuster. La fascia chiara attorno alla linea delle finestre normali racchiude il 50% centrale delle finestre normali. Una linea che si allontana da quella fascia indica una dimensione su cui quel gruppo si differenzia: accesso-idor e autenticazione mostrano quote di 4xx molto più elevate, accesso-idor si distingue anche per la lunghezza ridotta dei parametri, injection per lunghezza media e caratteri speciali, scanning-rate resta più vicino alla fascia normale, mentre challenge e gobuster si distaccano su volume di richieste, entropia e numero di percorsi distinti. I valori oltre tre deviazioni standard sono tagliati per leggibilità. Questi profili hanno valore descrittivo e non misurano l'importanza delle caratteristiche per il modello: Isolation Forest combina le sette dimensioni in modo non lineare, quindi una finestra può essere isolata anche quando le singole mediane sembrano vicine al normale; la capacità di separazione si legge nel pannello sinistro e nella soglia.

![04_isolation_forest: a sinistra la distribuzione dei punteggi di anomalia delle finestre normali e con attacco, con la soglia; a destra coordinate parallele delle sette caratteristiche standardizzate con profili mediani per gruppo di finestre](results/isolation_forest_analisi.pdf){width=98%}

La figura per famiglia mostra come il tipo di segnale spieghi i punti deboli di ciascun rilevatore. `01_base` guarda solo la lunghezza dell'URI e quindi non rileva accesso-idor e autenticazione, in cui il percorso resta di lunghezza ordinaria mentre cambiano identificativi numerici o credenziali; coglie solo in parte injection e scanning-rate, dove i percorsi sono più lunghi. `02_char_distribution` modella i caratteri dei valori dei parametri e riconosce injection e autenticazione, ma non ha segnale su accesso-idor, che varia solo il percorso, né su scanning-rate, i cui parametri restano simili a valori normali. `03_hybrid` unisce payload, progressione, rate ed enumerazione e copre le prime tre famiglie, mancando una parte di scanning-rate quando ritmo, percorsi e template restano vicini al normale. `04_isolation_forest` lavora su finestre aggregate, coglie accesso-idor e autenticazione, riconosce solo in parte injection perché il segnale di una richiesta anomala si diluisce nella finestra, e non rileva scanning-rate, il cui segnale aggregato resta sotto la soglia appresa dal normale.

<!-- TABELLA: results/confronto_famiglie.md -->

Le challenge hanno sei episodi per categoria e vedono `02_char_distribution` e `03_hybrid` coprire la maggior parte degli episodi, mentre `04_isolation_forest` ne copre una quota minoritaria. Per gobuster, che usa una wordlist diversa e misura percorsi nuovi, falsi incidenti e ritardo, `01_base`, `03_hybrid` e `04_isolation_forest` riconoscono tutti gli episodi, mentre `02_char_distribution` non ne riconosce alcuno.

L'elusione riporta recall e falsi incidenti per rilevatore e componente negli scenari originale, rotazione degli IP e diluizione temporale, con Δ rispetto all'originale. Payload e segnali per richiesta restano invariati; la rotazione riduce rate ed enumerazione ma aumenta la progressione, mentre la diluizione riduce il recall complessivo, rate ed enumerazione e aumenta ancora la progressione; entrambe modificano i falsi incidenti.

<!-- TABELLA: results/elusione.md -->

## Sensibilità al parametro e al limite di falsi incidenti

Lo sweep esteso di `sweep_parametri.py` varia un parametro o il limite di falsi incidenti/ora su `train`, `cal` e `test` fissi e ricalibra le soglie a ogni punto; i grafici seguenti riportano falsi incidenti/ora, falsi allarmi/ora e recall complessivo e per difficoltà al variare del parametro, così da mostrare come si sposta il compromesso tra copertura e falsi incidenti.

![Sweep di 01_base su BASE_MAD_K per falsi allarmi, falsi incidenti e recall](results/sweep_rilevatore_01_base_BASE_MAD_K.pdf){width=98%}

`01_base` alza la soglia quando cresce `BASE_MAD_K`, perché richiede uno scostamento maggiore dalla mediana della lunghezza degli URI; di conseguenza lascia passare meno richieste normali lunghe e diminuisce i falsi allarmi, ma perde anche episodi con URI poco più lunga del normale, fino a non raggiungere mai il livello difficile, i cui percorsi restano vicini alla lunghezza ordinaria. I falsi incidenti non seguono lo stesso andamento perché il loro numero dipende da come gli allarmi residui si fondono tra loro nello stesso IP.

![Sweep di 02_char_distribution su smoothing alpha](results/sweep_rilevatore_02_char_distribution_CHAR_DISTRIBUTION_SMOOTHING_ALPHA.pdf){width=98%}

`02_char_distribution` aumenta lo smoothing alpha come protezione contro caratteri mai visti; un alpha maggiore distribuisce più probabilità ai caratteri rari e riduce lo scostamento dei payload anomali, per cui falsi allarmi e falsi incidenti restano contenuti mentre il recall diminuisce ai valori più alti, quando anche i caratteri sospetti assomigliano alla distribuzione normale.

![Sweep di 02_char_distribution sul limite di falsi incidenti per ora](results/sweep_rilevatore_02_char_distribution_MAX_FALSE_INCIDENTS_PER_HOUR.pdf){width=98%}

Al crescere del limite di falsi incidenti/ora consentito, `02_char_distribution` abbassa la soglia sul punteggio dei caratteri e accetta più richieste sospette. Il recall resta stabile fino al valore di calibrazione perché i payload del livello facile sono già rilevati, poi cresce solo su quel livello quando la soglia scende sotto i loro punteggi; i livelli medio e difficile usano payload codificati o percorsi noti con caratteri più vicini al normale e restano sotto soglia, mentre falsi allarmi e falsi incidenti aumentano perché entrano in gioco richieste normali con code di caratteri insoliti.

![Sweep di 03_hybrid sul limite di falsi incidenti per ora](results/sweep_rilevatore_03_hybrid_MAX_FALSE_INCIDENTS_PER_HOUR.pdf){width=98%}

`03_hybrid` combina payload, progressione, rate ed enumerazione e per questo parte già da un recall elevato; abbassare il limite di falsi incidenti fa scendere le soglie dei componenti e aggiunge soprattutto allarmi su traffico normale, che si fondono in falsi incidenti, mentre gli episodi ancora mancati hanno segnali deboli sia nel payload sia nelle finestre, come scansioni lente o challenge con valori ordinari, e non vengono recuperati da soglie più permissive.

![Sweep di 04_isolation_forest sul limite di falsi incidenti per ora](results/sweep_rilevatore_04_isolation_forest_MAX_FALSE_INCIDENTS_PER_HOUR.pdf){width=98%}

`04_isolation_forest` collega il recall alla frazione di finestre considerate anomale; aumentando il limite si abbassa la soglia e più finestre normali e d'attacco vengono isolate, così recall e falsi incidenti crescono insieme. Il guadagno di recall rallenta ai valori alti perché gli episodi ancora mancati producono finestre con caratteristiche simili a quelle normali, come injection diluite in sessanta secondi o scansioni a basso volume, e abbassare ancora la soglia aggiunge soprattutto falsi incidenti.

Nel confronto complessivo `03_hybrid` ha il recall per episodio più alto su tutti i livelli e il bootstrap su difficile riporta un intervallo senza lo zero; `04_isolation_forest` segue, `02_char_distribution` è forte su injection e autenticazione ma non riconosce accesso-idor né scanning-rate perché guarda solo i caratteri dei parametri e non il percorso o il ritmo, e `01_base` riconosce pochi episodi pur avendo recall alto su gobuster, perché i percorsi lunghi della wordlist superano facilmente la soglia sulla lunghezza, e produce molti falsi incidenti.

# Conclusioni

L'esperimento ha confrontato quattro rilevatori addestrati soltanto sul traffico normale, sugli stessi log e sulle stesse partizioni. Nella run `03_hybrid` ottiene il recall per episodio più alto su tutti i livelli, perché combina il controllo sui parametri con segnali di finestra su progressione, frequenza ed enumerazione; il prezzo è un tasso di falsi incidenti che va governato tramite la soglia, come mostrano i grafici dello sweep, mentre il bootstrap sugli episodi difficili conferma che il vantaggio rispetto agli altri rilevatori non è compatibile con lo zero. I falsi incidenti restano la voce di costo principale, poiché allarmi dello stesso IP si fondono in incidenti falsi che richiedono verifica e i rilevatori calibrati su `cal` mostrano sul test un tasso superiore a quello di calibrazione.

Questi risultati vanno letti tenendo conto dei limiti del laboratorio. Il traffico normale generato da Locust è sintetico e più regolare del reale, con pause, raffiche e onde modellate, un catalogo limitato a Juice Shop e profili predefiniti, e una sola run per partizione con un solo seed; le challenge hanno sei episodi per categoria, gobuster usa una sola wordlist e una sola famiglia, e l'elusione è offline e limitata a IP e tempi, poiché non simula un avversario che conosce i modelli e non offusca i payload. Anche il limite di un falso incidente all'ora è una scelta arbitraria che vincola la calibrazione; `03_hybrid` usa un'unione logica senza interazioni apprese, `04_isolation_forest` non è spiegabile e le etichette dipendono da `user_agent` e `request_id`, per cui la separazione tra modelli e registri resta essenziale per limitare i rilevatori alla sola distribuzione del normale.

Nonostante questi limiti, la separazione tra log e registri, la pipeline unica, gli intervalli esatti, il bootstrap, lo sweep e la rigenerazione senza nuovo traffico rendono il confronto verificabile e riproducibile. L'elusione conferma che i segnali per richiesta restano insensibili a IP e tempo, mentre i componenti a finestra dipendono dal raggruppamento e dalla densità temporale; le direzioni future comprendono più seed e run, l'offuscamento dei payload e una calibrazione o spiegazione dei componenti a finestra che non richieda etichette.

\newpage

# Appendice {-}

Gli esempi non sono letti dai rilevatori né dagli spiegatori, perché le etichette servono solo a valle per classificare gli allarmi e scegliere i casi. La selezione è deterministica e comprende fino a dieci allarmi di attacco, uno per ciascun tipo in ordine alfabetico, e i primi tre falsi allarmi in ordine di rilevamento. Non viene prodotta una sezione separata per i tipi senza allarmi, perché le tabelle per famiglia e difficoltà riportano già i mancati. Per ogni esempio la tabella mostra istante, IP, richiesta o finestra, caratteristiche, valori normali o soglia e la spiegazione sintetica di `spiegazione.py`, che confronta il valore osservato con il riferimento normale e indica il contributo dominante senza usare l'etichetta di attacco. Il comando `spiega` ripete la spiegazione su un singolo allarme o `request_id`.

<!-- TABELLA: results/allarmi_esempi.md -->

\newpage

# Riferimenti {-}

## Bibliografia scientifica {-}

- Christopher Kruegel e Giovanni Vigna, *Anomaly Detection of Web-based Attacks*, in Proceedings of the 10th ACM Conference on Computer and Communications Security (CCS '03), Washington, DC, USA, 2003, pp. 251–261.
- Fei Tony Liu, Kai Ming Ting e Zhi-Hua Zhou, *Isolation Forest*, in Proceedings of the 8th IEEE International Conference on Data Mining (ICDM 2008), 2008, pp. 413–422.
- Leys, C., Ley, C., Klein, O., Bernard, P. e Licata, L., *Detecting outliers: Do not use standard deviation around the mean, use absolute deviation around the median*, Journal of Experimental Social Psychology, 49(4), 2013, pp. 764–766.
- OWASP Foundation, *OWASP Top 10:2025*, https://owasp.org/Top10/.
- OWASP Foundation, *OWASP Juice Shop*, https://owasp.org/www-project-juice-shop/.

## Materiali interni {-}

- Glossario dei termini tecnici e fonti in `docs/DEFINIZIONI.md`.
- Configurazione dell'esperimento in `config/config.env` e `config/config.esperimento.env`.
- Codice, infrastruttura e test del progetto in `README.md`, `src/`, `deploy/`, `scripts/` e `tests/`.
