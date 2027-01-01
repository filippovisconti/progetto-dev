---
title: "Attacco e difesa di un'applicazione web"
author: "Filippo Visconti"
---

# Sintesi

Questa relazione studia se rilevatori addestrati solo sul normale riconoscano attacchi web vicini al comportamento legittimo per contenuto, percorsi e ritmo, contenendo i falsi allarmi e rendendo spiegabili le decisioni. Il laboratorio isola OWASP Juice Shop dietro Nginx: il log JSON del proxy è l'unica sorgente dei rilevatori, mentre i registri della campagna servono solo alla valutazione.

Sono confrontati quattro rilevatori con la stessa interfaccia: `01_base` sulla lunghezza degli URI, `02_char_distribution` sulla distribuzione dei caratteri, `03_hybrid` che unisce payload, progressione, tasso ed enumerazione su finestre di un minuto, e `04_isolation_forest` su caratteristiche di finestra. I modelli apprendono su `train`, le soglie si calibrano su `cal` e restano congelate su `test`; nessuna etichetta di attacco entra nell'addestramento. La valutazione misura recall, falsi incidenti/ora, ritardi e intervalli, applica criteri predefiniti, stima il vantaggio con bootstrap e prova offline rotazione e diluizione. Il contributo è un confronto riproducibile e spiegabile tra i quattro rilevatori.

I risultati mostrano che `03_hybrid` ottiene il recall complessivo più alto e soddisfa i criteri su facile e medio, ma non quello su difficile: il vantaggio sugli episodi difficili è inferiore alla soglia richiesta e l'intervallo del bootstrap include lo zero. Il punto debole di `03_hybrid` riguarda scanning-rate e accesso-idor; le challenge sono coperte dai rilevatori di contenuto mentre `04_isolation_forest` ne rileva solo una parte, e i falsi incidenti dei rilevatori a finestra restano il limite operativo principale. La discussione collega gli esiti allo scostamento tra calibrazione e test e ai vincoli del laboratorio.

# Introduzione

La difesa di un'applicazione web si affida sempre più a segnali di osservabilità raccolti dal reverse proxy. Un log con metodo, percorso, parametri, stato e contenuto delle richieste offre una vista completa, ma la variabilità del comportamento legittimo rende impraticabili regole manuali per ogni abuso. L'anomaly detection impara una rappresentazione del normale e segnala gli scostamenti, con il problema che il confine tra richiesta insolita e malintesa non è netto e un eccesso di allarmi sul normale rende il sistema inutilizzabile.

Il problema riguarda soprattutto la vicinanza tra attacco e comportamento legittimo: un payload con caratteri insoliti è facile da separare, mentre un percorso numerico, una scansione lenta o una richiesta con termini del catalogo reale sono simili a un utente ordinario. Inoltre i falsi incidenti richiedono verifica e la decisione deve essere comprensibile.

La domanda sperimentale è se rilevatori non supervisionati riconoscano più attacchi difficili rispetto a rilevatori più semplici senza peggiorare sui casi facili e medi, e a quale costo in falsi incidenti e ritardo. Ne derivano tre ipotesi: che la combinazione di segnali di `03_hybrid` superi i concorrenti sugli episodi difficili; che `02_char_distribution` colga injection e autenticazione ma non percorsi legittimi; che i rilevatori a finestra soffrano la rotazione degli IP e la diluizione, mentre i segnali per richiesta restino invariati.

Il contributo consiste in un protocollo sperimentale riproducibile che separa osservazione, addestramento, calibrazione e verità di riferimento; in un confronto controllato tra quattro rilevatori con interfaccia e metrica primaria comuni; in una campagna per difficoltà crescente con challenge reali e prova di generalizzazione; e in una valutazione con criteri predefiniti, intervalli esatti, bootstrap, ritardi, elusione offline e spiegazioni. Il documento prosegue con stato dell'arte, metodo, implementazione, risultati, discussione, limiti e conclusioni.

# Contesto e stato dell'arte

L'anomaly detection sul web comprende approcci supervisionati, che imparano dagli esempi di attacco, e non supervisionati, che dispongono solo del normale. La scelta non supervisionata è motivata dal fatto che gli attacchi cambiano più rapidamente dei modelli e che nel laboratorio l'assenza di etichette in addestramento e calibrazione misura la sola capacità di generalizzare dal normale; il prezzo è che il sistema segnala anomalie, non attacchi, e i falsi positivi vanno misurati.

Un riferimento centrale è il lavoro di Kruegel e Vigna sulla rilevazione di attacchi web mediante distribuzioni di carattere e modelli sui parametri. Da lì deriva `02_char_distribution`, che stima frequenze per nome di parametro e globali, applica smoothing per i caratteri mai visti e aggiunge un costo per i nomi nuovi; il limite è che percorsi o identificativi di caratteri legittimi non producono distribuzioni improbabili.

L'altro riferimento è Isolation Forest, che isola osservazioni anomale con alberi casuali e lavora su caratteristiche multivariate senza assumere una distribuzione. La debolezza, rilevante qui, è che il punteggio non indica quale caratteristica abbia determinato l'allarme: `04_isolation_forest` osserva numero di richieste, quote di 4xx e 5xx, lunghezza media dei parametri, quota di caratteri non alfanumerici, entropia e percorsi distinti, senza la spiegazione degli altri.

Il progetto offre quindi un confronto controllato sullo stesso log e sulle stesse partizioni, con attacchi di difficoltà crescente, challenge reali, una wordlist di generalizzazione e una prova di fragilità a rotazione degli IP e diluizione temporale.

# Metodo

## Laboratorio, osservabilità e verità di riferimento

Il laboratorio usa due reti Docker interne: `lab_net` collega Nginx, Locust e l'attaccante, mentre `shop_net` collega solo Nginx e Juice Shop, irraggiungibile dall'esterno e dagli attaccanti. La figura seguente mostra l'architettura. Nginx ascolta su `nginx:8080`, ripristina l'IP del client da `X-Forwarded-For` e scrive un log JSON con timestamp, IP, metodo, URI, stato, byte, `user_agent`, tempo di risposta, `request_id` e body delle POST entro 128 KiB; il `request_id` collega log, rilevatori e verità.

I rilevatori leggono solo log e manifest; non leggono i registri della campagna, non usano `ip` né `user_agent` come caratteristiche e non conoscono le etichette, che restano metadati di raggruppamento e attribuzione. La verità vive in `registro_attacchi_<run>.csv` e `registro_richieste_<run>.csv`, esiste solo per il test e serve a valutazione, precisione ed esempi; nessuna informazione sugli attacchi filtra in `train` o `cal`.

![Architettura del laboratorio: Locust e Attacker raggiungono Nginx su lab_net, Nginx inoltra a Juice Shop su shop_net; log e registri alimentano la valutazione offline](docs/architettura.pdf){width=98%}

## Traffico normale

Locust genera il normale con seed fissati: `train` dura quattro ore, `cal` 3 ore e `test` otto ore. Le prime due contengono solo normale, `test` esegue anche la campagna. Gli utenti virtuali hanno profili distinti (navigatore, acquirente, distratto) con flussi coerenti: catalogo e sessione, carrello e checkout, pagine inesistenti, richieste ripetute e ricerche sbagliate. Percorsi e termini vengono da un catalogo reale e da varianti plausibili, per non rendere artificialmente strette le distribuzioni.

Nella versione precedente della suite gli utenti restavano attivi in continuo con pause brevi, un solo lungo intervallo per IP e ritmo quasi costante, con pochi confini di sessione e variabilità scarsa. Nella versione finale le sessioni sono esplicite e separate da pause oltre i cinque minuti, con raffiche correlate di pagina e API, pause brevi interne, ritmo variabile per utente e sessione secondo una lognormale limitata e onde di carico deterministiche. Queste correzioni dovrebbero dare confini di sessione reali alla progressione e distribuzioni più realistiche per tasso ed enumerazione, mitigando la scarsa rappresentatività senza rinunciare al determinismo. Una diagnostica informativa confronta tra le tre run sessioni per IP e ora, conteggi per finestra e quote di stato, senza soglie né blocchi: serve a interpretare eventuali scostamenti.

## Campagna di attacco

La campagna del test usa una matrice di quattro famiglie (injection, accesso e IDOR, autenticazione, scanning e rate) per tre difficoltà con tre episodi per cella: un ciclo comprende trentasei episodi e si ripete fino alla scadenza. La difficoltà combina leve operative: il facile usa percorsi noti, payload in chiaro e raffiche; il medio payload codificati, strumenti come sqlmap o Nikto e ritmo moderato; il difficile percorsi nuovi, payload codificati, ritmo low-and-slow con pause di uno o tre secondi e IP condivisi con il normale. Gli episodi HTTP inviano più richieste con variazioni deterministiche; quelli con strumento passano da wrapper che normalizzano agente utente e IP.

La campagna include inoltre ventiquattro challenge su vulnerabilità documentate di Juice Shop, ripetute cinque volte, e fino a settantadue episodi `gobuster` con una wordlist di mille voci. Le quattro fasi in cui è divisa la finestra sono pura schedulazione: distribuiscono gobuster, challenge e cicli della matrice e non introducono un fattore sperimentale. Anche il ritardo iniziale evita che l'attacco precorra la stabilizzazione del normale.

Il pool IP è unico. Facili e medi ricevono un IP proprio con cinque richieste normali di storia benigna agli stessi endpoint di Locust, senza agente d'attacco; difficili e challenge condividono un IP attivo di Locust con traffico normale in parallelo. Ogni episodio impone un `user_agent` univoco `cyberai-attack/<run>/<id_episodio>`; la storia benigna resta nel log ma non nel registro d'attacco. Errori o timeout degli strumenti vengono registrati e la campagna prosegue: le richieste partite sono quelle nel log e nel registro, gli episodi non eseguiti restano assenti e compaiono nella qualità della run, senza righe artificiali. Le risposte 5xx restano eventi del log e sono conteggiate dalla diagnostica; un episodio parziale conserva solo le richieste inviate.

## Preprocessing e dataset

Le righe del log vengono normalizzate, il body è troncato al limite, le sequenze non valide sono sanificate in `\xNN` e le righe malformate vengono contate senza interrompere la lettura. I timestamp sono accettati solo in UTC; il manifest fornisce durata e profilo e il warmup (sessanta secondi in produzione, dieci in sviluppo) viene scartato. Gli eventi sono deduplicati per `request_id` e ordinati per `(timestamp_utc, request_id)`; le finestre sono intervalli di sessanta secondi per IP, emessi solo se non vuoti.

La verità viene costruita dal registro attacchi e verificata contro il registro richieste: l'agente utente identifica l'episodio e il `request_id` associa la richiesta a un allarme puntuale. Per i rilevatori per richiesta l'intersezione usa lo stesso `request_id`; per i componenti a finestra la sovrapposizione con l'intervallo. Non basta l'uguaglianza del timestamp, perché due richieste possono cadere nello stesso secondo. Un evento è una richiesta normalizzata, una finestra un aggregato di sessanta secondi per IP e un incidente un gruppo massimale di allarmi dello stesso IP separati da al più trecento secondi.

## Rilevatori

### 01_base

`01_base` stima su `train` mediana e MAD della lunghezza dell'URI e allarma quando la distanza dalla mediana supera cinque unità di MAD. Mediana e MAD sostituiscono media e deviazione standard perché il normale ha code lunghe e outlier: la MAD, essendo una mediana, non è influenzata dagli estremi. La regola è fissa e non usa `cal`; il rilevatore opera per richiesta e riporta valore, mediana e soglia.

### 02_char_distribution

`02_char_distribution` costruisce da `train` la distribuzione dei caratteri per ogni nome di parametro in query o body, e globalmente. Le frequenze sono levigate con pseudo-conta `alpha` pari a millesimi e un bucket per i caratteri mai visti, e i nomi sono un vocabolario con smoothing. Il punteggio somma la log-verosimiglianza negativa dei caratteri per nome, usa la distribuzione globale quando il nome è noto ma raro e aggiunge un costo una tantum per ogni nome mai visto. Coglie injection e autenticazione con credenziali insolite, ma è debole su percorsi nuovi legittimi, identificativi numerici e scansioni che variano solo il valore di un parametro noto. Il punteggio è riusato come componente `payload` di `03_hybrid`.

### 03_hybrid

`03_hybrid` unisce quattro componenti eterogenei. Il `payload` coincide con `02_char_distribution` e valuta la singola richiesta. La `progressione` impara da `train` ingressi e percorsi interni; una sessione si spezza quando il gap tra eventi dello stesso IP supera trecento secondi, e il punteggio misura i secondi in ingresso prima di raggiungere almeno un percorso interno, azzerandosi al raggiungimento o a una nuova sessione. Il `rate` è uno scarto unilaterale del conteggio dalla storia precedente dello stesso IP, con mediana e MAD delle ultime dodici finestre attive e scala minima pari alla radice del conteggio mediano per la varianza poissoniana; è una modified z-score senza finestre vuote artificiali. L'`enumerazione` normalizza i segmenti numerici in segnaposto, confronta i template con il vocabolario di `train` e conta template sconosciuti, percorsi che condividono un template e il massimo di valori distinti di una query per template e parametro.

La storia del tasso è causale: usa la finestra corrente e le precedenti già disponibili. La persistenza richiederebbe due delle ultime tre finestre attive anomale, ma nel codice il flag è diagnostico e il punteggio efficace del rate è il tasso deviante grezzo, perché azzerarlo senza persistenza rendeva il componente inerte sugli episodi brevi. I componenti espongono candidati separati con soglie calibrate su `cal` con una quota di un quarto del limite di un falso incidente all'ora; l'allarme è l'unione logica dei componenti sopra soglia. Se l'unione su `cal` supera il limite, le soglie vengono alzate sui componenti con più allarmi fino a rientrare. Allarmi della stessa finestra e IP si fondono scegliendo il maggiore scarto tra punteggio e soglia. Una soglia a zero allarma al primo valore positivo perché il confronto è stretto; se un componente non ha punteggi positivi su `cal`, la soglia va a infinito e lo disabilita. I punteggi sono arrotondati a quattro decimali prima del confronto.

### 04_isolation_forest

`04_isolation_forest` opera su finestre di sessanta secondi con sette caratteristiche: numero di richieste, quota di 4xx e 5xx, lunghezza media dei parametri, quota di caratteri non alfanumerici, entropia di Shannon dei percorsi e numero di percorsi distinti. Esse colgono volume ed errori per flood e scansioni, lunghezza e caratteri speciali per injection, entropia e percorsi distinti per enumerazione. Il modello è un Isolation Forest con duecento alberi, sottocampione massimo di 256 osservazioni, contaminazione automatica, seed dalla configurazione e `n_jobs=1` per il determinismo. È addestrato solo sulle finestre normali di `train`, produce un punteggio per finestra e IP e usa una soglia calibrata su `cal`. Il punteggio non dice quale caratteristica abbia prodotto lo scarto, quindi il rilevatore non entra negli esempi esplicativi.

## Metriche, incidenti, criteri e incertezza

Un allarme è vero se intercetta almeno una richiesta d'attacco del proprio episodio, per `request_id` o sovrapposizione di finestra. Un incidente è massimale per IP con distanza tra allarmi consecutivi non superiore a trecento secondi; è vero se contiene una richiesta d'attacco, falso altrimenti. Da qui derivano falsi incidenti per ora, precisione sugli incidenti, quota di allarmi non falsi, falsi allarmi per mille richieste normali degli IP di Locust, falsi allarmi per ora e ritardo tra inizio dell'episodio e primo allarme (a fine finestra per i modelli a finestra). Il recall complessivo è una micro-media.

Gli intervalli sono esatti: Clopper-Pearson per le proporzioni e Poisson-Garwood per i tassi, al 95%, per evitare approssimazioni normali inaffidabili con pochi episodi o eventi. Il bootstrap appaiato ricalcola la differenza di recall tra `03_hybrid` e il miglior concorrente ricampionando interi cicli della matrice con reimmissione, duemila ricampionamenti e seed fissato; il p-value è la frazione di ricampionamenti con differenza non positiva. Raggruppare per ciclo tiene insieme episodi che condividono carico e ordine e evita di sottostimare l'incertezza. I criteri, fissati prima del test, richiedono un vantaggio di almeno 0,15 su difficile rispetto al migliore degli altri tre e una perdita non superiore a 0,05 su facile e medio; tutte le condizioni sono necessarie e l'esito è binario.

L'elusione è offline: modelli e soglie congelati vengono riapplicati agli episodi della matrice cambiando solo IP e tempi. Nello scenario originale gli episodi restano invariati; nella rotazione ogni richiesta d'attacco riceve un IP sintetico a rotazione su otto indirizzi fuori dal pool di Locust; nella diluizione la sequenza viene stirata di un fattore progressivo (fino a dieci passi con fattore 1,15, con almeno tre finestre di ampiezza) per abbassare la densità degli allarmi a finestra. I payload non cambiano e Δ indica scenario meno originale, così un Δ negativo segnala peggioramento; anche qui si misurano i falsi incidenti per rilevatore e componente.

# Implementazione e riproducibilità

Il codice è diviso in pacchetti piccoli: `dataset.py` per caricamento, normalizzazione, deduplica, ordinamento e windowing comuni; `rilevatori/` per modelli e componenti condivisi; `valutazione/` per verità, incidenti, metriche, intervalli, bootstrap, soglie, elusione, esempi, tabelle e figura; `attacchi/` e `traffico/` per campagna e profili; `admin/` per download, compilazione e conteggio parole. La pipeline unica condivisa garantisce sanificazione, scarto del warmup, deduplica e ordinamento.

I parametri sono su tre livelli: `config/config.env` per valori condivisi (rete, immagini, digest, pattern, gruppi di run); `config/config.esperimento.env` per durate, seed, profili e campagna; `src/esperimento/impostazioni.py` per i default Python, sovrascrivibili dalla configurazione. Seed del bootstrap, percentili, limite di falsi incidenti e soglie di accettazione stanno qui, in un punto unico. I punteggi sono arrotondati a quattro decimali e gli ordinamenti critici usano chiavi esplicite con spareggio deterministico.

Il ciclo usa `scripts/00_prepara.sh`, `01_genera_traffico.sh train|cal|test`, `02_attacchi.sh test`, `03_pubblica.sh` e `04_rigenera.sh`; la valutazione si avvia con `python3 -m src.esperimento.valutazione.esecuzione`, la relazione con `python3 -m src.admin.compila_relazione` e il conteggio con `python3 -m src.admin.conteggio --sorgente`. I dati ufficiali (tre log, tre manifest, due registri del test) sono in una release GitHub e scaricati in HTTPS da `src/admin/scarica_dati.py`, che verifica `dati.sha256` e fallisce se manca o cambia un byte. La piattaforma è `linux/amd64` con immagini fissate per digest. I test `unittest` coprono parsing, matching, intervalli, bootstrap, criteri, rilevatori, elusione, compilazione e download; si aggiungono diagnostica del traffico, comando `spiega` e sweep opzionale dei parametri.

Rigenerare senza nuovo traffico significa riscaricare i dati e rieseguire addestramento, calibrazione, valutazione, tabelle, figura ed esempi senza avviare stack, Locust o campagna. Il risultato dipende solo dai file pubblicati, dalla configurazione, dal seed e dall'arrotondamento; la rigenerazione verifica che tabelle e affermazioni corrispondano ai dati.

# Risultati

Le tabelle vanno lette con le soglie scelte su `cal` con il limite di un falso incidente all'ora, congelate su `test` e scomposte per componente per `03_hybrid`. La qualità della run precede le metriche: la tabella riporta copertura degli episodi attesi ed eseguiti, richieste, 5xx, timeout e warmup, con copertura completa e quota contenuta di 5xx o timeout.

<!-- TABELLA: results/qualita_run.md -->

La tabella principale riporta soglie, ore esposte, falsi incidenti/ora con Poisson e conteggio, tasso di calibrazione, recall con Clopper-Pearson e ritardo medio, mediano e p95; `n.d.` senza episodi rilevati.

<!-- TABELLA: results/tabella_valutazione.md -->

La tabella di precisione distingue la precisione sugli incidenti (veri se contengono una richiesta d'attacco) da quella sugli allarmi, che risente degli allarmi multipli nella stessa finestra; le ultime colonne danno falsi allarmi per mille richieste normali e per ora, due letture complementari del costo.

<!-- TABELLA: results/tabella_precisione.md -->

I criteri predefiniti sono verificati nella tabella seguente: il valore è la differenza di recall di `03_hybrid` rispetto al migliore dei tre concorrenti sul livello, la soglia è il margine richiesto e l'esito è booleano. Il bootstrap appaiato per ciclo quantifica l'incertezza su difficile: un intervallo interamente positivo indicherebbe un vantaggio non attribuibile al campionamento; qui l'intervallo include lo zero e il p-value non esclude l'assenza di vantaggio.

<!-- TABELLA: results/criteri_accettazione.md -->

<!-- TABELLA: results/bootstrap_appaiato.md -->

Le tabelle per difficoltà e per famiglia mostrano che `03_hybrid` ha il recall più alto ma con un margine ridotto su difficile, che il livello più debole è difficile e che i suoi mancati si concentrano in scanning-rate e accesso-idor; per `04_isolation_forest` il livello facile non è il più semplice.

<!-- TABELLA: results/confronto_difficolta.md -->

<!-- TABELLA: results/confronto_famiglie.md -->

Le challenge hanno sei episodi per categoria: `02_char_distribution` e `03_hybrid` coprono la maggior parte degli episodi, `04_isolation_forest` una quota minoritaria. Gobuster usa una wordlist diversa e misura percorsi nuovi, falsi incidenti e ritardo: `01_base`, `03_hybrid` e `04_isolation_forest` riconoscono tutti gli episodi, `02_char_distribution` nessuno. La figura riassume recall per difficoltà, falsi incidenti per ora e mancati rilevamenti.

<!-- TABELLA: results/confronto_challenge.md -->

<!-- TABELLA: results/confronto_gobuster.md -->

<!-- TABELLA: results/confronto_figura.md -->

L'elusione riporta recall e falsi incidenti per rilevatore e componente negli scenari originale, rotazione degli IP e diluizione temporale, con Δ rispetto all'originale. Payload e segnali per richiesta restano invariati; la rotazione riduce leggermente rate ed enumerazione ma aumenta la progressione e il recall complessivo di `03_hybrid`, mentre la diluizione riduce il recall complessivo e diversi componenti. Entrambe modificano i falsi incidenti.

<!-- TABELLA: results/elusione.md -->

Complessivamente `03_hybrid` ha il recall per episodio più alto, ma il vantaggio su difficile non raggiunge la soglia e l'intervallo del bootstrap include lo zero; `04_isolation_forest` segue, `02_char_distribution` è forte su injection e autenticazione ma non riconosce accesso-idor né scansione, `01_base` riconosce pochi episodi pur avendo recall alto su gobuster e produce molti falsi incidenti. Le challenge vedono `02_char_distribution` e `03_hybrid` in testa e `04_isolation_forest` con una quota minoritaria; i falsi incidenti restano elevati per i rilevatori a finestra.

# Discussione

Il risultato principale è parziale: `03_hybrid` ha il recall più alto in assoluto e su facile e medio, ma su difficile il margine resta sotto la soglia richiesta e il bootstrap non esclude che il vantaggio sia nullo. Il vantaggio non nasce da un solo componente e la copertura su injection e autenticazione è piena, ma restano scoperti accesso-idor e scanning-rate; su difficile il ritmo low-and-slow e la condivisione dell'IP con il normale avvicinano l'attacco alla variabilità legittima e i componenti a finestra faticano a separarlo senza aumentare i falsi incidenti.

Lo scostamento tra calibrazione e test è centrale. Le soglie sono scelte su `cal` con un falso incidente all'ora, ma il test ha durata, utenti e campagna diversi: per i rilevatori a finestra il tasso di falsi incidenti supera il vincolo, a indicare che quel limite non trasferisce automaticamente a una distribuzione diversa e che il valore di un falso incidente all'ora è arbitrario, non una garanzia. Per i rilevatori per richiesta lo scostamento è minore perché il contenuto è più stabile del conteggio per finestra.

I falsi incidenti sono il limite operativo più evidente: molti allarmi dello stesso IP si fondono in un incidente falso e richiedono verifica, e i rilevatori calibrati su `cal` mostrano in test un tasso superiore a quello misurato in calibrazione. `04_isolation_forest` mostra il compromesso: ha recall simile o superiore a `02_char_distribution` su alcune famiglie, ma non spiega quale caratteristica abbia determinato lo scarto, sulle challenge rileva una quota minoritaria e su gobuster tutti gli episodi. Gobuster conferma che `02_char_distribution` non generalizza a una wordlist nuova, mentre `01_base`, `03_hybrid` e `04_isolation_forest` riconoscono la scansione. Le challenge hanno intervalli ampi. L'elusione mostra che la fragilità attesa dei componenti a finestra non è uniforme: la rotazione non riduce il recall di `03_hybrid` né della progressione, anzi li aumenta, mentre la diluizione riduce il recall complessivo e alcuni componenti; payload e segnali per richiesta restano invariati. La risposta alle ipotesi è quindi solo parzialmente positiva: il vantaggio su difficile non è dimostrato, mentre restano confermati il costo in falsi incidenti e la sensibilità alla diluizione.

# Limiti

Il primo limite è il traffico normale: Locust è sintetico e più regolare del reale, con pause, raffiche e onde modellate, catalogo limitato a Juice Shop e profili predefiniti; la diagnostica aiuta ma non sostituisce una validazione su produzione. Il secondo è il numero di run: una sola run per partizione e un solo seed, quindi il bootstrap misura il campionamento dei cicli e non la variabilità tra seed o esecuzioni; con pochi cicli l'inferenza ha risoluzione finita e il p-value è mostrato come inferiore alla soglia quando il conteggio è nullo.

Calibrazione e criteri usano margini espliciti ma arbitrari: un falso incidente all'ora, 0,15 di vantaggio e 0,05 di tolleranza. Le soglie degeneri sono gestite ma mostrano componenti che si accendono al primo valore positivo o vengono disabilitati. Le challenge hanno sei episodi per categoria e intervalli larghi; gobuster usa una sola wordlist e una sola famiglia. L'elusione è offline e limitata a IP e tempi, non simula un avversario che conosce i modelli e non offusca i payload. `03_hybrid` usa un'unione logica senza interazioni apprese, `04_isolation_forest` non è spiegabile e la verità dipende da `user_agent` e `request_id`; la copertura della run attuale è completa, ma eventuali episodi mancanti o timeout ridurrebbero la copertura e le risposte 5xx restano eventi ordinari. Separare modelli e registri rende onesto il confronto, ma impedisce al sistema di conoscere la semantica degli attacchi e lo espone alla sola distribuzione del normale.

# Conclusioni

L'esperimento mostra che un rilevatore ibrido addestrato solo sul normale ottiene il recall più alto e soddisfa i criteri su facile e medio, ma non dimostra un vantaggio significativo sugli attacchi difficili, dove il margine è incerto. Il risultato ha un costo in falsi incidenti dipendente dal normale e dalla granularità, una debolezza su accesso-idor e scanning-rate e una sensibilità alla diluizione ma non alla rotazione degli IP. Separazione tra log e registri, pipeline unica, criteri predefiniti, intervalli esatti, bootstrap e rigenerazione senza nuovo traffico rendono il confronto verificabile. Le direzioni future sono più seed e run, elusione con offuscamento dei payload e migliore calibrazione o spiegazione dei componenti a finestra senza etichette.

# Appendice A

Gli esempi non sono letti dai rilevatori né dagli spiegatori: la verità di riferimento serve solo a valle per classificare gli allarmi e scegliere i casi da mostrare. La selezione è deterministica: un allarme per ciascun tipo di attacco, i primi due falsi allarmi e i tre allarmi con punteggio più alto, con spareggio sulla chiave dell'allarme; i tipi senza allarmi sono elencati a parte. Per ogni esempio la tabella mostra istante, IP, richiesta o finestra, caratteristiche, valori normali o soglia e la spiegazione sintetica di `spiegazione.py`, che confronta il valore osservato con il riferimento normale e indica il contributo dominante senza usare l'etichetta di attacco. Il comando `spiega` ripete la spiegazione su un singolo allarme o `request_id`.

<!-- TABELLA: results/allarmi_esempi.md -->

# Riferimenti

## Bibliografia scientifica

- Christopher Kruegel e Giovanni Vigna, *Anomaly Detection of Web-based Attacks*, in Proceedings of the 10th ACM Conference on Computer and Communications Security (CCS '03), Washington, DC, USA, 2003, pp. 251–261.
- Fei Tony Liu, Kai Ming Ting e Zhi-Hua Zhou, *Isolation Forest*, in Proceedings of the 8th IEEE International Conference on Data Mining (ICDM 2008), 2008, pp. 413–422.
- Bradley Efron e Robert J. Tibshirani, *An Introduction to the Bootstrap*, Chapman & Hall, 1993.
- Clopper, C. J. e Pearson, E. S., *The Use of Confidence or Fiducial Limits Illustrated in the Case of the Binomial*, Biometrika, 26(4), 1934, pp. 404–413.
- Garwood, F., *Fiducial Limits for the Poisson Distribution*, Biometrika, 28(3–4), 1936, pp. 437–442.
- Leys, C., Ley, C., Klein, O., Bernard, P. e Licata, L., *Detecting outliers: Do not use standard deviation around the mean, use absolute deviation around the median*, Journal of Experimental Social Psychology, 49(4), 2013, pp. 764–766.
- Iglewicz, B. e Hoaglin, D. C., *How to Detect and Handle Outliers*, ASQC Quality Press, 1993.
- OWASP Foundation, *OWASP Top 10:2025*, https://owasp.org/Top10/.
- OWASP Foundation, *OWASP Juice Shop*, https://owasp.org/www-project-juice-shop/.

## Materiali interni

- Glossario dei termini tecnici e fonti: `docs/DEFINIZIONI.md`.
- Configurazione dell'esperimento: `config/config.env`, `config/config.esperimento.env`.
- Codice, infrastruttura e test del progetto: `README.md`, `src/`, `deploy/`, `scripts/`, `tests/`.
