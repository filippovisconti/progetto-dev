---
title: "Attacco e difesa di un'applicazione web"
author: "Filippo Visconti"
---

# Introduzione

L'esperimento descritto in questa relazione verifica se modelli addestrati soltanto sul traffico normale riconoscano attacchi web, anche quando questi restano vicini al comportamento legittimo per parametri, percorsi e ritmo, mantenendo contenuto il numero di falsi allarmi e valutando la spiegabilità degli allarmi.

L'esperimento confronta quattro rilevatori: due operano su singole richieste (`01_base`, `02_char_distribution`), uno è ibrido e integra segnali su finestre di un minuto (`03_hybrid`), mentre l'ultimo è un Isolation Forest su finestre (`04_isolation_forest`). Poiché nessun singolo indicatore separa in modo affidabile attacchi e normale (Kruegel e Vigna, 2003), `03_hybrid` combina più segnali, e l'esperimento misura se `03_hybrid` riconosca più attacchi difficili dei rilevatori più semplici senza peggiorare sui casi facili. Non si addestra un classificatore sugli attacchi: i rilevatori apprendono soltanto il comportamento normale, vengono congelati e poi valutati sul traffico misto (traffico normale e di attacco).

# Svolgimento

## Ambiente

L'esperimento si svolge in un laboratorio isolato su reti Docker interne, senza accesso a Internet, con OWASP Juice Shop come bersaglio. Davanti a esso Nginx agisce come reverse proxy e traccia le richieste, mentre Locust genera utenti virtuali che navigano, cercano, aprono schede, usano il carrello e accedono con pause e ritmi variabili; un container dedicato esegue la campagna di attacco, e il log del proxy rimane l'unica sorgente di osservazione, di addestramento e di analisi.

![Architettura del laboratorio: Locust e Attacker raggiungono Nginx su lab_net, Nginx inoltra a Juice Shop su shop_net; log e registri alimentano la valutazione offline](docs/architettura.pdf){width=98%}

## Scelte

### Traffico normale e attacchi

Gli utenti virtuali di Locust navigano il negozio con pause ed errori, e poiché utenti e attaccanti condividono lo stesso pool di IP e ogni IP d'attacco ha una storia benigna precedente, `ip` e `user_agent` non bastano a identificare l'attaccante e sono esclusi dalle feature.

In una versione precedente della suite di generazione del traffico, gli utenti virtuali restavano attivi continuativamente con pause brevi, un solo lungo intervallo per IP, navigazione e richieste poco varie e ritmo quasi costante, con pochi confini di sessione per la progressione e una variabilità poco rappresentativa per calibrare rate ed enumerazione. Nella versione finale le sessioni sono esplicite e separate da lunghe pause, con raffiche correlate di pagine e API, flussi coerenti per profilo, percorsi e termini di ricerca più diversi anche dal catalogo reale, ritmo variabile per sessione e utente e onde di carico deterministiche. Queste correzioni dovrebbero fornire sessioni distinte alla progressione e distribuzioni di rate e query più realistiche, mitigando la scarsa rappresentatività e mantenendo determinismo da seed e riproducibilità.

Gli attacchi appartengono a quattro famiglie (injection; accesso e insecure direct object reference, IDOR; autenticazione; scanning e rate abuse) e a tre livelli di difficoltà, che formano la matrice di attacco; gli episodi sono generati in modo deterministico con `ffuf`, Nikto, sqlmap e script Python, e la difficoltà crescente avvicina gli attacchi al traffico normale per struttura, contenuto e ritmo. Sono presenti inoltre 24 challenge, attacchi sulle vulnerabilità note dello Shop dalla documentazione di OWASP Juice Shop, e fino a 72 episodi `gobuster`.

La generazione del traffico avviene prima della consegna in tre run distinte, dedicate ad addestramento, calibrazione e valutazione. La run `train` dura 4 ore, contiene solo traffico normale e addestra i quattro rilevatori fornendo le stime di mediana e dispersione, le distribuzioni dei caratteri, i modelli di progressione e tasso e le caratteristiche delle finestre, mentre `cal` dura 3 ore, contiene solo traffico normale, riceve i modelli addestrati e determina le soglie dei rilevatori senza partecipare all'addestramento. La run `test` dura 8 ore ed è la run finale unica con traffico normale e attacchi (matrice, 24 challenge OWASP, fino a 72 episodi `gobuster`), e le sue quattro fasi da 2 ore sono un piano interno di schedulazione, non una variabile, che distribuisce in otto ore `gobuster` (4 blocchi), challenge e cicli matrice evitando concentrazioni, senza cambiare payload, difficoltà, IP o etichette. Poiché contano i timestamp, nessuna analisi stratifica per fase, e modelli e soglie sono congelati perché la run misura le prestazioni.

Le tre run sono disgiunte, poiché il registro degli attacchi non esiste in `train` e `cal` ed è letto solo nella valutazione di `test`, cosicché nessuna informazione sugli attacchi entra nell'addestramento o nella calibrazione.

### Rilevatori

I rilevatori sono addestrati soltanto sulle richieste normali di `train`, non leggono il registro degli attacchi e non usano `ip` né `user_agent` come caratteristiche. Ciascuno assegna a una richiesta o a una finestra un punteggio di anomalia e genera un allarme quando supera una soglia: `01_base` usa una regola fissa pari a 5 unità di MAD, `02_char_distribution` e `04_isolation_forest` usano una sola soglia, mentre `03_hybrid` ne usa una per ciascuno dei quattro componenti. Le soglie di `02_char_distribution`, `03_hybrid` e `04_isolation_forest` sono determinate su `cal` e restano congelate su `test`.

`01_base` confronta la lunghezza dell'URI con mediana e MAD del normale. Esse sostituiscono media e deviazione standard perché sono meno influenzate dalle code lunghe, e la soglia, fissa in unità di MAD, opera sulla singola richiesta.

`02_char_distribution` deriva dal paper di Kruegel e Vigna la distribuzione dei caratteri nei parametri, stimando da `train` per nome e globalmente le frequenze e i nomi ammessi. Una richiesta riceve la verosimiglianza negativa dei caratteri più un costo per ogni nome nuovo, con smoothing per evitare probabilità nulle. Il rilevatore coglie injection e autenticazione, ma è debole su percorsi e identificativi con caratteri legittimi, e il suo punteggio sul contenuto della richiesta è chiamato componente `payload`.

`03_hybrid` affianca al componente `payload`, cioè al punteggio di `02_char_distribution` sul contenuto della richiesta, tre segnali su finestre di un minuto per IP: la progressione misura quanto una sessione resta sulle pagine d'ingresso senza raggiungere quelle interne, il tasso confronta le richieste di un IP in un minuto con la sua storia richiedendo persistenza su più finestre, e l'enumerazione cerca percorsi con lo stesso schema e identificativi variabili, come in scansione e IDOR. Ogni componente ha una propria soglia calibrata su `cal` e l'allarme risultante è l'unione di quelle sopra soglia, cosicché il componente `payload` valuta la singola richiesta mentre gli altri tre operano su finestre di un minuto per IP.

`04_isolation_forest` opera su finestre di un minuto e, per ciascuna, calcola queste caratteristiche: numero di richieste, quota di risposte 4xx e 5xx, lunghezza media dei parametri, quota di caratteri non alfanumerici, entropia di Shannon dei percorsi e numero di percorsi distinti. Un Isolation Forest addestrato sulle sole finestre normali di `train` assegna un punteggio di anomalia, confrontato con una soglia determinata su `cal`, e produce un allarme per finestra e IP. Il limite principale del rilevatore è che i suoi allarmi non sono spiegabili, poiché il punteggio nasce dalla combinazione di più caratteristiche della finestra e non indica quale abbia determinato il superamento della soglia; per questo è valutato con le stesse metriche e tabelle degli altri rilevatori, ma non offre la spiegazione dell'allarme fornita da `01_base`, `02_char_distribution` e `03_hybrid`.

### Metriche e criteri

Un evento è una richiesta normalizzata del log di Nginx, una finestra è l'intervallo di un minuto di richieste attribuite a uno stesso IP e un incidente è un gruppo di allarmi vicini secondo la distanza configurata; un allarme o un incidente è considerato vero quando intercetta almeno una richiesta di attacco, e un episodio è rilevato quando almeno un allarme copre una sua richiesta. L'associazione tra allarmi ed episodi utilizza il `request_id` per i rilevatori che lavorano sulla singola richiesta (`01_base`, `02_char_distribution` e il componente payload di `03_hybrid`), mentre per i componenti a finestra si basa sulla sovrapposizione temporale della finestra.

La misura principale è il recall per episodio, cioè la quota di episodi d'attacco in cui almeno un allarme intercetta una richiesta dell'episodio. Le altre metriche sono i falsi incidenti per ora con intervallo di confidenza, i falsi allarmi per mille richieste normali, la precisione, quota di allarmi non falsi, i falsi allarmi per ora e il ritardo tra l'inizio dell'episodio e il primo allarme (per i modelli a finestra il ritardo si misura alla fine della finestra). Il recall complessivo è una micro-media, ossia la somma degli episodi rilevati divisa per il numero totale di episodi, dunque una media pesata e non una media di medie.

Per `02_char_distribution` e `04_isolation_forest` esiste una sola soglia, mentre `03_hybrid` ne ha quattro, una per ciascun componente (`payload`, progressione, tasso, enumerazione). La calibrazione avviene su `cal` considerando i punteggi degli allarmi, ordinati dal più alto al più basso, come candidate soglie: abbassando la soglia si attivano più allarmi e aumentano i falsi incidenti, perciò fra tutti i valori osservati si sceglie la soglia più bassa per cui sul normale di `cal` restano al massimo 1 falso incidente all'ora. Per `03_hybrid` il limite di 1 falso incidente all'ora è ripartito in parti uguali tra i quattro componenti e, se l'unione degli allarmi supera comunque il limite complessivo, le soglie vengono alzate via via finché il limite rientra. Le soglie così ottenute vengono congelate e applicate a `test`. `01_base` non effettua calibrazione e usa la regola fissa a 5 unità di MAD. Il valore di 1 falso incidente all'ora è una scelta arbitraria usata solo per fissare le soglie, non un criterio di valutazione.

I criteri di accettazione sono definiti prima della valutazione su `test`, per evitare che vengano scelti in base ai risultati osservati. `hard` confronta `03_hybrid` con il migliore tra `01_base`, `02_char_distribution` e `04_isolation_forest` sugli episodi difficili, mentre `easy` e `medium` verificano che `03_hybrid` non peggiori, oltre il margine, rispetto al miglior degli altri tre. Tutte le condizioni sono necessarie e l'esito è binario.

L'incertezza del confronto si stima con un bootstrap appaiato sui cicli della matrice, estraendo con reimmissione i cicli completi di 36 episodi, tenendo insieme gli episodi dello stesso ciclo e ricalcolando la differenza tra `03_hybrid` e il concorrente. Il campionamento è appaiato perché ogni episodio è valutato da tutti i rilevatori sugli stessi casi, mentre campionarli separatamente mescolerebbe episodi diversi e sovrastimerebbe la variabilità. Il p-value è la frazione di ricampionamenti in cui il vantaggio non è positivo.

### Elusione offline

Per verificare la robustezza dei rilevatori si riapplicano i modelli e le soglie congelati agli episodi della matrice di `test`, cambiando soltanto IP e tempi. Le tre varianti confrontano gli episodi originali, la rotazione degli IP tra le richieste dello stesso episodio e la diluizione temporale che allunga la sequenza, senza generare nuovo traffico né modificare i payload.

L'attacco non cerca di rendere il payload simile al normale, ma di mostrare la fragilità dei rilevatori che aggregano richieste per IP o nel tempo: la rotazione degli IP spezza la storia dell'indirizzo e limita l'efficacia dei rilevatori che sfruttano progressione, tasso, enumerazione e Isolation Forest, mentre la diluizione allunga l'intervallo e abbassa la densità degli allarmi a finestra. I componenti che valutano la singola richiesta non vengono aggirati, perché il contenuto resta lo stesso; infatti il componente payload di `03_hybrid`, il punteggio di `02_char_distribution` e la lunghezza di `01_base` restano invariati.

## Realizzazione

La run `test` esegue in parallelo Locust e la campagna di attacco: il traffico normale resta attivo per otto ore, mentre matrice, challenge e `gobuster` seguono il piano di schedulazione interno. La pipeline di valutazione addestra e calibra su `train` e `cal`, applica i modelli congelati a `test`, costruisce allarmi e incidenti, li confronta con le etichette tramite `request_id` e calcola metriche, bootstrap e tabelle.

### Riproducibilità

L'esperimento è rigenerabile dai dati pubblicati, poiché la pipeline esegue il download, la verifica delle impronte crittografiche, l'addestramento, la calibrazione, la valutazione, le tabelle e la relazione senza generare nuovo traffico. Seed, durate, profili e parametri sono nei file di configurazione, e l'ordinamento deterministico, l'arrotondamento uniforme e le immagini fissate per digest e piattaforma rendono i risultati riproducibili su macchine diverse.

# Conclusione

<!-- TABELLA: results/tabella_valutazione.md -->

<!-- TABELLA: results/tabella_precisione.md -->

In ogni riga dei criteri, `valore` indica la differenza di recall di `03_hybrid` rispetto al concorrente, `soglia` il margine richiesto ed `esito` se la condizione è soddisfatta.

<!-- TABELLA: results/criteri_accettazione.md -->

Il bootstrap appaiato per ciclo quantifica l'incertezza del vantaggio, e un intervallo tutto sopra zero indica un vantaggio non attribuibile al caso.

<!-- TABELLA: results/bootstrap_appaiato.md -->

<!-- TABELLA: results/confronto_difficolta.md -->

<!-- TABELLA: results/confronto_famiglie.md -->

<!-- TABELLA: results/confronto_challenge.md -->

<!-- TABELLA: results/confronto_gobuster.md -->

<!-- TABELLA: results/confronto_figura.md -->

<!-- TABELLA: results/elusione.md -->

## Interpretazione dei risultati

I criteri di accettazione risultano soddisfatti, poiché `03_hybrid` ottiene il recall più alto e supera il migliore concorrente sugli episodi difficili, mentre su facili e medi non peggiora. Il vantaggio su difficile è confermato dal bootstrap, con intervallo interamente positivo. `02_char_distribution` e `04_isolation_forest` seguono con lo stesso recall complessivo, ma il secondo non spiega gli allarmi e sulle challenge non rileva alcun episodio, mentre `01_base` riconosce pochi episodi, pur ottenendo un recall alto su `gobuster`, e produce molti falsi incidenti.

Nonostante questi risultati, il punto debole di `03_hybrid` resta la famiglia scanning-rate, dove si concentrano tutti i mancati rilevamenti e il livello facile ha il recall più basso, mentre altrove il rilevatore copre quasi tutti gli episodi. Sulle challenge condivide il risultato con `02_char_distribution`, mentre `04_isolation_forest` resta inefficace. Nell'elusione offline la rotazione degli IP riduce il recall dei componenti a finestra, mentre il componente payload di `03_hybrid` e `02_char_distribution` restano invariati, come atteso per i segnali per richiesta. I falsi allarmi restano elevati per i rilevatori a finestra, soprattutto per `04_isolation_forest` e `03_hybrid`: il contenimento dei falsi incidenti è il principale limite operativo.

## Limiti

L'esperimento ha luogo in un laboratorio unico e sintetico, con un solo bersaglio e una rete ridotta, e i rilevatori vedono soltanto il log del proxy, senza log applicativi. Inoltre gli strumenti sono pochi e noti e la matrice è deterministica anziché prodotta da un attaccante reale che reagisce alle difese.

Il traffico normale è generato da Locust ed è più regolare di quello reale. Non si simula un attaccante che conosca modelli e soglie, poiché l'elusione si limita a rotazione degli IP e diluizione temporale senza offuscamento dei payload, e `04_isolation_forest` non è trasparente.

# Appendice A

Gli esempi seguenti, prodotti dalla pipeline senza accesso ai registri degli attacchi, mostrano per ciascun rilevatore un allarme con istante, IP, richiesta o finestra, caratteristiche, valori normali, soglia e spiegazione sintetica.

<!-- TABELLA: results/allarmi_esempi.md -->

# Riferimenti

## Bibliografia scientifica

- Christopher Kruegel e Giovanni Vigna, *Anomaly Detection of Web-based Attacks*, in Proceedings of the 10th ACM Conference on Computer and Communications Security (CCS '03), Washington, DC, USA, 2003, pp. 251–261.
- Clarence Chio e David Freeman, *Machine Learning and Security*, O'Reilly, 2018 (cap. 3) e materiale `ch03-lab`.
- Fei Tony Liu, Kai Ming Ting e Zhi-Hua Zhou, *Isolation Forest*, in Proceedings of the 8th IEEE International Conference on Data Mining (ICDM 2008), 2008, pp. 413–422.
- Bradley Efron e Robert J. Tibshirani, *An Introduction to the Bootstrap*, Chapman & Hall, 1993.
- OWASP Foundation, *OWASP Juice Shop* e *OWASP Top 10*.

## Materiali interni

- Glossario dei termini tecnici e fonti: `docs/DEFINIZIONI.md`.
- Configurazione dell'esperimento: `config/config.env`, `config/config.esperimento.env`.
- Codice, infrastruttura e test del progetto: `README.md`, `src/`, `deploy/`, `scripts/`, `tests/`.
