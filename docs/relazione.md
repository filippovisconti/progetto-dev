---
title: "Attacco e difesa di un'applicazione web"
author: "Filippo Visconti"
---

# Introduzione

L'esperimento verifica se modelli addestrati soltanto sul traffico normale riconoscano attacchi web, anche vicini al comportamento legittimo per parametri, percorsi e ritmo, mantenendo contenuto il numero di falsi allarmi e valutando la spiegabilità degli allarmi.

L'esperimento confronta quattro rilevatori: due basati su singole richieste (`01_base`, `02_char_distribution`), un rilevatore ibrido che integra segnali su finestre di un minuto (`03_hybrid`) e un rilevatore Isolation Forest su finestre (`04_isolation_forest`). `03_hybrid` combina più segnali perché nessun singolo indicatore separa in modo affidabile attacchi e normale (Kruegel e Vigna, 2003). L'esperimento misura se `03_hybrid` riconosca più attacchi difficili dei rilevatori più semplici senza peggiorare sui casi facili. Non si addestra un classificatore sugli attacchi: i rilevatori apprendono solo il comportamento normale, vengono congelati e poi valutati sul traffico misto (traffico normale e di attacco).

# Svolgimento

## Ambiente

L'esperimento gira in un laboratorio isolato su reti Docker interne, senza accesso a Internet. OWASP Juice Shop è il bersaglio. Nginx si trova davanti a esso come reverse proxy e tiene traccia delle richieste. Locust genera utenti virtuali che navigano, cercano, aprono schede, usano il carrello e accedono con pause e ritmi variabili. Un container dedicato esegue la campagna di attacco verso il bersaglio. Il log del proxy è l'unica sorgente di osservazione, di addestramento e di analisi.

![Architettura del laboratorio: Locust e Attacker raggiungono Nginx su lab_net, Nginx inoltra a Juice Shop su shop_net; log e registri alimentano la valutazione offline](docs/architettura.pdf){width=98%}

## Scelte

### Traffico normale e attacchi

Gli utenti virtuali di Locust navigano il negozio con pause ed errori. Utenti e attaccanti condividono lo stesso pool di IP e ogni IP d'attacco ha una storia benigna precedente: `ip` e `user_agent`, dunque, non bastano ad identificare l'attaccante e sono esclusi dalle feature.

Gli attacchi appartengono a quattro famiglie (injection; accesso e insecure direct object reference, IDOR; autenticazione; scanning e rate abuse) e a tre livelli di difficoltà, che formano la matrice di attacco. Gli episodi sono generati in modo deterministico con `ffuf`, Nikto, sqlmap e script Python. La difficoltà crescente cerca di avvicinare gli attacchi al traffico normale per struttura, contenuto e ritmo. Sono presenti inoltre 24 challenge, cioè attacchi sulle vulnerabilità note dello Shop tratte dalla documentazione di OWASP Juice Shop, e fino a 72 episodi `gobuster`.

La generazione del traffico è fatta a monte della consegna e consiste in tre run distinte:

- `train`, durata 4 ore: contiene solo traffico normale e serve ad addestrare i quattro rilevatori, fornendo le stime di mediana e dispersione, le distribuzioni dei caratteri, i modelli di progressione e tasso e le caratteristiche delle finestre.
- `cal`, durata 3 ore: contiene solo traffico normale; riceve i modelli addestrati e serve a determinare le soglie dei rilevatori, senza partecipare all'addestramento.
- `test`, durata 8 ore: è la run finale unica e contiene traffico normale insieme agli attacchi (matrice di attacco, 24 challenge OWASP e fino a 72 episodi `gobuster`) distribuiti in quattro fasi consecutive da 2 ore. Modelli e soglie sono già congelati e questa run serve esclusivamente a misurarne le prestazioni.

Le tre run sono disgiunte: il registro degli attacchi non esiste in `train` e `cal` ed è letto solo durante la valutazione di `test`, così nessuna informazione sugli attacchi entra nell'addestramento o nella calibrazione.

### Rilevatori

I rilevatori sono addestrati soltanto sulle richieste normali di `train`, non leggono il registro degli attacchi e non usano `ip` né `user_agent` come caratteristiche. Ogni rilevatore assegna a una richiesta o a una finestra un punteggio di anomalia e genera un allarme quando il punteggio supera una soglia. `01_base` usa una regola fissa pari a 5 unità di MAD; `02_char_distribution` e `04_isolation_forest` usano una sola soglia, mentre `03_hybrid` ne usa una per ciascuno dei quattro componenti. Le soglie di `02_char_distribution`, `03_hybrid` e `04_isolation_forest` vengono determinate su `cal` e restano poi congelate su `test`.

`01_base` confronta la lunghezza dell'URI con mediana e MAD del normale. Mediana e MAD sostituiscono media e deviazione standard perché sono meno influenzate dalle code lunghe. La soglia resta fissa in unità di MAD e opera sulla singola richiesta.

`02_char_distribution` deriva dal paper di Kruegel e Vigna la distribuzione dei caratteri nei parametri: da `train` stima per nome e globalmente le frequenze e i nomi ammessi. Una richiesta riceve la verosimiglianza negativa dei caratteri più un costo per ogni nome nuovo, con smoothing per evitare probabilità nulle. Il rilevatore coglie injection e autenticazione, ma è debole su percorsi e identificativi con caratteri legittimi. Il suo punteggio sul contenuto della richiesta è chiamato componente `payload`.

`03_hybrid` affianca al componente `payload`, cioè al punteggio di `02_char_distribution` sul contenuto della richiesta, tre segnali su finestre di un minuto per IP. La progressione misura quanto una sessione resta sulle pagine d'ingresso senza raggiungere quelle interne. Il tasso confronta le richieste di un IP in un minuto con la sua storia e richiede persistenza su più finestre. L'enumerazione cerca percorsi con lo stesso schema e identificativi variabili, come in scansione e IDOR. Ogni componente ha una propria soglia calibrata su `cal` e l'allarme risultante è l'unione delle componenti sopra soglia: il componente `payload` valuta la singola richiesta, mentre gli altri tre operano su finestre di un minuto per IP.

`04_isolation_forest` opera su finestre di un minuto. Per ciascuna finestra calcola le seguenti caratteristiche: numero di richieste, quota di risposte 4xx e 5xx, lunghezza media dei parametri, quota di caratteri non alfanumerici, entropia di Shannon dei percorsi e numero di percorsi distinti. Un Isolation Forest addestrato sulle sole finestre normali di `train` assegna un punteggio di anomalia, che viene confrontato con una soglia determinata su `cal` e produce un allarme per finestra e IP. Il limite principale di questo rilevatore è che i suoi allarmi non sono spiegabili: il punteggio nasce dalla combinazione di più caratteristiche della finestra e non indica quale abbia determinato il superamento della soglia. Per questo è valutato con le stesse metriche e tabelle degli altri rilevatori, ma non offre la spiegazione dell'allarme fornita da `01_base`, `02_char_distribution` e `03_hybrid`.

### Metriche e criteri

Un evento è una richiesta normalizzata del log di Nginx, una finestra è l'intervallo di un minuto di richieste attribuite a uno stesso IP e un incidente è un gruppo di allarmi vicini secondo la distanza configurata. Un allarme o un incidente è considerato vero quando intercetta almeno una richiesta di attacco, e un episodio è rilevato quando almeno un allarme copre una sua richiesta. L'associazione tra allarmi ed episodi utilizza il `request_id` per i rilevatori che lavorano sulla singola richiesta (`01_base`, `02_char_distribution` e il componente payload di `03_hybrid`), mentre per i componenti a finestra si basa sulla sovrapposizione temporale della finestra.

La misura principale è il recall per episodio, cioè la quota di episodi d'attacco in cui almeno un allarme intercetta una richiesta dell'episodio. Le altre metriche sono i falsi incidenti per ora con il relativo intervallo di confidenza, i falsi allarmi per mille richieste normali, la precisione intesa come quota di allarmi non falsi, i falsi allarmi per ora e il ritardo tra l'inizio dell'episodio e il primo allarme (per i modelli a finestra il ritardo si misura alla fine della finestra). Il recall complessivo è una micro-media: somma tutti gli episodi rilevati e divide per il numero totale di episodi, quindi è una media pesata sul numero di episodi e non una media di medie.

Per `02_char_distribution` e `04_isolation_forest` esiste una sola soglia, mentre `03_hybrid` ne ha quattro, una per ciascun componente (`payload`, progressione, tasso, enumerazione). La calibrazione avviene su `cal`. Si considerano i punteggi degli allarmi prodotti su `cal`, ordinati dal più alto al più basso, come candidate soglie: abbassando la soglia si attivano più allarmi e aumentano i falsi incidenti. Fra tutti i valori osservati si sceglie la soglia più bassa per cui sul normale di `cal` restano al massimo 1 falso incidente all'ora. Per `03_hybrid` il limite di 1 falso incidente all'ora è ripartito in parti uguali tra i quattro componenti; se l'unione degli allarmi dei componenti supera comunque il limite complessivo, le soglie vengono alzate di un passo alla volta finché il limite rientra. Le soglie così ottenute vengono congelate e applicate a `test`; `01_base` non effettua calibrazione e usa la regola fissa a 5 unità di MAD. Il valore di 1 falso incidente all'ora è una scelta arbitraria usata solo per fissare le soglie e non un criterio di valutazione.

I criteri di accettazione sono definiti prima di eseguire la valutazione su `test`, per evitare che vengano scelti in base ai risultati osservati. `hard` confronta `03_hybrid` con il migliore tra `01_base`, `02_char_distribution` e `04_isolation_forest` sugli episodi difficili. `easy` e `medium` verificano che `03_hybrid` non peggiori, oltre il margine, rispetto al miglior degli altri tre. Tutte le condizioni sono necessarie e l'esito è binario.

L'incertezza del confronto si stima con un bootstrap appaiato sui cicli della matrice. Si estraggono con reimmissione i cicli completi di 36 episodi, mantenendo insieme gli episodi dello stesso ciclo e ricalcolando la differenza tra `03_hybrid` e il concorrente. Il campionamento è appaiato perché ogni episodio è valutato da tutti i rilevatori sugli stessi casi. Campionare i rilevatori separatamente mescolerebbe episodi diversi e sovrastimerebbe la variabilità. Il p-value è la frazione di ricampionamenti in cui il vantaggio non è positivo.

### Elusione offline

Per verificare la robustezza dei rilevatori si riapplicano i modelli e le soglie congelati agli episodi della matrice di `test`, cambiando soltanto IP e tempi. Le varianti sono tre: si confrontano gli episodi originali, la rotazione degli IP tra le richieste dello stesso episodio e la diluizione temporale che allunga la sequenza. Non si genera nuovo traffico e non si modificano i payload.

L'attacco non cerca di rendere il payload simile al normale: cerca di mostrare la fragilità dei rilevatori che aggregano richieste per IP o nel tempo. La rotazione degli IP spezza la storia dell'indirizzo e limita l'efficacia dei rilevatori che sfruttano progressione, tasso, enumerazione e Isolation Forest. La diluizione allunga l'intervallo e abbassa la densità degli allarmi a finestra. I componenti che valutano la singola richiesta non vengono aggirati, perché il contenuto resta lo stesso: il componente payload di `03_hybrid`, il punteggio di `02_char_distribution` e la lunghezza di `01_base` restano invariati.

## Realizzazione

La run `test` si genera eseguendo in parallelo Locust e la campagna di attacco: il traffico normale resta attivo per tutte le otto ore, mentre matrice, challenge e `gobuster` seguono il piano a quattro fasi. La pipeline di valutazione carica `train` e `cal` per addestrare e calibrare, applica i modelli congelati a `test`, costruisce allarmi e incidenti, li confronta con le etichette degli episodi tramite `request_id` e calcola metriche, bootstrap e tabelle.

### Riproducibilità

Tutto l'esperimento è rigenerabile dai dati pubblicati: la pipeline esegue il download, la verifica delle impronte crittografiche, l'addestramento, la calibrazione, la valutazione, le tabelle e la relazione senza generare nuovo traffico. Seed, durate, profili e parametri sono nei file di configurazione. L'ordinamento deterministico, l'arrotondamento uniforme e le immagini fissate per digest e piattaforma rendono i risultati riproducibili su macchine diverse.

# Conclusione

<!-- TABELLA: results/tabella_valutazione.md -->

<!-- TABELLA: results/tabella_precisione.md -->

In ogni riga dei criteri, `valore` è la differenza di recall di `03_hybrid` rispetto al concorrente, `soglia` è il margine richiesto ed `esito` indica se la condizione è soddisfatta.

<!-- TABELLA: results/criteri_accettazione.md -->

Il bootstrap appaiato per ciclo quantifica l'incertezza del vantaggio; un intervallo tutto sopra zero indica un vantaggio non attribuibile al caso.

<!-- TABELLA: results/bootstrap_appaiato.md -->

<!-- TABELLA: results/confronto_difficolta.md -->

<!-- TABELLA: results/confronto_famiglie.md -->

<!-- TABELLA: results/confronto_challenge.md -->

<!-- TABELLA: results/confronto_gobuster.md -->

<!-- TABELLA: results/confronto_figura.md -->

<!-- TABELLA: results/elusione.md -->

## Interpretazione dei risultati

I criteri di accettazione sono soddisfatti: `03_hybrid` ottiene il recall più alto e supera il migliore concorrente sugli episodi difficili, mentre su facili e medi non peggiora. Il vantaggio su difficile è confermato dal bootstrap, con intervallo interamente positivo. `02_char_distribution` e `04_isolation_forest` seguono con lo stesso recall complessivo, ma il secondo non spiega gli allarmi e sulle challenge non rileva alcun episodio. `01_base` riconosce pochi episodi, pur ottenendo un recall alto su `gobuster`, e produce molti falsi incidenti.

Il punto debole di `03_hybrid` resta la famiglia scanning-rate, dove si concentrano tutti i mancati rilevamenti e il livello facile ha il recall più basso; fuori da questa famiglia il rilevatore copre quasi tutti gli episodi. Sulle challenge condivide il risultato con `02_char_distribution`, mentre `04_isolation_forest` resta inefficace. Nell'elusione offline la rotazione degli IP riduce il recall dei componenti a finestra, mentre il componente payload di `03_hybrid` e `02_char_distribution` restano invariati, come atteso per i segnali per richiesta. I falsi allarmi restano elevati per i rilevatori a finestra, soprattutto per `04_isolation_forest` e `03_hybrid`: il contenimento dei falsi incidenti è il principale limite operativo.

## Limiti

L'esperimento ha luogo in un laboratorio unico e sintetico, con un solo bersaglio e una rete ridotta. I rilevatori vedono soltanto il log del proxy, senza log applicativi. Gli strumenti sono pochi e noti, la matrice è deterministica anziché prodotta da un attaccante reale che reagisce alle difese.

Il traffico normale è generato da Locust ed è più regolare di quello reale. Non si simula un attaccante che conosca modelli e soglie; l'elusione si limita a rotazione degli IP e diluizione temporale, senza offuscamento dei payload. `04_isolation_forest` non è trasparente.

# Appendice A

Gli esempi seguenti sono prodotti dalla pipeline senza accesso ai registri degli attacchi e mostrano, per ciascun rilevatore, un allarme con istante, IP, richiesta o finestra, caratteristiche, valori normali, soglia e spiegazione sintetica.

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
