---
title: "Attacco e difesa di un'applicazione web"
author: "Filippo Visconti"
---

# Domanda di fondo

La relazione esamina se un rilevatore di anomalie, addestrato solo sul normale, riconosca attacchi web anche mimetici. Un'allerta è facile per attività anomale, difficile per attacchi vicini al traffico legittimo. Un laboratorio con un negozio vulnerabile dietro un reverse proxy che registra il traffico, un generatore di utenti virtuali, una campagna di attacchi e più rilevatori a confronto misura l'efficacia sugli attacchi difficili entro un livello controllato di falsi allarmi. Kruegel e Vigna (2003) combinano più segnali.

# Ambiente

Glossario: `docs/DEFINIZIONI.md`.

L'ambiente isolato comprende OWASP Juice Shop, un proxy inverso Nginx che registra le richieste, Locust per gli utenti virtuali e un container di attacco; tutto il traffico resta su due reti Docker interne. Il proxy registra richieste e corpo troncato; una normalizzazione deduplica, ordina e segnala righe malformate.

| Voce | Valori |
| --- | --- |
| Immagini | Juice Shop `v20.5.0`, Nginx `1.27`, Python `3.13-slim`, Locust `latest` con digest fisso; immagini locali `cyberai-valutazione:local` e `cyberai-attacker:local`; piattaforma unica `linux/amd64` |
| Reti isolate | `lab_net` (`172.28.0.0/16`) per client, Nginx e attacker; `shop_net` (`172.29.0.0/16`) solo per Nginx e Juice Shop |
| Volumi Docker | `nginx_logs`, `locust_results`, `attacker_out` |
| Profili Locust | tre profili pesati: navigatore, acquirente e distratto; 30 utenti virtuali nella configurazione di produzione |
| Run, durate e seed | `train` 90 minuti (seed 101); `val` 180 minuti (seed 202); `test1`, `test2`, `test3` 75 minuti ciascuna (seed 303, 304, 305); `challenge` 15 minuti (seed 306); warmup 60 secondi scartato |
| Campagna matrice | quattro famiglie (injection, accesso/IDOR, autenticazione, scanning/rate) per tre difficoltà (facile, media, difficile), con 3 episodi per cella: 36 episodi per ciclo ripetuti nella finestra utile dei test |
| Campagna challenge | 24 challenge Juice Shop in quattro gruppi, ciascuna ripetuta 5 volte |
| Strumenti | `ffuf` 2.3.0, Nikto 2.6.1, sqlmap 1.10.12 e script Python; seed di campagna 411, 412, 413 per `test1`–`test3` e 414 per `challenge` |
| Log e body | access log JSON di Nginx; corpo registrato fino a 131072 byte; manifest e registri per run |

# Traffico e attacchi

Il traffico normale nasce da utenti virtuali che navigano ricerche, schede prodotto, carrello e login con ritmi variabili, pause ed errori. Utenti e attaccanti condividono lo stesso pool di IP, con storia benigna degli IP d'attacco: l'IP non è una caratteristica. Gli attacchi coprono tre difficoltà e quattro famiglie: injection; accesso e insecure direct object reference (IDOR); autenticazione; scanning e rate abuse. Gli strumenti sono `ffuf`, Nikto, sqlmap e script; la campagna ripete cicli di trentasei episodi con varianti da seed.

# Rilevatori

L'addestramento caratterizza il normale, la validazione fissa le soglie e il test misura la prestazione; i rilevatori apprendono tutto solo dall'addestramento, senza IP né user-agent.

01_base confronta la lunghezza dell'URI con mediana e MAD, con soglia fissa robusta alla coda lunga.

02_char_distribution apprende i caratteri abituali di parametri, query e corpo e segnala caratteri insoliti e nomi mai visti; è efficace su injection e autenticazione, non su minacce basate su percorso e identificativi.

03_hybrid affianca al payload di 02_char_distribution tre segnali su finestre di un minuto:

- **progressione**: quanto una sessione resta sulle pagine d'ingresso senza raggiungere quelle interne, con reset dopo cinque minuti;
- **tasso**: confronto tra richieste di un IP in un minuto e il suo valore abituale, persistente in due finestre su tre;
- **enumerazione**: percorsi con numero finale sotto lo stesso schema (ad esempio `/rest/basket/{n}`), con identificativi distinti e schemi mai visti, per IDOR e scansione.

Ogni segnale ha una soglia calibrata sulla validazione e il budget di falsi incidenti è diviso equamente. Un allarme scatta oltre soglia: il payload segnala richieste singole, gli altri finestre per IP. Quando la soglia calibrata è pari a zero, come può accadere per la progressione, l'allarme scatta al primo valore strettamente positivo.

# Valutazione

## Unità di conteggio e metriche

La valutazione misura il riconoscimento degli attacchi con rumore gestibile e il vantaggio di 03_hybrid sui casi difficili senza peggiorare i facili. Richiesta, finestra di un minuto per IP, allarme e incidente di allarmi ravvicinati secondo `INCIDENT_GAP_SEC` sono i concetti di base. Un allarme o incidente è vero se intercetta una richiesta d'attacco; un episodio è rilevato se un allarme ne copre una; i falsi allarmi si contano solo su richieste normali.

La misura principale è il `recall per episodio`, quota di episodi rilevati a budget concordato di falsi incidenti/ora normali; il budget principale di un falso incidente per ora e quello secondario di un falso allarme per ora sono scelte arbitrarie stabilite all'inizio del progetto, non ottimizzate sui dati. Le secondarie sono falsi incidenti/ora con intervallo medio tra incidenti, falsi allarmi per mille richieste normali, precisioni (quota di non falsi su incidenti o allarmi) e falsi allarmi/ora. Il ritardo medio misura sui rilevati i secondi tra inizio e primo allarme (fine finestra per i modelli a finestra). Il recall complessivo è una micro-media sugli episodi (rilevati diviso totale, senza pesare di più run o categorie); la media macro tratta i tre livelli di difficoltà allo stesso modo. I componenti a finestra emettono un allarme per finestra e IP e coprono un episodio se la finestra contiene una sua richiesta; il payload opera per richiesta con matching sul `request_id`.

Nella prima tabella i modelli sono 1, 2, 3: riporta le soglie adottate (valore calibrato su validazione, quattro soglie per 03_hybrid, regola fissa per 01_base), ore esposte, falsi incidenti/ora sul test con IC, lettura `1 ogni N min` e conteggio assoluto, valore di validazione e compatibilità con il budget, recall con IC e mancati/totale, e ritardo in secondi come media, mediana e p95. Recall alti, falsi incidenti e ritardo bassi sono migliori.

<!-- TABELLA: results/tabella_valutazione.md -->

La seconda tabella riporta, per gli stessi modelli, precisioni, falsi allarmi/1000 richieste normali e falsi allarmi/ora; precisioni alte e falsi allarmi bassi sono migliori.

<!-- TABELLA: results/tabella_precisione.md -->

01_base supera il budget e manca molti episodi; 02_char_distribution e 03_hybrid lo rispettano. 01_base riconosce una parte di injection e scanning ma non accesso/IDOR né autenticazione; 02_char_distribution copre injection e autenticazione ma non accesso/IDOR né scanning; 03_hybrid copre tutte e quattro le famiglie, mantenendo injection e autenticazione, e soddisfa i criteri.

I criteri di accettazione sono fissati prima di osservare il test e hanno funzione di promozione o bocciatura: senza regole dichiarate in anticipo, confrontare tre rilevatori su più metriche permetterebbe di scegliere a posteriori quella più favorevole a 03_hybrid. L'obiettivo non è premiare numeri alti in assoluto, ma verificare che 03_hybrid migliori i rilevatori più semplici soprattutto sui casi difficili, senza perdere terreno su quelli facili e restando dentro il budget di falsi incidenti/ora. Le righe della tabella sono condizioni tutte necessarie: in ciascuna `valore` è la differenza di recall rispetto al termine di confronto (positiva se 03_hybrid riconosce più episodi), `soglia` la differenza minima richiesta ed `esito` l'esito del confronto.

<!-- TABELLA: results/criteri_accettazione.md -->

Il criterio `hard` confronta 03_hybrid con il migliore tra 01_base e 02_char_distribution sugli episodi difficili: il termine di confronto è il massimo dei due recall e la differenza deve raggiungere il margine positivo in `soglia`. `macro` applica lo stesso confronto alla media aritmetica dei tre livelli di difficoltà, che pesano ugualmente a prescindere dal numero di episodi; serve a verificare che il vantaggio non dipenda da un solo livello. `easy` e `medium` confrontano 03_hybrid con 02_char_distribution ai rispettivi livelli: qui la soglia è negativa e rappresenta il calo massimo tollerato, perché l'obiettivo è non peggiorare rispetto al concorrente più forte, non vincere. Il riferimento è 02_char_distribution e non 01_base perché quest'ultimo, con regola fissa e fuori dal budget, è un termine di paragone debole nei livelli facili e medi. L'ultima riga verifica il budget di falsi incidenti/ora: `valore` riporta l'esito dei tre rilevatori, `esito` riguarda il solo 03_hybrid, perché il vincolo decisivo è che il rilevatore proposto rispetti il budget.

Il test si basa su un numero limitato di episodi: la differenza osservata è una stima che può dipendere dal campione particolare di attacchi usato. Il bootstrap appaiato stima questa variabilità senza raccogliere nuovi dati. Si estraggono ripetutamente, con reimmissione, tante run quante sono quelle disponibili (servono almeno due run), includendo ogni volta tutti gli episodi della run estratta; una run può ricomparire più volte o non essere estratta. Su ciascun campione si ricalcola il `delta` con la stessa regola del criterio. L'estrazione è appaiata perché ogni episodio porta con sé l'esito di tutti i rilevatori: il confronto avviene sempre sugli stessi casi, e gli episodi della stessa run restano insieme perché condividono traffico e condizioni. Ricampionare i rilevatori in modo indipendente mescolerebbe episodi diversi e gonfierebbe la variabilità della differenza, rispondendo a una domanda diversa. `hard` ricampiona solo gli episodi difficili, `macro` tutti i livelli; la colonna `episodi` riporta quanti episodi entrano nel confronto, mentre `cluster (n)` riporta `run` e quante run vengono ricampionate. Un seed fisso rende il procedimento riproducibile; numero di ricampionamenti e livello `alpha` sono in calce.

<!-- TABELLA: results/bootstrap_appaiato.md -->

Nella tabella `delta` è il vantaggio osservato, `IC inf` e `IC sup` delimitano l'intervallo di confidenza al livello `1 − alpha` in calce, cioè la finestra che contiene la quota centrale dei vantaggi ottenuti nei ricampionamenti; un intervallo interamente sopra zero indica un vantaggio positivo non attribuibile al caso. Il `p-value` è la quota di ricampionamenti con vantaggio non positivo (minore o uguale a zero): più è piccolo, meno il risultato è compatibile con l'assenza di vantaggio, e `<0.0001` indica che nessun ricampionamento ha prodotto un vantaggio nullo o negativo entro la precisione di visualizzazione. Nella tabella l'intervallo è tutto sopra zero e il suo estremo inferiore supera anche la soglia di accettazione, quindi il vantaggio supera il margine richiesto. Il bootstrap non sostituisce i criteri: quantifica l'incertezza attorno al risultato osservato, mentre i criteri decidono se il risultato è sufficiente. Il p-value bootstrap non è la probabilità che 03_hybrid sia il migliore: misura solo quanto spesso il ricampionamento produrrebbe un non-vantaggio.

La tabella per difficoltà riporta recall sui tre livelli, media macro e falsi allarmi/ora: 03_hybrid resta elevato ovunque entro il budget, 01_base lo supera largamente e cala con la difficoltà, 02_char_distribution resta su valori simili nei tre livelli.

<!-- TABELLA: results/confronto_difficolta.md -->

La tabella riporta il recall per famiglia di attacco.

<!-- TABELLA: results/confronto_famiglie.md -->

La tabella delle challenge riporta il recall per categoria OWASP e complessivo: 02_char_distribution e 03_hybrid coprono controllo degli accessi, injection e autenticazione con lo stesso richiamo complessivo, mentre 01_base resta più indietro; resta scoperta la categoria configurazioni errate.

<!-- TABELLA: results/confronto_challenge.md -->

La figura mostra recall, falsi incidenti/ora e mancati per difficoltà.

<!-- TABELLA: results/confronto_figura.md -->

## Mancati

I mancati di 03_hybrid sono concentrati nella famiglia scanning-rate e cadono nel livello facile; medio e difficile non hanno mancati. La difficoltà facile usa `ffuf` sull'endpoint di ricerca già noto con parole comuni, quindi assomiglia alla navigazione normale e nessun componente supera la soglia; medio e difficile espongono percorsi e template sconosciuti o raffiche più marcate, intercettati da enumerazione e tasso. Il livello facile è il più debole perché è il più mimetico per i segnali statistici, non perché sia poco visibile a un analista.

# Baseline

Il riferimento è addestrato solo sul normale, senza registro attacchi e senza `ip` o `user_agent` come feature, e resta fuori dai criteri D28 e dalle tabelle principali; il report dedicato raccoglie le stesse metriche del nucleo, dalla calibrazione su validazione alle challenge.

<!-- TABELLA: results/baseline_04.md -->

# Generalizzazione

Sezione da completare dopo la conclusione della run di conferma `lunga` con `gobuster`: la campagna è in corso e i dati generalizzati non sono ancora valutati. Fino ad allora nessun risultato di generalizzazione viene riportato o stimato.

# Elusione

L'esperimento offline riapplica i modelli calibrati su train/val originali ai log di test modificati, senza nuove run Docker; il report seguente riporta per rilevatore e componente gli effetti di rotazione IP e diluizione temporale e il limite del payload.

<!-- TABELLA: results/elusione.md -->

# Limiti

Limiti: laboratorio unico e sintetico, copertura limitata ai log del proxy con corpo troncato e pochi strumenti, challenge solo lato server, configurazioni errate non rilevate. Il normale è generato da Locust e gli episodi da mutazioni deterministiche anziché attacchi reali; la variabilità del normale può produrre qualche falso incidente entro il budget. Non si simula un attaccante che conosca i modelli. 04_isolation_forest resta un confronto opaco fuori dai criteri. L'elusione offline copre solo rotazione IP e diluizione temporale, senza offuscare il payload né simulare un attaccante adattivo. La generalizzazione a un dizionario diverso è riportata solo dopo la run dedicata.

# Riproducibilità

L'esperimento si rigenera senza rieseguire traffico e attacchi: la procedura scarica i dati della release, verifica le impronte ed esegue rilevatori, valutazione, tabelle, spiegazioni e compilazione. Seed, durate, soglie e percorsi sono in configurazione; ordinamento deterministico, seed fissi e formattazione fissa rendono confrontabili tra macchine.

# Cronologia delle campagne

Le campagne precedenti sono state giri pilota usati per correggere campagne, profili e metriche. Dopo il congelamento di codice, soglie e criteri è stata generata una sola volta la campagna finale, usata esclusivamente per la valutazione; le modifiche successive hanno riguardato solo presentazione e analisi, non soglie né criteri.

# Appendice A

Un generatore, senza accesso ai registri degli attacchi, produce istante, IP, richiesta o finestra, caratteristiche, valori normali, soglia e una spiegazione. 01_base illustra la lunghezza della richiesta, 02_char_distribution parametro e caratteri insoliti e 03_hybrid il segnale determinante con punteggio e soglia; gli esempi includono i tre allarmi migliori.

<!-- TABELLA: results/allarmi_esempi.md -->

# Riferimenti

## Bibliografia scientifica

- Christopher Kruegel e Giovanni Vigna, *Anomaly Detection of Web-based Attacks*, in Proceedings of the 10th ACM Conference on Computer and Communications Security (CCS '03), Washington, DC, USA, 2003, pp. 251–261.
- Clarence Chio e David Freeman, *Machine Learning and Security*, O'Reilly, 2018 (cap. 3) e materiale `ch03-lab`.

## Materiali interni

- Glossario dei termini tecnici e fonti: `docs/DEFINIZIONI.md`.
- Configurazione dell'esperimento: `config/config.env`, `config/config.esperimento.env`.
- Codice, infrastruttura e test del progetto: `README.md`, `src/`, `deploy/`, `scripts/`, `tests/`.
