---
title: "Attacco e difesa di un'applicazione web"
author: "Filippo Visconti"
---

# Domanda di fondo

La relazione esamina se un rilevatore di anomalie, addestrato solo sul normale, riconosca attacchi web anche mimetici: facile per attività anomale, difficile per attacchi vicini al legittimo. Un laboratorio con negozio vulnerabile dietro reverse proxy, generatore di utenti virtuali, campagna di attacchi e più rilevatori misura l'efficacia sugli attacchi difficili entro un livello controllato di falsi allarmi, come la combinazione di segnali di Kruegel e Vigna (2003).

# Ambiente

Glossario: `docs/DEFINIZIONI.md`.

L'ambiente isolato comprende OWASP Juice Shop, un proxy inverso Nginx che registra richieste e corpo troncato, Locust per gli utenti virtuali e un container di attacco, tutto su due reti Docker interne; una normalizzazione deduplica, ordina e segnala righe malformate.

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

Il normale nasce da utenti virtuali che navigano ricerche, schede prodotto, carrello e login con ritmi variabili, pause ed errori. Utenti e attaccanti condividono lo stesso pool di IP, con storia benigna degli IP d'attacco: l'IP non è una caratteristica. Gli attacchi coprono tre difficoltà e quattro famiglie (injection; accesso e insecure direct object reference, IDOR; autenticazione; scanning e rate abuse) con `ffuf`, Nikto, sqlmap e script; la campagna ripete cicli di trentasei episodi con varianti da seed.

# Rilevatori

L'addestramento caratterizza il normale, la validazione fissa le soglie e il test misura la prestazione; i rilevatori apprendono tutto solo dall'addestramento, senza IP né user-agent.

01_base confronta la lunghezza dell'URI con mediana e MAD, con soglia fissa robusta alla coda lunga.

02_char_distribution apprende i caratteri abituali di parametri, query e corpo e segnala caratteri insoliti e nomi mai visti; è efficace su injection e autenticazione, non su percorso e identificativi.

03_hybrid affianca al payload di 02_char_distribution tre segnali su finestre di un minuto:

- **progressione**: quanto una sessione resta sulle pagine d'ingresso senza raggiungere quelle interne, con reset dopo cinque minuti;
- **tasso**: confronto tra richieste di un IP in un minuto e il suo valore abituale, persistente in due finestre su tre;
- **enumerazione**: percorsi con numero finale sotto lo stesso schema (ad esempio `/rest/basket/{n}`), con identificativi distinti e schemi mai visti, per IDOR e scansione.

Ogni segnale ha una soglia calibrata su validazione e il budget di falsi incidenti è diviso equamente; il payload segnala richieste singole, gli altri finestre per IP. Se la soglia calibrata è zero, come per la progressione, l'allarme scatta al primo valore strettamente positivo.

# Valutazione

## Unità di conteggio e metriche

La valutazione misura il riconoscimento degli attacchi con rumore gestibile e il vantaggio di 03_hybrid sui casi difficili senza peggiorare i facili. Richiesta, finestra di un minuto per IP, allarme e incidente di allarmi ravvicinati secondo `INCIDENT_GAP_SEC` sono i concetti di base. Un allarme o incidente è vero se intercetta una richiesta d'attacco; un episodio è rilevato se un allarme ne copre una; i falsi allarmi si contano solo su richieste normali.

La misura principale è il `recall per episodio`, quota di episodi rilevati a budget concordato di falsi incidenti/ora normali; i budget di un falso incidente e di un falso allarme per ora sono scelte arbitrarie fissate all'inizio, non ottimizzate sui dati. Le secondarie sono falsi incidenti/ora con intervallo medio, falsi allarmi per mille richieste normali, precisioni (quota di non falsi) e falsi allarmi/ora. Il ritardo misura sui rilevati i secondi tra inizio e primo allarme (fine finestra per i modelli a finestra). Il recall complessivo è una micro-media sugli episodi, senza pesare run o categorie; la media macro tratta i tre livelli allo stesso modo. I componenti a finestra emettono un allarme per finestra e IP e coprono un episodio se la finestra contiene una sua richiesta; il payload opera per richiesta con matching sul `request_id`.

Nella prima tabella i modelli sono 1, 2, 3: riporta soglie adottate (calibrate su validazione, quattro per 03_hybrid; regola fissa per 01_base), ore esposte, falsi incidenti/ora sul test con IC, lettura `1 ogni N min` e conteggio assoluto, valore di validazione e compatibilità con il budget, recall con IC e mancati/totale, ritardo in secondi come media, mediana e p95. Recall alti, falsi incidenti e ritardo bassi sono migliori.

<!-- TABELLA: results/tabella_valutazione.md -->

La seconda tabella riporta, per gli stessi modelli, precisioni, falsi allarmi/1000 richieste normali e falsi allarmi/ora; precisioni alte e falsi allarmi bassi sono migliori.

<!-- TABELLA: results/tabella_precisione.md -->

01_base supera il budget e manca molti episodi; 02_char_distribution e 03_hybrid lo rispettano. 01_base riconosce una parte di injection e scanning ma non accesso/IDOR né autenticazione; 02_char_distribution copre injection e autenticazione ma non accesso/IDOR né scanning; 03_hybrid copre tutte e quattro le famiglie, mantenendo injection e autenticazione, e soddisfa i criteri.

I criteri di accettazione sono fissati prima di osservare il test e hanno funzione di promozione o bocciatura: senza regole dichiarate in anticipo, confrontare tre rilevatori su più metriche permetterebbe di scegliere a posteriori quella più favorevole a 03_hybrid. L'obiettivo non è premiare numeri alti in assoluto, ma verificare che 03_hybrid migliori i rilevatori più semplici soprattutto sui casi difficili, senza perdere terreno su quelli facili e restando dentro il budget di falsi incidenti/ora. Le righe della tabella sono condizioni tutte necessarie: in ciascuna `valore` è la differenza di recall rispetto al termine di confronto (positiva se 03_hybrid riconosce più episodi), `soglia` la differenza minima richiesta ed `esito` l'esito del confronto.

<!-- TABELLA: results/criteri_accettazione.md -->

Il criterio `hard` confronta 03_hybrid con il migliore tra 01_base e 02_char_distribution sugli episodi difficili: termine di confronto è il massimo dei due recall e la differenza deve raggiungere il margine in `soglia`. `macro` ripete il confronto sulla media aritmetica dei tre livelli, che pesano ugualmente a prescindere dal numero di episodi, per verificare che il vantaggio non dipenda da un solo livello. `easy` e `medium` confrontano 03_hybrid con 02_char_distribution ai rispettivi livelli, con soglia negativa pari al calo massimo tollerato: l'obiettivo è non peggiorare rispetto al concorrente più forte, non vincere. Il riferimento è 02_char_distribution perché 01_base, con regola fissa e fuori budget, è un paragone debole nei livelli facili e medi. L'ultima riga verifica il budget di falsi incidenti/ora: `valore` riporta l'esito dei tre rilevatori, `esito` riguarda il solo 03_hybrid, perché il vincolo decisivo è che il rilevatore proposto rispetti il budget.

Il test si basa su un numero limitato di episodi: la differenza osservata è una stima che può dipendere dal campione. Il bootstrap appaiato ne stima la variabilità senza nuovi dati: si estraggono con reimmissione tante run quante quelle disponibili (almeno due), includendo ogni volta tutti gli episodi della run estratta; una run può ripetersi o mancare. Su ciascun campione si ricalcola il `delta` con la stessa regola del criterio. L'estrazione è appaiata perché ogni episodio porta l'esito di tutti i rilevatori: il confronto avviene sugli stessi casi e gli episodi della stessa run restano insieme perché condividono traffico e condizioni; ricampionare i rilevatori in modo indipendente mescolerebbe episodi diversi e gonfierebbe la variabilità, rispondendo a una domanda diversa. `hard` ricampiona solo gli episodi difficili, `macro` tutti i livelli; `episodi` riporta quanti entrano nel confronto, `cluster (n)` la run e quante run vengono ricampionate. Un seed fisso rende il procedimento riproducibile; numero di ricampionamenti e livello `alpha` sono in calce.

<!-- TABELLA: results/bootstrap_appaiato.md -->

Nella tabella `delta` è il vantaggio osservato, `IC inf` e `IC sup` delimitano l'intervallo di confidenza al livello `1 − alpha` in calce, cioè la finestra che contiene la quota centrale dei vantaggi ricampionati; un intervallo tutto sopra zero indica un vantaggio positivo non attribuibile al caso. Il `p-value` è la quota di ricampionamenti con vantaggio non positivo: più è piccolo, meno il risultato è compatibile con l'assenza di vantaggio, e `<0.0001` indica che nessun ricampionamento ha prodotto un vantaggio nullo o negativo entro la precisione di visualizzazione. L'intervallo è tutto sopra zero e l'estremo inferiore supera anche la soglia di accettazione, quindi il vantaggio supera il margine richiesto. Il bootstrap non sostituisce i criteri: quantifica l'incertezza attorno al risultato, mentre i criteri decidono se è sufficiente; il p-value non è la probabilità che 03_hybrid sia il migliore, ma quanto spesso il ricampionamento produrrebbe un non-vantaggio.

La tabella per difficoltà riporta recall, media macro e falsi allarmi/ora: 03_hybrid resta elevato ovunque entro il budget, 01_base lo supera e cala con la difficoltà, 02_char_distribution resta simile nei tre livelli.

<!-- TABELLA: results/confronto_difficolta.md -->

La tabella riporta il recall per famiglia di attacco.

<!-- TABELLA: results/confronto_famiglie.md -->

La tabella delle challenge riporta il recall per categoria OWASP e complessivo: 02_char_distribution e 03_hybrid coprono accesso, injection e autenticazione con lo stesso richiamo, 01_base resta indietro; resta scoperta configurazioni errate.

<!-- TABELLA: results/confronto_challenge.md -->

La figura mostra recall, falsi incidenti/ora e mancati per difficoltà.

<!-- TABELLA: results/confronto_figura.md -->

## Mancati

I mancati di 03_hybrid sono concentrati in scanning-rate al livello facile; medio e difficile non ne hanno. Il livello facile usa `ffuf` sull'endpoint di ricerca con parole comuni, simile alla navigazione normale, e nessun componente supera la soglia; medio e difficile espongono percorsi e template sconosciuti o raffiche marcate, intercettati da enumerazione e tasso. Il facile è il più debole perché il più mimetico per i segnali statistici, non perché sia poco visibile a un analista.

# Baseline

Il riferimento è addestrato solo sul normale, senza registro attacchi né `ip` o `user_agent` come feature, è un riferimento di confronto e resta fuori dalle tabelle principali; il report raccoglie le stesse metriche, dalla calibrazione alle challenge.

<!-- TABELLA: results/baseline_04.md -->

# Generalizzazione

La run di conferma `lunga` (18 episodi `gobuster`, famiglia fuori dalla matrice) usa gli stessi modelli e soglie: addestramento solo sul normale di `train`, calibrazione su `val`, nessun ritaramento o tuning, `ip` e `user_agent` solo metadati. `03_hybrid` rileva i `gobuster` come `01_base`, mentre `02_char_distribution` non ne rileva alcuno; `03_hybrid` però supera il budget di falsi incidenti/ora, e anche nel cumulativo con `test1`–`test3` il valore resta sopra il budget, con IC sotto. Il richiamo su uno strumento nuovo è confermato, ma non la compatibilità con il budget di falsi incidenti/ora.

<!-- TABELLA: results/generalizzazione_lunga_sintesi.md -->

# Elusione

L'esperimento offline riapplica i modelli calibrati su train/val ai log di test modificati, senza nuove run Docker; il report seguente riporta per rilevatore e componente gli effetti di rotazione IP e diluizione temporale e il limite del payload.

<!-- TABELLA: results/elusione.md -->

# Limiti

Limiti: laboratorio unico e sintetico, copertura limitata ai log del proxy con corpo troncato e pochi strumenti, challenge solo lato server, configurazioni errate non rilevate. Il normale è generato da Locust e gli episodi da mutazioni deterministiche anziché attacchi reali; la variabilità del normale può produrre qualche falso incidente entro il budget. Non si simula un attaccante che conosca i modelli. 04_isolation_forest è un riferimento di confronto, non un modello trasparente né un criterio di accettazione. L'elusione offline copre solo rotazione IP e diluizione temporale, senza offuscare il payload. La generalizzazione copre una sola run con `gobuster`, non altri dizionari né attaccanti adattivi.

# Riproducibilità

L'esperimento si rigenera senza nuovo traffico né attacchi: la procedura scarica i dati della release, verifica le impronte ed esegue rilevatori, valutazione, tabelle, spiegazioni e compilazione. Seed, durate, soglie e percorsi sono in configurazione; ordinamento deterministico e formattazione fissa rendono confrontabili tra macchine.

# Cronologia delle campagne

Le campagne precedenti sono giri pilota per correggere campagne, profili e metriche. Dopo il congelamento di codice, soglie e criteri è stata generata una sola volta la campagna finale, usata esclusivamente per la valutazione; le modifiche successive hanno riguardato solo presentazione e analisi, non soglie né criteri.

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
