---
title: "Attacco e difesa di un'applicazione web"
author: "Filippo Visconti"
---

# Domanda di fondo

Un rilevatore di anomalie addestrato solo su traffico normale può riconoscere attacchi web, e quanto resiste quando l'attacco assomiglia al normale? Ciò che se ne discosta può meritare un allarme, ma un attacco ben mimetizzato è difficile proprio perché gli assomiglia. Si costruisce un laboratorio riproducibile con un negozio vulnerabile dietro un proxy che registra le richieste, utenti virtuali, una campagna d'attacco e rilevatori addestrati senza vedere alcun attacco. La tesi è che il rilevatore migliore non sia quello che prevale sugli attacchi facili, ma quello che degrada meno sui difficili mantenendo i falsi allarmi sotto controllo.

Kruegel e Vigna (*Anomaly Detection of Web-based Attacks*) modellano lunghezza, distribuzione dei caratteri, presenza, ordine e sequenza degli attributi, si addestrano solo sul normale, combinano più segnali e mostrano su log reali molti falsi allarmi, che richiedono soglie prudenti. Nel laboratorio controllato, con etichette esatte per ogni episodio e con una misura basata sugli incidenti, i risultati contenuti sono una prova di fattibilità, non una stima di prestazioni nel mondo reale.

# Ambiente

I termini tecnici ricorrenti sono definiti con fonti verificabili nel glossario `docs/DEFINIZIONI.md` e qui si usano in quel senso.

Il laboratorio è chiuso e isolato: ospita un'applicazione volutamente vulnerabile (OWASP Juice Shop), un proxy inverso che custodisce il log, un generatore di utenti virtuali e gli strumenti di attacco. Il traffico resta su reti interne, l'applicazione non è raggiungibile dall'esterno e nessun attacco esce verso Internet: la scelta rende l'esperimento innocuo e ripetibile anziché riprodurre una rete aziendale.

Il proxy registra per ogni richiesta l'istante in UTC, l'IP, il metodo, l'URI, lo stato, i byte, lo user-agent, il tempo di risposta, un identificatore e il corpo della richiesta fino a una certa lunghezza (oltre quella soglia il corpo viene troncato). Un'unica procedura normalizza le stringhe, scarta i primi minuti di avvio (il riscaldamento), elimina i duplicati in base all'identificatore, ordina per istante e identificatore e segnala le righe malformate. Un laboratorio sintetico fornisce etichette esatte e confronti equi, ma non misura la varietà reale di applicazioni e utenti.

# Traffico e attacchi

Il traffico normale viene da profili di utenti virtuali che navigano il negozio con sequenze realistiche di ricerche, schede prodotto, carrello e login. Il generatore alterna ritmi per utente, pause, rumore o risposte d'errore e termini e percorsi vari: il normale non è una scia uniforme di richieste perfette. Gli IP di normali e attaccanti vengono dallo stesso grande insieme e gli IP d'attacco hanno una storia benigna sugli stessi endpoint del normale: l'IP non è mai una caratteristica usata dal modello né un segnale d'allarme, ma serve solo a raggruppare gli allarmi.

Gli attacchi coprono quattro famiglie (injection, accesso e IDOR – cioè leggere o modificare dati di un altro utente cambiando un identificativo –, autenticazione, scanning e abuso di tasso) per tre difficoltà (facile, media, difficile): le famiglie sono i modi principali d'attacco, i livelli la capacità di nascondersi. Gli strumenti sono un sottoinsieme di quelli reali: scanner, fuzzer, programmi di injection e script propri. La campagna di test ripete i cicli di trentasei episodi (quattro famiglie per tre difficoltà per tre episodi) fino alla scadenza, generando per ogni ciclo nuovi identificatori e nuove varianti ripetibili con semi separati. Anche dentro ogni episodio le richieste variano per percorso, identificatori, contenuto e parametri, senza ripetizioni identiche; le run non ripetono lo stesso insieme al variare di IP e tempi.

# Rilevatori

Il traffico normale viene diviso in parti con ruoli diversi: una parte di **addestramento** serve a imparare com'è fatto il normale; una parte di **validazione** serve a fissare le soglie e a scegliere il punto di funzionamento senza guardare gli attacchi; le run di **test** servono a misurare una sola volta il risultato. Tutti i rilevatori si addestrano solo sul normale di addestramento, calibrano soglie e percentili su addestramento o validazione (mai sul test), imparano i valori di riferimento e le scale solo dal normale di addestramento, non usano IP né user-agent come caratteristiche e ordinano gli eventi in modo deterministico.

Il rilevatore 01_base riprende il modello sulla lunghezza degli attributi proposto nell'articolo di riferimento: confronta la lunghezza dell'URI con quella tipica del normale e con la sua variabilità normale (mediana e MAD, cioè il valore centrale e uno scostamento tipico poco influenzato da richieste molto lunghe), senza tarare la soglia sulla validazione. La mediana e la MAD evitano media e deviazione standard perché la coda lunga di richieste con parametri e percorsi lunghi trascinerebbe quei valori; il compromesso è una regola rigida, sensibile solo ad attacchi che allungano molto la richiesta.

Il rilevatore 02_char_distribution riprende il modello sulla distribuzione dei caratteri: impara dal normale quali caratteri compaiono di solito nei valori dei parametri (query e corpo) e segnala i valori con caratteri insoliti; i nomi di parametro mai visti in addestramento vengono trattati come sospetti. Copre l'approccio per richiesta, forte su injection e autenticazione, cieco su minacce che non alterano i caratteri o che usano solo percorso e identificativi.

Il rilevatore 03_hybrid affianca al payload di 02_char_distribution (il contenuto della richiesta: parametri e corpo) tre segnali costruiti su finestre di un minuto:
- **progressione**: misura quanto una sessione si attarda sulle pagine d'ingresso senza raggiungere le pagine interne; dopo cinque minuti di inattività lo stato riparte da zero;
- **tasso**: confronta il numero di richieste di un IP in un minuto con quello che lo stesso IP fa di solito nelle finestre precedenti; per contare davvero come anomalia deve restare alto in due finestre su tre;
- **enumerazione**: raggruppa i percorsi che finiscono con numeri sotto uno stesso schema (ad esempio `/rest/basket/{n}`) e conta quanti identificativi diversi compaiono sullo stesso schema e quanti schemi non erano mai stati visti in addestramento; è pensata per chi prova in fila molti identificativi o molti indirizzi simili, come negli attacchi IDOR e di scansione.

Prima i quattro segnali venivano messi insieme in modo complicato: ognuno produceva un numero che diceva quanto fosse raro il valore osservato rispetto al normale di validazione, si prendeva il più raro dei quattro e lo si penalizzava un po' perché si guardavano quattro segnali invece di uno (correzione di Bonferroni). Il problema è che i segnali a finestra sono calcolati su poche migliaia di finestre normali, mentre il payload è calcolato su moltissime richieste: anche la finestra più anomala possibile non poteva ottenere un valore di rarità abbastanza basso da superare la soglia operativa. In pratica quei segnali non potevano mai far scattare un allarme, come una classifica con un tetto al punteggio massimo e una promozione fissata più in alto di quel tetto. Ora ogni segnale ha una propria soglia, calibrata solo sulla validazione, e il budget degli incidenti falsi consentiti viene diviso in parti uguali tra i quattro segnali, controllando che l'insieme resti nel budget. Un allarme scatta se almeno un segnale supera la propria soglia: il payload allarma per singola richiesta, gli altri tre una volta per finestra e IP. La spiegazione indica quale segnale ha allarmato, con che punteggio e rispetto a quale soglia.

# Valutazione

## Unità di conteggio e metriche

Per leggere le misure occorre distinguere richiesta, finestra, allarme e incidente. Una richiesta è una riga del log; una finestra è un intervallo di un minuto in cui si contano le richieste di uno stesso IP; un allarme è la decisione del rilevatore su una richiesta o su una finestra; un incidente è un gruppo di allarmi dello stesso IP ravvicinati nel tempo (`INCIDENT_GAP_SEC`), cioè quello che l'analista esamina come un singolo caso. Un allarme o un incidente è vero se intercetta almeno una richiesta d'attacco, falso altrimenti. Il confronto segue il singolo episodio: un allarme rileva un episodio se ne copre almeno una richiesta, in modo puntuale per i modelli per richiesta e per sovrapposizione di finestra per quelli a finestra; i falsi allarmi si contano solo su richieste normali.

La misura principale è il **recall per episodio** (quota di episodi d'attacco rilevati) a un budget concordato di falsi incidenti per ora di traffico normale, letta insieme alla curva che mostra come cambiano recall e falsi incidenti alzando o abbassando la soglia. Le misure secondarie sono i falsi incidenti per ora, la precisione a livello di incidente (quota di incidenti segnalati che contengono davvero un attacco), i falsi allarmi per migliaia di richieste normali, la precisione a livello di allarme (quota di singoli allarmi veri), il ritardo medio e i falsi allarmi per ora, quest'ultimo secondario perché all'operatore contano gli incidenti, non i singoli allarmi. La tabella affianca al tasso l'intervallo medio tra falsi incidenti (uno ogni N minuti). Zero falsi incidenti non basta se mancano molti episodi: chi non allarma mai ha rumore nullo ma utilità nulla, e la colonna del recall riporta i mancati sul totale. Il punto di funzionamento (le soglie d'allarme, una per componente in 03_hybrid) si sceglie sulla validazione entro il budget; il test si usa una sola volta. Per capire se una differenza tra rilevatori è reale e non frutto del caso, si ripete l'analisi su molti campioni casuali degli stessi episodi, con estrazione e reimmissione, e si guarda quanto spesso il vantaggio resta positivo.

<!-- TABELLA_ORIZZONTALE: results/tabella_valutazione.md -->

01_base coglie parte di injection e scanning, ma genera molti falsi incidenti, sopra il budget, e manca la maggior parte degli episodi. 02_char_distribution e 03_hybrid rispettano il budget; 02_char_distribution copre injection e autenticazione ma non accesso/IDOR né scanning. 03_hybrid supera 02_char_distribution: recupera accesso/IDOR e parte di scanning e abuso di tasso, mantiene injection e autenticazione, resta nel budget con un solo falso incidente sul test e supera i criteri sugli attacchi difficili e sulla media delle difficoltà, con differenza confermata dal ricampionamento. Il punto di funzionamento scelto sulla validazione non viene ritarato sul test: farlo sarebbe un imbroglio (data leakage), perché si adatterebbero le soglie proprio ai dati su cui si vuole misurare l'efficacia.

<!-- TABELLA: results/tabella_confronto.md -->

La tabella di confronto raccoglie i risultati per difficoltà, il dettaglio per famiglia OWASP, l'esito sulle challenge e la curva al variare della soglia, dalla più severa alla più permissiva. Sulle challenge 02_char_distribution e 03_hybrid coprono accesso, injection e autenticazione con lo stesso esito, mentre 01_base resta poco efficace; restano fuori configurazioni errate e parte dell'accesso. La curva conferma il compromesso: a soglie più permissive 03_hybrid sale su tutti i livelli di difficoltà ma con falsi incidenti oltre budget; il punto scelto sulla validazione resta nel budget e supera 02_char_distribution.

# Spiegazione degli allarmi

Perché fidarsi di un allarme? Un generatore dedicato produce per ogni allarme l'istante UTC, l'IP, la richiesta o la finestra coinvolta, le caratteristiche che hanno contribuito di più, i valori tipici del traffico normale per confronto, la soglia e una frase in italiano. È deterministico e non legge i registri degli attacchi: riceve l'allarme e i valori calcolati dai rilevatori. 01_base spiega il caso indicando quanto la lunghezza della richiesta si allontana da quella tipica del normale; 02_char_distribution indica il parametro e i caratteri più insoliti; 03_hybrid dice quale componente ha allarmato, con punteggio e soglia. Gli esempi mostrano anche i tre allarmi con punteggio più alto.

<!-- TABELLA: results/allarmi_esempi.md -->

Gli esempi comprendono almeno un allarme per ogni tipo d'attacco, due falsi allarmi e la dichiarazione esplicita dei tipi senza allarmi: servono per la prima valutazione e per capire e verificare le decisioni, mostrando l'allarme come una scelta ricostruibile e non come una scatola nera.

# Limiti

Il laboratorio è unico e sintetico; la copertura si ferma ai log del proxy Nginx (con il corpo troncato) e a strumenti ridotti. Le challenge sono solo lato server e le configurazioni errate non vengono rilevate. Il traffico normale, pur vario, resta generato da Locust: gli episodi nascono da mutazioni deterministiche, non da attacchi reali. La variabilità del traffico normale può ammettere qualche falso incidente sul test pur restando nel budget; le storie benigne contengono risposte 401 che in validazione non compaiono, quindi non si può usare banalmente lo stato di errore come segnale perché produrrebbe falsi allarmi. L'enumerazione è un indizio su schemi e identificativi, non una verifica di autorizzazione, e parte dello scanning su percorsi noti può sfuggire. Il raggruppamento in incidenti e la colonna secondaria dei falsi allarmi per ora restano misure diverse; un attaccante che conosca i modelli e si adatti non è mai provato. I tempi di calcolo dipendono dalla macchina; la consegna in contenitori e la rete interna limitano la riproducibilità fuori dal laboratorio.

# Riproducibilità

L'esperimento si rigenera senza rieseguire traffico e attacchi. Log, manifest delle run, registri e impronte di integrità sono in una release; la rigenerazione scarica i dati, verifica le impronte ed esegue rilevatori, valutazione, tabelle, spiegazioni e compilazione. Seed, durate, soglie e percorsi stanno in configurazione e nei valori predefiniti dei moduli Python; ordinamento deterministico, seed fissi e decimali fissi rendono i risultati confrontabili tra macchine.

# Appendici

Comandi di rigenerazione, parametri di configurazione e dettagli operativi sono nel README del repository.

# Riferimenti

- Kruegel e Vigna, *Anomaly Detection of Web-based Attacks*, 2003.
- Chio e Freeman, *Machine Learning and Security*, O'Reilly, 2018 (cap. 3) e materiale `ch03-lab`.
- Glossario dei termini tecnici e fonti: `docs/DEFINIZIONI.md`.
- Repository del progetto: `docs/PLAN.md`, `config/config.env`, `docs/log_fasi.md`.
