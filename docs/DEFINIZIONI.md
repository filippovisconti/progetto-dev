# Glossario dei termini tecnici

Questo glossario raccoglie i termini tecnici usati in `docs/relazione.md` e ne fissa il significato nel contesto dell'esperimento. Le definizioni non contengono risultati numerici dell'esperimento: i valori misurati sono nelle tabelle generate dalla valutazione e nei marcatori della relazione. Dove il termine designa una convenzione del progetto, la definizione rimanda ai file di configurazione e di codice che la implementano; dove esiste una fonte esterna verificabile, viene indicata una pubblicazione, uno standard o una documentazione ufficiale.

## Statistica e test d'ipotesi

### Mediana
Valore centrale di un insieme ordinato di osservazioni: divide il campione in due parti di uguale numerosità. Rispetto alla media è poco influenzata da valori estremi, proprietà utile quando la distribuzione ha una coda lunga.
Fonti: NIST/SEMATECH e-Handbook of Statistical Methods, sezione su location and spread <https://www.itl.nist.gov/div898/handbook/>; Leys et al. (2013), DOI <https://doi.org/10.1016/j.jesp.2013.03.013>.

### MAD (deviazione assoluta mediana)
Mediana dei valori assoluti degli scostamenti dalla mediana: $\mathrm{MAD} = \operatorname{mediana}(|x_i - \operatorname{mediana}(x)|)$. È una misura robusta di dispersione: non dipende dalla media né dalla varianza e regge la presenza di code lunghe. Nel rilevatore 01_base confronta la lunghezza dell'URI con mediana e MAD del traffico normale.
Fonti: Leys et al. (2013), DOI <https://doi.org/10.1016/j.jesp.2013.03.013>; NIST/SEMATECH, *e-Handbook*, misure di scala robusta <https://www.itl.nist.gov/div898/handbook/>.

### z modificato (modified z-score)
Punteggio robusto che normalizza lo scostamento dalla mediana con la MAD: $z_{\mathrm{rob}} = 0{,}6745\,(x-\operatorname{mediana}(x))/\mathrm{MAD}$. Il fattore porta la MAD sulla scala della deviazione standard gaussiana; il riferimento classico è $|z_{\mathrm{rob}}|>3{,}5$. Nel componente tasso di 03_hybrid si usa questa normalizzazione causale e unilaterale (con floor sulla scala), mentre la soglia operativa resta calibrata empiricamente sull'insieme di calibrazione (`cal`) con il budget di falsi incidenti per ora.
Fonti: Leys et al. (2013), DOI <https://doi.org/10.1016/j.jesp.2013.03.013>; Chio e Freeman (2018), cap. 3; materiale del corso `ch03-lab/02_statistical_metrics.py`.

### Media, varianza e deviazione standard
La media è la somma dei valori divisa per il loro numero; la varianza è la media degli scostamenti quadratici dalla media e la deviazione standard è la sua radice quadrata. Sono stimatori efficienti per distribuzioni simmetriche, ma sensibili ai valori estremi e alle code lunghe; per questo il progetto preferisce mediana e MAD quando il normale ha una coda lunga.
Fonti: NIST/SEMATECH e-Handbook of Statistical Methods <https://www.itl.nist.gov/div898/handbook/>; Leys et al. (2013), DOI <https://doi.org/10.1016/j.jesp.2013.03.013>.

### Coda lunga
Forma di distribuzione in cui una parte minoritaria ma non trascurabile delle osservazioni si colloca molto lontano dal centro, con valori elevati di lunghezza o grandi conteggi. Una coda lunga trascina media e varianza verso l'alto e rende poco robusti gli stimatori classici, come accade per richieste con query e path lunghi nel traffico normale.
Fonti: NIST/SEMATECH e-Handbook of Statistical Methods <https://www.itl.nist.gov/div898/handbook/>; Tukey (1977), *Exploratory Data Analysis*, Addison-Wesley.

### Ipotesi nulla
Affermazione di partenza di un test statistico, indicata con $H_0$, secondo cui non vi è effetto, differenza o associazione oltre a quanto atteso per pura fluttuazione campionaria; l'ipotesi alternativa $H_1$ esprime invece l'esistenza dell'effetto o della differenza. Il test stima quanto i dati osservati siano compatibili con $H_0$ e il p-value misura tale compatibilità: non dimostra che $H_0$ sia vera, ma indica se i dati forniscano evidenza sufficiente per rifiutarla. Nel progetto l'ipotesi nulla è assenza di differenza nel recall tra due rilevatori (delta pari a zero) nelle verifiche bootstrap, oppure appartenenza di un punteggio alla distribuzione normale di riferimento nei p-value empirici.
Fonti: NIST/SEMATECH e-Handbook of Statistical Methods <https://www.itl.nist.gov/div898/handbook/>; Wasserstein e Lazar (2016), DOI <https://doi.org/10.1080/00031305.2016.1154108>.

### P-value e p-value empirico
Un p-value è la probabilità, calcolata sotto un'ipotesi nulla, di osservare una statistica almeno altrettanto estrema di quella misurata; più è piccolo, più l'evidenza contro l'ipotesi nulla è forte. Nella forma empirica la probabilità è stimata senza assumere una distribuzione parametrica: si confronta il punteggio osservato con un campione di riferimento di punteggi normali e si calcola la frazione di valori almeno altrettanto estremi, aggiungendo una correzione per evitare stime nulle. In 03_hybrid il p-value empirico del rate è calcolato rispetto al campione di calibrazione (`cal`) e alimenta solo il flag diagnostico `rate_persistente` (almeno K delle ultime M finestre attive dell'IP con p-value grezzo sotto α = 1 - `CHAR_DISTRIBUTION_VAL_PERCENTILE`/100); il punteggio che decide l'allarme resta il tasso grezzo, e anche le soglie operative sono calibrate solo sulla calibrazione (`cal`).
Fonti: North, Curtis e Sham (2002), DOI <https://doi.org/10.1086/341527>; Phipson e Smyth (2010), DOI <https://doi.org/10.2202/1544-6115.1585>; Wasserstein e Lazar (2016), DOI <https://doi.org/10.1080/00031305.2016.1154108>.

### Significatività statistica
Un risultato è detto statisticamente significativo quando la sua probabilità di comparire per sola fluttuazione campionaria sotto l'ipotesi nulla è bassa secondo una regola dichiarata. Nel progetto la significatività delle differenze tra rilevatori è valutata con bootstrap appaiato a cluster per ciclo del banco di prova e con intervalli di confidenza; tali stime descrivono l'incertezza campionaria e non sostituiscono la lettura del budget di falsi incidenti per ora e della curva operativa.
Fonti: Wasserstein e Lazar (2016), DOI <https://doi.org/10.1080/00031305.2016.1154108>; Efron (1979), DOI <https://doi.org/10.1214/aos/1176344552>.

### Statistica min-p e p-value combinato
Regola che riassume più p-value in uno solo prendendo il minimo, cioè il componente che fornisce l'evidenza più forte contro l'ipotesi nulla. Il minimo non è direttamente un p-value valido quando i componenti sono più d'uno, perché il massimo di più statistiche è più estremo di una singola statistica; va quindi corretto per il numero di confronti.
Fonti: Tippett (1931), *The Methods of Statistics*, Williams & Norgate; Westfall e Young (1993), *Resampling-Based Multiple Testing*, Wiley.

### Correzione di Šidák
Correzione per confronti multipli che trasforma un livello di significatività globale in un livello per singolo test, o equivalentemente corregge il p-value minimo con $1-(1-p_{\min})^{m}$ per $m$ componenti. È leggermente meno conservativa della correzione di Bonferroni e richiede indipendenza dei test; per questo 03_hybrid non la usa.
Fonti: Šidák (1967), *Journal of the American Statistical Association* 62(318), DOI <https://doi.org/10.1080/01621459.1967.10482935>.

### Correzione di Bonferroni
Correzione per confronti multipli che moltiplica il p-value minimo per il numero $m$ di componenti, troncando a 1: $p_{\mathrm{corretto}}=\min(1,\,m\,p_{\min})$. È valida anche quando i test sono dipendenti; la versione precedente di 03_hybrid la usava sui componenti, mentre la versione attuale calibra una soglia empirica per componente e non ha bisogno di correzioni di molteplicità.
Fonti: Bland e Altman (1995), *Multiple significance tests: the Bonferroni method*, BMJ 310(6973), DOI <https://doi.org/10.1136/bmj.310.6973.170>.

### Metodo di Fisher per combinare p-value
Metodo che combina $m$ p-value indipendenti nella statistica $-2\sum_{i=1}^{m}\ln p_i$, distribuita come $\chi^2$ con $2m$ gradi di libertà sotto l'ipotesi nulla. Somma le evidenze e presuppone indipendenza dei test; in 03_hybrid è scartato perché i componenti hanno scale diverse e dipendono tra loro.
Fonti: Fisher (1932), *Statistical Methods for Research Workers*, Oliver & Boyd <https://psychclassics.yorku.ca/Fisher/Methods/>; voce enciclopedica <https://en.wikipedia.org/wiki/Fisher%27s_method>.

### Bootstrap e bootstrap appaiato
Il bootstrap stima la variabilità di una statistica ricampionando con reimmissione le unità del campione. Il bootstrap appaiato ricampiona le stesse unità per tutti i metodi messi a confronto, conservando l'appaiamento tra i loro risultati; nel progetto il ricampionamento è a cluster per ciclo della matrice (`-cN`): le unità interne sono gli episodi, raggruppati per ciclo e ricampionati insieme perché condividono traffico e condizioni, così le differenze tra rilevatori sono valutate sugli stessi episodi. Poiché la run finale è unica, il bootstrap misura il campionamento dei cicli e non la variabilità tra seed o run; con pochi cluster la risoluzione resta finita.
Fonti: Efron (1979), *The Annals of Statistics* 7(1), DOI <https://doi.org/10.1214/aos/1176344552>; Davison e Hinkley (1997), DOI <https://doi.org/10.1017/CBO9780511802843>.

### Tier (livello di difficoltà)
Ciascuno dei livelli facile, media e difficile in cui sono organizzati gli episodi e lungo cui si leggono recall, falsi incidenti e curva operativa.
Fonti: `docs/PLAN.md` (D25); OWASP Web Security Testing Guide <https://owasp.org/www-project-web-security-testing-guide/>.

### Scostamento tra calibrazione e test
Differenza tra il tasso di falsi incidenti per ora ottenuto calibrando le soglie su `cal` e quello misurato sulla run `test`, dovuta al cambio di distribuzione tra gli insiemi. Nel progetto non si usano più criteri globali di accettazione: il punto operativo si calibra su `cal` e lo scostamento osservato sul test va dichiarato e letto insieme alla curva dello sweep, senza ritarare le soglie sul test.
Fonti: `docs/PLAN.md` (D28); `src/esperimento/valutazione/bootstrap.py`; `src/esperimento/valutazione/sweep_parametri.py`.

### Intervallo di confidenza bootstrap
Intervallo costruito dai percentili della distribuzione delle repliche bootstrap di una statistica, oppure dalla distribuzione delle differenze appaiate. Indica l'incertezza campionaria; nel progetto accompagna le differenze di recall tra rilevatori, ricampionando i cicli come cluster, e non sostituisce la lettura del budget di falsi incidenti per ora e della curva operativa.
Fonti: Efron (1979), DOI <https://doi.org/10.1214/aos/1176344552>; Davison e Hinkley (1997), DOI <https://doi.org/10.1017/CBO9780511802843>.

## Rilevamento e modello

### Rilevatore di anomalie
Sistema che impara una rappresentazione del traffico normale e segnala come anomale le richieste o le finestre che se ne discostano, senza vedere esempi d'attacco in addestramento. Il punteggio di anomalia cresce con lo scostamento; una soglia lo trasforma in allarme.
Fonti: Chandola, Banerjee e Kumar (2009), *ACM Computing Surveys* 41(3), DOI <https://doi.org/10.1145/1541880.1541882>.

### Rilevatori 01_base, 02_char_distribution, 03_hybrid e 04_isolation_forest
Nomi dei rilevatori confrontati. Il rilevatore 01_base usa lunghezza dell'URI, mediana e MAD del normale. Il rilevatore 02_char_distribution confronta la distribuzione dei caratteri dei valori dei parametri con quella appresa dal normale e aggiunge un costo per i nomi di parametro mai visti in train. 03_hybrid combina quattro componenti: payload di 02_char_distribution, progressione delle sessioni, tasso di richieste deviante della finestra ed enumerazione arricchita di identificativi, template, query, coppie metodo-template ed esiti sospetti. Ogni componente ha una soglia empirica calibrata solo su `cal`, con il budget di falsi incidenti per ora ripartito in parti uguali; l'allarme è l'unione dei componenti sopra la propria soglia. Payload allarma per richiesta, mentre progressione, rate ed enumerazione emettono un solo allarme per finestra/IP. Il quarto rilevatore, 04_isolation_forest, opera su finestre con caratteristiche di volume, errori, lunghezza dei parametri, caratteri non alfanumerici, entropia e percorsi distinti; usa un Isolation Forest addestrato solo sulle finestre normali di `train`, calibra la soglia su `cal` e produce un punteggio opaco non scomponibile per caratteristica, per cui non entra negli esempi esplicativi. I Tentativi B e C precedenti restano archiviati in `docs/archivio/backup_b_c.md`.
Fonti: progetto, `docs/PLAN.md` (D25) e moduli `src/esperimento/rilevatori/rilevatore_01_base.py`, `src/esperimento/rilevatori/rilevatore_02_char_distribution.py`, `src/esperimento/rilevatori/rilevatore_03_hybrid.py`, `src/esperimento/rilevatori/rilevatore_04_isolation_forest.py`, `src/esperimento/rilevatori/progressione.py`, `src/esperimento/rilevatori/enumerazione.py`.

### Distribuzione dei caratteri (02_char_distribution)
Frequenza con cui i caratteri o i byte compaiono nei valori dei parametri di una richiesta. Il rilevatore 02_char_distribution apprende la distribuzione tipica del traffico normale e misura quanto quella osservata in una richiesta se ne discosti, segnalando valori con composizione inattesa.
Fonti: Kruegel e Vigna (2003), *Anomaly Detection of Web-based Attacks*; implementazione in `src/esperimento/rilevatori/rilevatore_02_char_distribution.py`.

### Modelli eterogenei e loro combinazione
Insieme di rilevatori che osservano segnali di natura diversa (lunghezza, caratteri, sequenze, tasso) e vengono combinati in una decisione comune. La combinazione può richiedere indipendenza tra i componenti, come nel metodo di Fisher, oppure evitarla calibrando una soglia per componente e unendo gli allarmi, come fa 03_hybrid.
Fonti: Dietterich (2000), *Ensemble Methods in Machine Learning*, DOI <https://doi.org/10.1007/3-540-45014-9_1>; Fisher (1932), *Statistical Methods for Research Workers* <https://psychclassics.yorku.ca/Fisher/Methods/>.

### Addestramento, calibrazione e test
Suddivisione dei dati in tre insiemi distinti: `train` serve a stimare il modello, `cal` (calibrazione) a fissare soglie e punto operativo entro il budget di falsi incidenti per ora, `test` a misurare una sola volta l'esito della run finale con la campagna d'attacco. Tenere il test fuori da ogni scelta evita il data leakage e rende la stima onesta.
Fonti: Hastie, Tibshirani e Friedman (2009), *The Elements of Statistical Learning*, DOI <https://doi.org/10.1007/978-0-387-84858-7>; scikit-learn, *Train and evaluate* <https://scikit-learn.org/stable/modules/model_evaluation.html>.

### Non parametrico
Metodo statistico che non assume una forma fissa per la distribuzione dei dati e stima il comportamento direttamente dal campione. I percentili empirici usati dai rilevatori sono non parametrici; la loro validità dipende dalla rappresentatività del campione normale, non da una legge gaussiana.
Fonti: Wasserman (2004), *All of Statistics*, DOI <https://doi.org/10.1007/978-0-387-21736-9>; NIST/SEMATECH e-Handbook <https://www.itl.nist.gov/div898/handbook/>.

### Feature (attributo)
Variabile numerica o categoriale calcolata da un evento e usata dal modello. Nel progetto IP e user-agent non sono mai feature: l'IP è solo chiave di raggruppamento e lo user-agent serve unicamente alla valutazione per l'attribuzione degli episodi.
Fonti: scikit-learn Glossary, *features* <https://scikit-learn.org/stable/glossary.html>; Kaufman et al. (2012), DOI <https://doi.org/10.1145/2382577.2382579>.

### Finestra temporale
Intervallo di tempo scorrevole o fisso in cui sono aggregati gli eventi di un IP per calcolare feature di tasso, conteggio o progressione. Un allarme emesso su una finestra copre un episodio se la finestra si sovrappone alle richieste dell'episodio.
Fonti: Chandola, Banerjee e Kumar (2009), DOI <https://doi.org/10.1145/1541880.1541882>; convenzione di progetto in `docs/PLAN.md` (D25–D28) e `src/esperimento/dataset.py`.

### Progressione (componente di 03_hybrid)
Misura di quanto una sessione resti nella fase di ingresso senza raggiungere gli endpoint attesi, appresa dalle sequenze di endpoint del traffico normale. Gli ingressi sono i path che aprono almeno una sessione in train, dove per ogni IP una nuova sessione inizia quando tra due eventi consecutivi passa più di `PROGRESSIONE_SESSION_GAP_SEC` (300 s); i path che aprono una sessione restano ingressi anche se compaiono poi altrove. La sessione esce dall'ingresso al primo path interno distinto (`PROGRESSIONE_MIN_INTERIOR=1`) e lo stato si azzera dopo un'inattività più lunga di `PROGRESSIONE_SESSION_GAP_SEC` (300 s). Il punteggio sono i secondi dall'inizio della sessione d'ingresso alla fine della finestra corrente, confrontati con la soglia di calibrazione; il numero di path interni distinti è il contorno della feature.
Fonti: Kruegel e Vigna (2003), *Anomaly Detection of Web-based Attacks*; implementazione in `src/esperimento/rilevatori/progressione.py`.

### Enumerazione (componente di 03_hybrid)
Componente a finestra che cerca scansioni di identificativi, template e path: normalizza i path sostituendo i segmenti numerici con `{n}`, apprende da `train` un vocabolario di template, coppie `(metodo, template)` ed esiti sospetti 401/403/404 e, per ogni (finestra, IP), somma il massimo numero di identificativi numerici distinti sullo stesso template con una memoria di `ENUMERAZIONE_ID_HISTORY_WINDOWS` finestre, il massimo numero di valori di query distinti, il numero di template mai visti in training, il contributo delle coppie metodo-template sconosciute o rare con peso decrescente `1/(1+conteggio)` e l'eccesso di esiti sospetti per template rispetto alla quota normale appresa in `train`. La soglia è calibrata solo su `cal`; un solo allarme per finestra/IP e nessun uso dell'IP come feature.
Fonti: progetto, `docs/PLAN.md` (D25) e `src/esperimento/rilevatori/enumerazione.py`; ispirazione a Chio e Freeman (2018), cap. 3.

### Payload
Parte di una richiesta HTTP che trasporta dati o codice, ad esempio valori dei parametri, query o corpo della richiesta. Nel rilevatore 02_char_distribution e in 03_hybrid il payload è valutato tramite la distribuzione dei caratteri dei valori dei parametri; un nome di parametro mai visto in train paga una volta un costo token con la stessa smoothing.
Fonti: RFC 9110, *HTTP Semantics*, DOI <https://doi.org/10.17487/RFC9110>; OWASP Web Security Testing Guide <https://owasp.org/www-project-web-security-testing-guide/>.

### Tasso deviante della finestra
Componente di 03_hybrid che misura l'eccesso di richieste di un IP in una finestra attiva rispetto alla storia precedente dello stesso IP: la prima finestra attiva è di warm-up e vale zero; per le successive si confronta il conteggio con la mediana e la MAD delle ultime `RATE_HISTORY_WINDOWS` finestre attive precedenti, con scala almeno pari alla radice della mediana e punteggio $0{,}6745$ volte lo scarto normalizzato. Il calcolo è causale e unilaterale verso l'alto; le finestre senza richieste non vengono inserite come zeri sintetici. La regola di persistenza `RATE_PERSISTENCE_K`/`RATE_PERSISTENCE_M` (2 su 3) non modifica il punteggio: calcola solo il flag diagnostico `rate_persistente`, vero se almeno K delle ultime M finestre attive disponibili dell'IP, inclusa la corrente, hanno p-value empirico grezzo sotto α = 1 - `CHAR_DISTRIBUTION_VAL_PERCENTILE`/100; il punteggio del rate resta sempre il tasso grezzo corrente. Anche per il rate la soglia operativa è calibrata su `cal` per componente.
Fonti: progetto, `src/esperimento/rilevatori/rilevatore_03_hybrid.py` e `src/esperimento/rilevatori/comuni.py`; mediana, MAD e z modificato come sopra; persistenza k/m ispirata a Chio e Freeman (2018), cap. 3, e `ch03-lab/03_arima_forecasting.py`.

### Punteggio, soglia, percentile e calibrazione
Il punteggio (*score*) è il valore continuo prodotto dal rilevatore. La soglia è il valore che separa allarme e non allarme. Il percentile è la posizione di un valore nella distribuzione ordinata dei punteggi normali: calibrare la soglia su un percentile della calibrazione significa fissarla al valore che lascia sotto di sé quella quota di traffico normale. La calibrazione avviene solo su `cal`, mai sul test.
Fonti: Fawcett (2006), DOI <https://doi.org/10.1016/j.patrec.2005.10.010>; NIST/SEMATECH, *e-Handbook* <https://www.itl.nist.gov/div898/handbook/>; `docs/PLAN.md` e `src/esperimento/rilevatori/comuni.py`.

### Punto operativo
Coppia soglia-granularità con cui il rilevatore decide in esercizio; per 03_hybrid è un insieme di soglie, una per componente. Nel progetto il punto operativo si sceglie sulla calibrazione (`cal`) entro il budget di falsi incidenti per ora: per 03_hybrid il budget è ripartito in parti uguali tra i quattro componenti e la verifica sull'unione garantisce il rispetto del budget in calibrazione. Il tasso effettivo misurato sul test può superare il budget per lo scostamento tra calibrazione e test; il test è usato una sola volta per misurarne l'esito e non per ritarare le soglie.
Fonti: Fawcett (2006), DOI <https://doi.org/10.1016/j.patrec.2005.10.010>; `docs/PLAN.md` (D28).

### Warmup (riscaldamento iniziale)
Fase iniziale di avvio in cui il sistema, il generatore di carico o le cache non sono ancora in regime stabile. Le richieste di questa fase vengono scartate dalla pipeline prima di addestrare o valutare i modelli, per evitare che un transitorio venga scambiato per anomalia.
Fonti: Gregg (2013), *Systems Performance: Enterprise and the Cloud*, Prentice Hall; documentazione Locust <https://docs.locust.io/en/stable/>; implementazione in `src/esperimento/dataset.py`.

### Data leakage (fuga d'informazione)
Uso in addestramento, selezione o calibrazione di informazioni provenienti dal test o dal futuro che il modello non avrebbe in esercizio; gonfia i risultati e rende la stima non riproducibile. Nel progetto soglie e percentile sono stimati su `cal`, normalizzazioni e statistiche di scala solo sul training, e il test non viene mai usato per ritoccare la soglia. coerentemente, normalizzazioni e statistiche di scala si apprendono solo dal training e si applicano al test.
Fonti: Kaufman et al. (2012), DOI <https://doi.org/10.1145/2382577.2382579>; scikit-learn, *Common pitfalls and recommended practices* <https://scikit-learn.org/stable/common_pitfalls.html>; Chio e Freeman (2018), cap. 3; `ch03-lab/cpu_windows.py`.

### Seed, determinismo e arrotondamento coerente
Il seed (seme) è il valore iniziale di un generatore pseudo-casuale: fissarlo rende ripetibile la sequenza di numeri estratti. Il determinismo garantisce che gli stessi dati e parametri producano sempre lo stesso risultato, indipendentemente dalla macchina. L'ordinamento esplicito degli eventi per istante e identificatore e l'arrotondamento a un numero fisso di decimali eliminano fonti di variabilità. Nel progetto i seed delle run, del traffico e degli attacchi sono in `config/config.esperimento.env`; i default interni (es. bootstrap) in `src/esperimento/impostazioni.py`.
Fonti: documentazione Python `random` <https://docs.python.org/3/library/random.html>; documentazione NumPy Random <https://numpy.org/doc/stable/reference/random/index.html>.

### UTC
Tempo universale coordinato, riferimento temporale privo di fuso e ora legale usato per confrontare istanti tra host e tra run. Nel log ogni richiesta porta l'istante in UTC.
Fonti: RFC 3339, *Date and Time on the Internet: Timestamps*, DOI <https://doi.org/10.17487/RFC3339>.

## Valutazione operativa

### Richiesta
Una singola riga HTTP registrata dal proxy per una transazione tra client e applicazione: metodo, URI, stato, byte, tempo, eventuale body troncato e metadati come IP e user-agent. È l'unità più fine del log, ma non coincide con l'unità di decisione dell'analista.
Fonti: RFC 9110, DOI <https://doi.org/10.17487/RFC9110>; documentazione Nginx, modulo di log <https://nginx.org/en/docs/http/ngx_http_log_module.html>.

### Allarme
Decisione del rilevatore su una richiesta o una finestra: il punteggio supera la soglia. Un allarme è l'unità tecnica emessa dal modello; è detto anche rilevamento. In 03_hybrid payload allarma per richiesta, mentre progressione, rate ed enumerazione emettono un solo allarme per finestra/IP.
Fonti: Chandola, Banerjee e Kumar (2009), DOI <https://doi.org/10.1145/1541880.1541882>; Valeur et al. (2004), DOI <https://doi.org/10.1109/TDSC.2004.21>.

### Incidente
Unità operativa che raggruppa un gruppo massimale di allarmi dello stesso IP i cui allarmi consecutivi distano non più di `INCIDENT_GAP_SEC` (default in `src/esperimento/impostazioni.py`). In pratica è ciò che un analista esamina come un singolo caso, non il singolo allarme.
Fonti: NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide*, DOI <https://doi.org/10.6028/NIST.SP.800-61r2>; Valeur et al. (2004), DOI <https://doi.org/10.1109/TDSC.2004.21>.

### Ciclo della matrice (D15)
Ripetizione della matrice d'attacco nella stessa run con identificatori nuovi (`-c1`, `-c2`, ...) e varianti namespaced dal seed, anziché rimandare le stesse richieste. La run finale `test` contiene quattro cicli della matrice da trentasei episodi ciascuno; il ciclo è anche il cluster usato dal bootstrap appaiato.
Fonti: `docs/PLAN.md` (D15 e D25); `src/esperimento/attacchi/campagna.py`; `src/esperimento/valutazione/bootstrap.py`.

### Episodio d'attacco
Una singola esecuzione di un attacco, con inizio, fine, famiglia, difficoltà e un identificatore univoco; nella campagna ogni episodio forza un user-agent distinto e viene registrato nel registro degli attacchi. Il matching della valutazione è per singolo episodio.
Fonti: `docs/PLAN.md` (D25–D28); Kruegel e Vigna (2003), *Anomaly Detection of Web-based Attacks*.

### Ground truth (etichette)
Verità di riferimento che stabilisce quali richieste appartengono a un attacco e quali sono traffico normale. Nel progetto deriva dalla campagna controllata e dal registro, mai dai rilevatori, che non leggono alcun registro.
Fonti: scikit-learn Glossary, *ground truth* <https://scikit-learn.org/stable/glossary.html>; `docs/PLAN.md` (D27).

### Matching per singolo episodio
Regola che decide se un allarme rileva un episodio d'attacco. Per i modelli per richiesta l'allarme copre l'episodio se cade su una richiesta dell'episodio; per i modelli a finestra se la finestra si sovrappone alle richieste dell'episodio. Ogni episodio viene considerato singolarmente, non come aggregato di attacchi.
Fonti: Kruegel e Vigna (2003), *Anomaly Detection of Web-based Attacks*; `docs/PLAN.md` (D27–D28).

### Allarme o incidente vero, falso allarme, falso incidente
Un allarme o un incidente è vero se intercetta almeno una richiesta d'attacco, falso altrimenti. Il falso allarme è un allarme su richieste normali; il falso incidente è un incidente che non contiene alcuna richiesta d'attacco. I falsi positivi sono conteggiati solo sul traffico normale, così un allarme su una richiesta d'attacco non viene mai classificato come rumore.
Fonti: Axelsson (2000), DOI <https://doi.org/10.1145/357830.357849>; NIST SP 800-61 Rev. 2, DOI <https://doi.org/10.6028/NIST.SP.800-61r2>.

### Recall (richiamo) per episodio
Frazione degli episodi d'attacco rilevati da almeno un allarme: episodi rilevati diviso episodi totali. Nella tabella è affiancata la colonna dei mancati sul totale. Nel progetto è distinta dal recall a livello di richiesta, perché un episodio e una richiesta hanno significati operativi diversi.
Fonti: Sokolova e Lapalme (2009), DOI <https://doi.org/10.1016/j.ipm.2009.03.002>; Davis e Goadrich (2006), DOI <https://doi.org/10.1145/1143844.1143874>.

### Precision (precisione) a livello di allarme
Quota di allarmi che sono veri: allarmi veri diviso allarmi totali. Misura quanto rumore contiene la lista di allarmi che un analista dovrebbe esaminare.
Fonti: Sokolova e Lapalme (2009), DOI <https://doi.org/10.1016/j.ipm.2009.03.002>; scikit-learn, metriche di classificazione <https://scikit-learn.org/stable/modules/model_evaluation.html>.

### Precision (precisione) a livello di incidente
Quota di incidenti che sono veri: incidenti veri diviso incidenti totali. È la precisione pertinente all'unità operativa, perché un incidente falso costa tempo di triage quanto un incidente vero.
Fonti: NIST SP 800-61 Rev. 2, DOI <https://doi.org/10.6028/NIST.SP.800-61r2>; Valeur et al. (2004), DOI <https://doi.org/10.1109/TDSC.2004.21>.

### Falsi incidenti per ora
Numero di incidenti falsi diviso le ore di traffico normale osservate; esprime il rumore operativo nell'unità di tempo in cui gli analisti lavorano. È una metrica secondaria rispetto al recall a budget, perché dipende dalla durata e dal volume del traffico.
Fonti: Axelsson (2000), DOI <https://doi.org/10.1145/357830.357849>; NIST SP 800-61 Rev. 2, DOI <https://doi.org/10.6028/NIST.SP.800-61r2>; `docs/PLAN.md` (D28).

### Budget di falsi incidenti per ora
Tetto massimo di falsi incidenti per ora di traffico normale che un punto operativo può produrre in calibrazione per essere accettabile. Il valore di default è in `src/esperimento/impostazioni.py` (`MAX_FALSE_INCIDENTS_PER_HOUR`); il punto operativo si sceglie su `cal` solo tra quelli entro il tetto, mentre sul test il tasso effettivo può superarlo per lo scostamento tra calibrazione e test.
Fonti: `docs/PLAN.md` (D28); `src/esperimento/impostazioni.py`.

### Intervallo «un falso incidente ogni N minuti»
Lettura umana del tasso di falsi incidenti: se il tasso è $R$ falsi incidenti per ora, l'intervallo medio tra falsi incidenti è $60/R$ minuti. Affianca il tasso in tabella per rendere immediata la frequenza attesa del rumore.
Fonti: `src/esperimento/valutazione/metriche.py` e `src/esperimento/valutazione/tabelle_valutazione.py`; NIST SP 800-61 Rev. 2, DOI <https://doi.org/10.6028/NIST.SP.800-61r2>.

### Falsi allarmi per 1000 richieste normali
Numero di allarmi emessi su richieste normali ogni 1000 richieste normali. Normalizza il rumore sul volume di traffico benigno e permette di confrontare rilevatori che decidono a granularità diversa; è distinta dalla precisione a livello di allarme, che rapporta gli allarmi veri al totale degli allarmi.
Fonti: Axelsson (2000), DOI <https://doi.org/10.1145/357830.357849>; `docs/PLAN.md` (D28); implementazione in `src/esperimento/valutazione`.

### Falsi allarmi per ora (colonna D22)
Metrica storica dei falsi allarmi per ora di traffico normale: $\text{allarmi\_falsi}/\text{ore normali}$, cioè il numero di allarmi emessi su richieste normali diviso le ore di traffico normale. Nasce dalla decisione D22 ed è mantenuta come colonna secondaria di continuità; la metrica primaria è invece definita a livello di incidente da D28.
Fonti: `docs/PLAN.md` (D22 e D28); `src/esperimento/valutazione/metriche.py` (`falsi_allarmi_ora = allarmi_falsi / ore`).

### Ritardo medio
Tempo medio che intercorre tra l'inizio dell'episodio d'attacco e il primo allarme che lo copre. Misura la prontezza del rilevamento; un allarme tardivo riduce il tempo di reazione dell'operatore.
Fonti: NIST SP 800-61 Rev. 2, DOI <https://doi.org/10.6028/NIST.SP.800-61r2>; implementazione in `src/esperimento/valutazione/metriche.py` e `src/esperimento/valutazione/incidenti.py`.

### Curva recall–falsi incidenti per ora
Curva che riporta il recall per episodio al variare del punto operativo e del corrispondente tasso di falsi incidenti per ora. Mostra il compromesso tra copertura degli attacchi e rumore e permette di leggere il punto scelto su `cal` rispetto ai punti vicini. Nel progetto è prodotta dallo sweep di `src/esperimento/valutazione/sweep_parametri.py`, che varia un parametro alla volta o il budget di falsi incidenti per ora su `train`, `cal` e `test` fissi, ricalibrando le soglie su `cal` a ogni valore e producendo CSV, grafici vettoriali PDF e una tabella riepilogativa dei punti operativi; il test non viene mai usato per scegliere il valore.
Fonti: Fawcett (2006), DOI <https://doi.org/10.1016/j.patrec.2005.10.010>; Davis e Goadrich (2006), DOI <https://doi.org/10.1145/1143844.1143874>; `docs/PLAN.md` (D28); `src/esperimento/valutazione/sweep_parametri.py`.

## Infrastruttura e traffico

### Laboratorio chiuso e isolato
Ambiente sperimentale autonomo in cui applicazione, proxy, generatore di traffico e strumenti d'attacco girano su reti interne; l'applicazione non è raggiungibile dall'esterno e nessun attacco esce verso Internet. Serve a rendere l'esperimento innocuo e ripetibile, non a riprodurre una rete aziendale.
Fonti: `docs/PLAN.md`; Docker Docs, *What is a container* <https://docs.docker.com/get-started/docker-concepts/the-basics/what-is-a-container/>; Docker Compose <https://docs.docker.com/compose/>.

### HTTP (Hypertext Transfer Protocol)
Protocollo applicativo con cui client e server web si scambiano richieste e risposte: la richiesta contiene metodo, URI, intestazioni (tra cui user-agent), eventuale corpo e metadati di tempo e dimensione. Nel progetto il proxy registra ogni richiesta HTTP in una riga di log.
Fonti: RFC 9110, *HTTP Semantics*, DOI <https://doi.org/10.17487/RFC9110>; RFC 9112, *HTTP/1.1*, DOI <https://doi.org/10.17487/RFC9112>.

### URI (Uniform Resource Identifier)
Sequenza che identifica una risorsa: schema, autorità (host e porta), percorso, query e frammento. Nel log del proxy l'URI comprende percorso e query della richiesta; la sua lunghezza è la feature del rilevatore 01_base.
Fonti: RFC 3986, *Uniform Resource Identifier (URI): Generic Syntax*, DOI <https://doi.org/10.17487/RFC3986>; RFC 9110, DOI <https://doi.org/10.17487/RFC9110>.

### Endpoint, path, query e parametri
Un endpoint è una destinazione dell'applicazione (metodo e percorso) che tratta una richiesta; il path è il percorso della risorsa nell'URI, la query è la parte dopo il punto interrogativo e i parametri sono le coppie nome-valore in query o nel corpo. Sono i luoghi in cui compaiono i valori osservati dai rilevatori per caratteri, lunghezza o sequenze.
Fonti: RFC 3986, DOI <https://doi.org/10.17487/RFC3986>; RFC 9110, DOI <https://doi.org/10.17487/RFC9110>; OWASP Web Security Testing Guide <https://owasp.org/www-project-web-security-testing-guide/>.

### Indirizzo IP
Numero che identifica un'interfaccia di rete in un protocollo internet; il progetto usa indirizzi IPv4. Nel log l'IP è un metadato e una chiave di raggruppamento per incidenti e finestre, mai una feature del modello: normali e attaccanti provengono dallo stesso pool e gli IP d'attacco hanno storia benigna.
Fonti: RFC 791, *Internet Protocol*, DOI <https://doi.org/10.17487/RFC0791>; RFC 8200, *IPv6*, DOI <https://doi.org/10.17487/RFC8200>; `docs/PLAN.md` (D26).

### User-agent
Intestazione HTTP che descrive il client o lo strumento che invia la richiesta. Nel progetto non è mai feature; ogni episodio forza un user-agent univoco e solo la valutazione lo usa per attribuire le richieste agli episodi.
Fonti: RFC 9110, DOI <https://doi.org/10.17487/RFC9110>; MDN Web Docs, *User-Agent* <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/User-Agent>.

### Metodo HTTP, codice di stato, tempo di risposta e byte
Il metodo (es. GET o POST) indica l'operazione richiesta; il codice di stato è il numero a tre cifre della risposta (es. 200 o 404); il tempo è la durata della richiesta in secondi o millisecondi; i byte sono la dimensione trasferita. Sono campi del log del proxy usati per descrivere la richiesta, non feature dirette dei rilevatori.
Fonti: RFC 9110, DOI <https://doi.org/10.17487/RFC9110>; documentazione Nginx, modulo di log <https://nginx.org/en/docs/http/ngx_http_log_module.html>.

### Identificatore della richiesta
Campo che assegna a ogni richiesta un valore univoco, usato per deduplicare il log e ordinare gli eventi in modo deterministico. Nel progetto è parte della chiave di ordinamento insieme all'istante UTC.
Fonti: documentazione Nginx, variabili di log <https://nginx.org/en/docs/http/ngx_http_log_module.html>; RFC 9110, DOI <https://doi.org/10.17487/RFC9110>.

### Corpo della richiesta (body) e troncamento
Il body è la parte della richiesta che trasporta dati, ad esempio un modulo o un payload JSON. Per limitare spazio e rischio il proxy registra solo una porzione del body oltre una soglia, detta troncamento; questa perdita è dichiarata tra i limiti del laboratorio.
Fonti: RFC 9110, DOI <https://doi.org/10.17487/RFC9110>; documentazione Nginx, log e limiti di dimensione <https://nginx.org/en/docs/http/ngx_http_log_module.html>.

### Proxy inverso
Server che riceve le richieste dei client per conto delle applicazioni interne, inoltrandole e restituendone le risposte; nel progetto è Nginx, che custodisce il log delle richieste e separa il traffico dall'applicazione Juice Shop. La scelta rende il punto di osservazione unico e non modificabile dai client.
Fonti: documentazione Nginx, *NGINX Reverse Proxy* <https://docs.nginx.com/nginx/admin-guide/web-server/reverse-proxy/>; RFC 9110, DOI <https://doi.org/10.17487/RFC9110>.

### Log e log di accesso
Registro testuale degli eventi osservati dal proxy: nel progetto una riga per richiesta con istante, IP, metodo, URI, stato, byte, user-agent, tempo, identificatore e body troncato. È l'unica sorgente di traffico per i rilevatori.
Fonti: documentazione Nginx, `ngx_http_log_module` <https://nginx.org/en/docs/http/ngx_http_log_module.html>; NIST SP 800-92, *Guide to Computer Security Log Management*, DOI <https://doi.org/10.6028/NIST.SP.800-92>.

### Pipeline di preparazione, normalizzazione, deduplica e righe malformate
La pipeline è la sequenza unica di passaggi che prepara il log prima dell'uso: normalizza le stringhe, scarta il riscaldamento iniziale, elimina le richieste duplicate per identificatore, ordina gli eventi per istante e identificatore e segnala come malformate le righe che non rispettano il formato. La stessa pipeline vale per tutti i tentativi, così i confronti restano equi.
Fonti: scikit-learn, *Pipeline* <https://scikit-learn.org/stable/modules/generated/sklearn.pipeline.Pipeline.html>; RFC 9110, DOI <https://doi.org/10.17487/RFC9110>; `src/esperimento/dataset.py`.

### Traffico normale e rumore
Il traffico normale è l'insieme delle richieste legittime generate dai profili di utenti virtuali, usate per addestrare i modelli e per contare i falsi allarmi. Il rumore è l'insieme di richieste legittime ma irrilevanti o di errore che rendono il normale meno uniforme; non va confuso con un attacco.
Fonti: documentazione Locust <https://docs.locust.io/en/stable/>; Axelsson (2000), DOI <https://doi.org/10.1145/357830.357849>; `docs/PLAN.md`.

### Dati sintetici
Dati generati da un modello o da un simulatore invece che osservati in un ambiente reale. Il laboratorio è sintetico e controllato: offre etichette esatte e confronti equi, ma non misura la varietà di applicazioni e utenti di Internet.
Fonti: Raghunathan (2021), *Synthetic Data*, DOI <https://doi.org/10.1146/annurev-statistics-040720-031848>.

### Sessione
Una sequenza di richieste correlate di un utente o di un attaccante nel tempo. Il componente di progressione usa la sequenza nella sessione e la finestra temporale per aggregare richieste dello stesso IP.
Fonti: OWASP Session Management Cheat Sheet <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>; RFC 6265, *HTTP State Management Mechanism*, DOI <https://doi.org/10.17487/RFC6265>; `docs/PLAN.md`.

### OWASP Juice Shop
Applicazione web volutamente vulnerabile usata come bersaglio, mantenuta dal progetto OWASP. Contiene falle di injection, controllo degli accessi, autenticazione e configurazione, adatte a una campagna controllata.
Fonti: OWASP Juice Shop <https://owasp.org/www-project-juice-shop/>; guida di gioco <https://pwning.owasp-juice.shop/>.

### Nginx e proxy inverso
Nginx è il server web e proxy inverso che riceve le richieste dei client e le inoltra a Juice Shop, registrando il log di accesso usato come unica sorgente di traffico. Il formato di log comprende istante, IP, metodo, URI, stato, byte, user-agent, tempo e identificatore della richiesta.
Fonti: documentazione Nginx <https://nginx.org/en/docs/>; modulo di log <https://nginx.org/en/docs/http/ngx_http_log_module.html>; RFC 9110, DOI <https://doi.org/10.17487/RFC9110>.

### Locust
Generatore di carico distribuito usato per produrre il traffico virtuale degli utenti normali e per pilotare le richieste delle challenge. I profili di utenti virtuali si distribuiscono sul carico con ritmi, pause e percorsi variabili.
Fonti: documentazione Locust <https://docs.locust.io/en/stable/>; repository <https://github.com/locustio/locust>.

### Utente virtuale, campagna di test e run
Un utente virtuale è un profilo Locust che simula un utente del negozio. Una run è una singola esecuzione del laboratorio con seed e durata fissati. La campagna di test è l'insieme degli episodi d'attacco eseguiti nella run finale `test` (matrice, challenge e gobuster) accanto al traffico normale; `train` e `cal` contengono solo traffico normale. Ogni run produce log e manifest con impronte di integrità, mentre registro degli attacchi e registro delle richieste sono prodotti dalla campagna di test.
Fonti: documentazione Locust <https://docs.locust.io/en/stable/>; `docs/PLAN.md` (D25–D29); `README.md`.

### Pool IP unico
Unico insieme di indirizzi da cui vengono scelti sia gli IP degli utenti normali sia quelli degli attaccanti, cosicché l'indirizzo IP non identifica di per sé un attacco. Gli IP d'attacco hanno una storia benigna sugli stessi endpoint del normale.
Fonti: `docs/PLAN.md` (D26); RFC 791, *Internet Protocol* <https://www.rfc-editor.org/rfc/rfc791>.

### OWASP e OWASP Top 10
OWASP (Open Worldwide Application Security Project) è una fondazione che pubblica risorse aperte sulla sicurezza delle applicazioni web. L'OWASP Top 10 è la lista delle dieci categorie di rischio più rilevanti per le applicazioni web, usata qui come riferimento per famiglie d'attacco e configurazioni errate.
Fonti: OWASP <https://owasp.org/>; OWASP Top 10 <https://owasp.org/www-project-top-ten/>.

### CWE (Common Weakness Enumeration)
Catalogo pubblico di debolezze del software, ciascuna con un identificatore numerico (CWE-nnn) e una descrizione. È usato per collegare in modo univoco i tipi di vulnerabilità citati nella campagna, ad esempio CWE-89 per SQL injection, CWE-79 per XSS e CWE-639 per IDOR.
Fonti: MITRE CWE <https://cwe.mitre.org/>; CWE-89 <https://cwe.mitre.org/data/definitions/89.html>; CWE-79 <https://cwe.mitre.org/data/definitions/79.html>; CWE-639 <https://cwe.mitre.org/data/definitions/639.html>.

### Injection
Famiglia di attacchi in cui un input malevolo viene interpretato come comando o dati di struttura da un interprete (database, browser, sistema). Comprende SQL injection, cross-site scripting e altre iniezioni; nel progetto è una delle famiglie della matrice degli attacchi.
Fonti: OWASP Top 10, *A03:2021 Injection* <https://owasp.org/Top10/A03_2021-Injection/>; OWASP Web Security Testing Guide <https://owasp.org/www-project-web-security-testing-guide/>.

### SQL injection
Iniezione di codice SQL attraverso dati non validati, che può alterare query, leggere o modificare dati del database (CWE-89). Nel progetto è un esempio di attacco della famiglia injection.
Fonti: MITRE CWE-89 <https://cwe.mitre.org/data/definitions/89.html>; OWASP SQL Injection Prevention Cheat Sheet <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html>; OWASP Top 10 <https://owasp.org/Top10/A03_2021-Injection/>.

### Cross-site scripting (XSS)
Iniezione di script nel contenuto servito a un altro utente, eseguito nel suo browser (CWE-79). È un esempio della famiglia injection; gli attacchi XSS rientrano anche nelle challenge lato server descritte nel progetto.
Fonti: MITRE CWE-79 <https://cwe.mitre.org/data/definitions/79.html>; OWASP Cross Site Scripting Prevention Cheat Sheet <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>.

### IDOR e controllo degli accessi
IDOR (Insecure Direct Object Reference) è l'accesso a una risorsa altrui manipolando un identificatore esposto, dovuto a un controllo degli accessi mancante o debole (CWE-639). Nel progetto «accesso e IDOR» è una famiglia d'attacco.
Fonti: MITRE CWE-639 <https://cwe.mitre.org/data/definitions/639.html>; OWASP Top 10, *A01:2021 Broken Access Control* <https://owasp.org/Top10/A01_2021-Broken-Access-Control/>; OWASP Insecure Direct Object Reference Prevention Cheat Sheet <https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html>.

### Autenticazione (attacchi)
Famiglia di attacchi contro i meccanismi di identificazione e autenticazione, come tentativi di indovinare, riusare o falsificare credenziali e token. Corrisponde alla categoria OWASP delle identificazione e autenticazione compromesse.
Fonti: OWASP Top 10, *A07:2021 Identification and Authentication Failures* <https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/>; NIST SP 800-63B, *Digital Identity Guidelines* <https://pages.nist.gov/800-63-3/sp800-63b.html>.

### Scanning e abuso di tasso
Il scanning è l'esplorazione automatizzata di percorsi, parametri e servizi per individuare superfici d'attacco; l'abuso di tasso è l'invio di richieste in volume o frequenza anomali per enumerare, forzare o esaurire risorse. Nel progetto formano una famiglia d'attacco distinta da injection, accesso e autenticazione.
Fonti: NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*, DOI <https://doi.org/10.6028/NIST.SP.800-115>; OWASP Automated Threats to Web Applications <https://owasp.org/www-project-automated-threats-to-web-applications/>; OWASP Web Security Testing Guide <https://owasp.org/www-project-web-security-testing-guide/>.

### Scanner, fuzzer, tool di injection e script propri
Uno scanner automatizza la ricerca di vulnerabilità; un fuzzer invia input variati o casuali per provocare comportamenti imprevisti; un tool di injection genera payload per classi specifiche di attacco; gli script propri sono programmi scritti per la campagna. Insieme sono gli strumenti reali, o sottoinsieme di essi, usati nel progetto.
Fonti: OWASP ZAP <https://www.zaproxy.org/>; Miller et al. (1990), *An empirical study of the reliability of UNIX utilities*, DOI <https://doi.org/10.1145/96267.96279>; OWASP Web Security Testing Guide <https://owasp.org/www-project-web-security-testing-guide/>.

### Famiglie d'attacco
Classificazione dei tipi di attacco usati nella campagna: injection (es. SQL injection, XSS), accesso e IDOR (controllo degli accessi), autenticazione (es. frode di credenziali o token), scanning e abuso di tasso (enumerazione e richieste automatizzate). La tassonomia si ispira alle categorie OWASP.
Fonti: OWASP Top 10 <https://owasp.org/www-project-top-ten/>; OWASP Web Security Testing Guide <https://owasp.org/www-project-web-security-testing-guide/>; OWASP Automated Threats to Web Applications <https://owasp.org/www-project-automated-threats-to-web-applications/>; `docs/PLAN.md` (D25).

### Difficoltà (facile, media, difficile)
Livello di mimetizzazione dell'episodio d'attacco rispetto al traffico normale: facile produce richieste evidenti, difficile costruisce l'attacco per assomigliare al comportamento legittimo e per superare i controlli di soglia. È un parametro di progetto definito nella campagna.
Fonti: `docs/PLAN.md` (D25); Kruegel e Vigna (2003), *Anomaly Detection of Web-based Attacks*; `src/esperimento/attacchi/`.

### Analisi dell'attacco e attribuzione per richiesta
Ogni episodio imposta un user-agent univoco sulle proprie richieste; una fase di valutazione, e solo essa, legge il registro degli attacchi e il registro delle richieste per attribuire ogni richiesta all'episodio che l'ha generata. I rilevatori non leggono mai questi registri e non usano lo user-agent come feature.
Fonti: `docs/PLAN.md` (D27); RFC 9110, DOI <https://doi.org/10.17487/RFC9110>.

### Challenge e configurazioni errate
Le challenge sono scenari d'attacco aggiuntivi lato server eseguiti nella campagna `test` e valutati separatamente dalla matrice perché non omogenei; le configurazioni errate sono esposizioni di impostazioni sbagliate, come permessi o servizi non sicuri, che il segnale HTTP del proxy non permette di riconoscere e che restano scoperte.
Fonti: OWASP Juice Shop <https://owasp.org/www-project-juice-shop/>; OWASP Top 10, *A05:2021 Security Misconfiguration* <https://owasp.org/Top10/A05_2021-Security_Misconfiguration/>; OWASP Web Security Testing Guide <https://owasp.org/www-project-web-security-testing-guide/>; `docs/PLAN.md`.

### Spiegazione degli allarmi e triage
La spiegazione è una frase in italiano e un insieme di valori che ricostruiscono perché un allarme è scattato: istante, IP, richiesta, feature contribuenti, valori di riferimento, soglia e componente decisivo; per il rilevatore 02_char_distribution individua anche il carattere e il parametro a maggior contributo. Gli esempi sono scelti in modo deterministico: un allarme per tipo d'attacco, fino a dieci tipi in ordine alfabetico, e i primi tre falsi allarmi; non prevedono una sezione sui tipi senza allarmi né i top-k per punteggio, e `04_isolation_forest` ne resta escluso perché il suo punteggio non è scomponibile. Il triage è l'esame preliminare degli allarmi per separare incidenti veri da falsi incidenti e per decidere cosa approfondire; esempi e generatore restano deterministici e non leggono i registri.
Fonti: NIST SP 800-61 Rev. 2, DOI <https://doi.org/10.6028/NIST.SP.800-61r2>; `docs/PLAN.md`; `src/esperimento/rilevatori/spiegazione.py`.

### Audit
Verifica documentata e ricostruibile che gli eventi e le decisioni di un sistema rispettino regole e criteri dichiarati. Gli esempi di allarme sono prodotti per triage e audit: mostrano la decisione e i valori che l'hanno determinata.
Fonti: NIST SP 800-92, *Guide to Computer Security Log Management*, DOI <https://doi.org/10.6028/NIST.SP.800-92>; `docs/PLAN.md`.

### Avversario adattivo
Attaccante che conosce i modelli o le difese e modifica il proprio comportamento per eluderli, diversamente da un attacco registrato una volta per tutte. Nel progetto non viene testato un avversario adattivo che conosca i modelli; questo limite è dichiarato.
Fonti: Biggio e Roli (2018), *Wild patterns: Ten years after the rise of adversarial machine learning*, DOI <https://doi.org/10.1016/j.patcog.2018.07.023>; `docs/PLAN.md`.

### Varianti e mutazioni deterministiche
Una variante è un episodio diverso per richieste, path, identificatori, payload e tempi pur restando nella stessa famiglia e difficoltà; le mutazioni sono i cambiamenti applicati con seed fissi, così le stesse varianti si riproducono a ogni rigenerazione.
Fonti: `docs/PLAN.md` (D25); `src/esperimento/attacchi/`; documentazione Python `random` <https://docs.python.org/3/library/random.html>.

### Container, host e architettura ARM
Un container è un ambiente di esecuzione isolato che impacchetta applicazione e dipendenze; l'host è la macchina che lo esegue. ARM è una famiglia di architetture di processori; l'emulazione su host diversi influenza i tempi di calcolo, che per questo non vengono usati nei confronti tra macchine.
Fonti: Docker Docs <https://docs.docker.com/get-started/docker-concepts/the-basics/what-is-a-container/>; QEMU Docs <https://www.qemu.org/docs/master/>; Arm Developer Documentation <https://developer.arm.com/documentation>.

## Decisioni e parametri del progetto

### D22 e D28
D22 e D28 sono identificatori delle decisioni fissate in `docs/PLAN.md`. D22 riguarda la scelta del modello e mantiene la metrica storica di falsi allarmi per ora; D28 definisce la metrica primaria a incidenti: recall per episodio a un budget comune di falsi incidenti per ora, con curva e metriche secondarie. Nel protocollo attuale non si usano più criteri globali di accettazione: il budget di calibrazione, lo scostamento tra `cal` e `test` e la curva dello sweep si leggono come misure descrittive e operative, non come soglie automatiche di vincita.
Fonti: `docs/PLAN.md`, sezione decisioni chiuse (D22 e D28).

### D25–D29
Identificatori dei vincoli dell'esperimento finale in `docs/PLAN.md`: D25 fissa matrice e componenti del confronto (quattro rilevatori, quattro famiglie per tre difficoltà, più challenge e gobuster nella run finale), D26 il pool IP unico, D27 l'attribuzione per richiesta tramite user-agent univoco, D28 la metrica a incidenti, D29 le run `train`/`cal`/`test` con run finale unica e il congelamento del dataset.
Fonti: `docs/PLAN.md` (D25–D29).

### `INCIDENT_GAP_SEC`
Distanza massima, in secondi, tra allarmi consecutivi dello stesso IP perché appartengano allo stesso incidente. Il valore è un parametro di default in `src/esperimento/impostazioni.py`; cambiarlo cambia il raggruppamento e quindi il tasso di falsi incidenti.
Fonti: `docs/PLAN.md` (D28) e `src/esperimento/impostazioni.py`.

### `WARMUP_DURATION`, `MAX_FALSE_INCIDENTS_PER_HOUR`, `SCORE_DECIMAL_PLACES`, `ENUMERAZIONE_ID_HISTORY_WINDOWS`, `SWEEP_*`
Parametri di configurazione: durata del riscaldamento iniziale da scartare (in `config/config.esperimento.env`); tetto del budget di falsi incidenti per ora usato per calibrare le soglie, numero di decimali di arrotondamento, memoria in finestre degli identificativi numerici dell'enumerazione e griglie di sweep dei parametri e del budget (default in `src/esperimento/impostazioni.py`). I valori stanno nei file di `config/` e nei default di `src/esperimento/impostazioni.py`. Il vecchio tetto `MAX_FA_PER_HOUR` di D22 non è più usato come parametro operativo.
Fonti: `config/config.esperimento.env`; `src/esperimento/impostazioni.py`; `README.md`.

### Precisione di visualizzazione
Regola unica condivisa in `src/esperimento/formattazione.py`: metriche, tassi, punteggi e soglie normali con 2 decimali; p-value, probabilità e smoothing con 4 decimali, oppure `<0.0001` per i valori sotto la precisione di visualizzazione (compreso lo zero esatto di un bootstrap finito). La precisione interna dei punteggi e degli arrotondamenti resta `SCORE_DECIMAL_PLACES` e non cambia con la resa per il lettore.
Fonti: `src/esperimento/formattazione.py`; `src/esperimento/impostazioni.py`; NIST/SEMATECH e-Handbook of Statistical Methods <https://www.itl.nist.gov/div898/handbook/>.

### Release, manifest e impronte di integrità
La release è il pacchetto pubblicato con log, manifest delle run, registri e impronte di integrità dei dati. Un manifest elenca file e parametri di una run; un'impronta (hash) permette di verificare che il contenuto scaricato sia identico a quello pubblicato. La rigenerazione scarica gli otto file della release (log e manifest di `train`, `cal`, `test` più i due registri del test), verifica `dati.sha256` e riesegue rilevatori, valutazione, tabelle, spiegazioni e compilazione.
Fonti: documentazione GitHub Releases <https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases>; NIST FIPS 180-4, *Secure Hash Standard*, DOI <https://doi.org/10.6028/NIST.FIPS.180-4>.

### Registri di campagna
File prodotti dalla campagna: il registro degli attacchi elenca gli episodi con inizio, fine, famiglia, difficoltà e user-agent; il registro delle richieste elenca istante, IP, metodo, path e user-agent. Solo la valutazione legge entrambi i registri per il matching; i rilevatori restano ciechi agli attacchi.
Fonti: `docs/PLAN.md` (D27); `src/esperimento/attacchi/campagna.py`; `src/esperimento/valutazione/caricamento.py`.

### Riproducibilità
Capacità di ottenere gli stessi risultati, o risultati compatibili entro l'incertezza dichiarata, a partire dagli stessi dati, configurazione e codice su macchine diverse. Nel progetto vi contribuiscono la release con impronte, i seed fissi, l'ordinamento deterministico e l'arrotondamento coerente; l'emulazione e i container restano limiti dichiarati.
Fonti: Association for Computing Machinery, *Artifact Review and Badging* <https://www.acm.org/publications/policies/artifact-review-and-badging-current>; NIST FIPS 180-4, DOI <https://doi.org/10.6028/NIST.FIPS.180-4>; `docs/PLAN.md`.

### README e repository Git
Il README è il file di presentazione del repository che riporta comandi di rigenerazione, parametri e dettagli operativi; il repository Git è il contenitore versionato di codice, configurazione e documentazione del progetto, da cui si rigenerano dati e risultati pubblicati in release.
Fonti: GitHub Docs, *About READMEs* <https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes>; Git Documentation <https://git-scm.com/docs>; `README.md`.

## Fonti esterne principali

Le fonti citate nelle singole voci sono verificabili ai collegamenti indicati; si riportano qui gli estremi completi delle opere principali.

- Axelsson, S. (2000). The Base-Rate Fallacy and the Difficulty of Intrusion Detection. *ACM Transactions on Information and System Security* 3(3). DOI <https://doi.org/10.1145/357830.357849>.
- Bland, J. M., Altman, D. G. (1995). Multiple significance tests: the Bonferroni method. *BMJ* 310(6973). DOI <https://doi.org/10.1136/bmj.310.6973.170>.
- Chandola, V., Banerjee, A., Kumar, V. (2009). Anomaly Detection: A Survey. *ACM Computing Surveys* 41(3). DOI <https://doi.org/10.1145/1541880.1541882>.
- Chio, C., Freeman, D. (2018). *Machine Learning and Security: Protecting Systems with Data and Algorithms*. O'Reilly Media (cap. 3 e materiale del corso `ch03-lab/`).
- Davison, A. C., Hinkley, D. V. (1997). *Bootstrap Methods and their Application*. Cambridge University Press. DOI <https://doi.org/10.1017/CBO9780511802843>.
- Efron, B. (1979). Bootstrap Methods: Another Look at the Jackknife. *The Annals of Statistics* 7(1). DOI <https://doi.org/10.1214/aos/1176344552>.
- Fawcett, T. (2006). An introduction to ROC analysis. *Pattern Recognition Letters* 27(8). DOI <https://doi.org/10.1016/j.patrec.2005.10.010>.
- Fisher, R. A. (1932). *Statistical Methods for Research Workers*. Oliver & Boyd. <https://psychclassics.yorku.ca/Fisher/Methods/>.
- Kaufman, S., Rosset, S., Perlich, C., Stitelman, O. (2012). Leakage in Data Mining: Formulation, Detection, and Avoidance. *ACM Transactions on Knowledge Discovery from Data* 6(4). DOI <https://doi.org/10.1145/2382577.2382579>.
- Leys, C., Ley, C., Klein, O., Bernard, P., Licata, L. (2013). Detecting outliers: Do not use standard deviation around the mean, use absolute deviation around the median. *Journal of Experimental Social Psychology* 49(4). DOI <https://doi.org/10.1016/j.jesp.2013.03.013>.
- North, B. V., Curtis, D., Sham, P. C. (2002). A note on the calculation of empirical P values from Monte Carlo procedures. *American Journal of Human Genetics* 71(2). DOI <https://doi.org/10.1086/341527>.
- Phipson, B., Smyth, G. K. (2010). Permutation P-values should never be zero. *Statistical Applications in Genetics and Molecular Biology* 9(1). DOI <https://doi.org/10.2202/1544-6115.1585>.
- Šidák, Z. (1967). Rectangular Confidence Regions for the Means of Multivariate Normal Distributions. *Journal of the American Statistical Association* 62(318). DOI <https://doi.org/10.1080/01621459.1967.10482935>.
- Sokolova, M., Lapalme, G. (2009). A systematic analysis of performance measures for classification tasks. *Information Processing & Management* 45(4). DOI <https://doi.org/10.1016/j.ipm.2009.03.002>.
- Valeur, F., Vigna, G., Kruegel, C., Kemmerer, R. A. (2004). A Comprehensive Approach to Intrusion Detection Alert Correlation. *IEEE Transactions on Dependable and Secure Computing* 1(2). DOI <https://doi.org/10.1109/TDSC.2004.21>.
- NIST SP 800-61 Rev. 2 (2012). *Computer Security Incident Handling Guide*. DOI <https://doi.org/10.6028/NIST.SP.800-61r2>.
- RFC 9110 (2022). *HTTP Semantics*. DOI <https://doi.org/10.17487/RFC9110>.
- RFC 3339 (2002). *Date and Time on the Internet: Timestamps*. DOI <https://doi.org/10.17487/RFC3339>.
- OWASP Juice Shop <https://owasp.org/www-project-juice-shop/>; OWASP Top 10 <https://owasp.org/www-project-top-ten/>; OWASP Web Security Testing Guide <https://owasp.org/www-project-web-security-testing-guide/>.
- Nginx documentation <https://nginx.org/en/docs/>; Locust documentation <https://docs.locust.io/en/stable/>; scikit-learn documentation <https://scikit-learn.org/stable/>.
