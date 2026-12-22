# Attacco e difesa di un'applicazione web

## Domanda di fondo

Un rilevatore di anomalie addestrato soltanto su traffico normale può riconoscere attacchi web? E quanto resiste quando l'attacco è costruito per assomigliare al traffico legittimo? L'idea è semplice: se il modello impara com'è fatto il traffico normale, ciò che se ne discosta può meritare un allarme; il rovescio è che un attacco ben mimetizzato è difficile proprio perché assomiglia al normale. Per rispondere si costruisce un laboratorio riproducibile con un negozio web vulnerabile dietro un proxy che registra le richieste, utenti virtuali, una campagna d'attacco e rilevatori addestrati senza vedere alcun attacco. La tesi è che il rilevatore migliore non sia quello che vince sugli attacchi facili, ma quello che degrada meno sui difficili mantenendo i falsi allarmi sotto controllo.

Kruegel e Vigna (*Anomaly Detection of Web-based Attacks*) modellano lunghezza, distribuzione dei caratteri, presenza, ordine e sequenza degli attributi delle richieste, si addestrano solo sul normale e combinano modelli eterogenei, mostrando però su log reali falsi allarmi numerosi che richiedono soglie accorte. Qui quelle idee vivono in un laboratorio controllato con etichette per episodio e metrica a incidenti: i nostri valori contenuti non sono confrontabili con quel regime reale più rumoroso e vanno letti come prova comparativa di fattibilità, non come stima di prestazioni sul mondo reale.

## Ambiente

Laboratorio chiuso e isolato: applicazione volutamente vulnerabile (OWASP Juice Shop), proxy inverso che custodisce il log, generatore di utenti virtuali e strumenti di attacco. Il traffico resta su reti interne: l'applicazione non è raggiungibile dall'esterno e nessun attacco esce verso Internet. Serve a rendere l'esperimento innocuo e ripetibile, non a riprodurre una rete aziendale.

Il proxy registra per ogni richiesta istante UTC, IP, metodo, URI, stato, byte, user-agent, tempo, identificatore e body troncato oltre una soglia. Un'unica pipeline normalizza le stringhe, scarta il riscaldamento iniziale, deduplica per identificatore, ordina per istante e identificatore e segnala le righe malformate. Un solo laboratorio sintetico dà etichette esatte e confronti equi, ma non misura la varietà di applicazioni e utenti di Internet.

## Traffico e attacchi

Il traffico normale viene da profili di utenti virtuali che navigano il negozio con sequenze realistiche di ricerche, schede prodotto, carrello e login. Gli IP di normali e attaccanti vengono dallo stesso grande insieme, e gli IP d'attacco hanno una storia benigna sugli stessi endpoint del traffico normale: l'IP non è di per sé segnale d'allarme e non è mai feature, solo chiave di raggruppamento.

Gli attacchi coprono quattro famiglie — injection, accesso e IDOR, autenticazione, scanning e abuso di tasso — per tre difficoltà (facile, media, difficile): le famiglie riprendono i principali modi di attaccare un'applicazione web, i livelli quanto l'attacco sappia nascondersi. Gli strumenti sono un sottoinsieme di quelli reali: scanner, fuzzer, tool di injection e script propri. La campagna di test ripete gli stessi trentasei template in tre esecuzioni distinte: dodici per livello, con path, payload e metodi uguali, mentre cambiano IP, tempi e seed. Dà misure ripetute nelle stesse condizioni, non episodi indipendenti, e su questo tornano i limiti.

In appendice una campagna di challenge lato server (ventiquattro), tenuta separata perché non omogenea alla matrice: escluse quelle che richiedono browser, servizi esterni o interfaccia. Solo durante la valutazione ogni episodio forza uno user-agent univoco; i rilevatori non vedono user-agent né registri.

## Rilevatori

Tutti i rilevatori seguono le stesse regole: si addestrano sul solo traffico normale di training, calibrano soglie e percentili su training o validazione (mai sul test), non usano IP né user-agent come feature e ordinano gli eventi in modo deterministico; il modello isolante usa un seed fisso e un solo processo per restare identico tra macchine.

Il Tentativo 0 (T0) riprende il modello sulla lunghezza degli attributi del paper: confronta la lunghezza dell'URI con mediana e MAD (deviazione assoluta mediana) del normale, senza tarare la soglia sulla validazione. Mediana e MAD sono preferite a media e deviazione standard perché il traffico normale ha una coda lunga di richieste con query e path lunghi, che trascinerebbe media e varianza; il prezzo è una regola rigida, sensibile solo ad attacchi che allungano molto la richiesta.

Il Tentativo A riprende il modello sulla distribuzione dei caratteri: impara dal normale la distribuzione dei caratteri dei valori di ogni parametro e misura quanto quella osservata se ne discosti. Insieme a T0 copre l'approccio per richiesta, forte su injection e autenticazione ma cieco su minacce che non alterano i caratteri.

Il Tentativo B usa un Isolation Forest su feature aggregate per IP in finestre temporali: modello non parametrico, controprova di un approccio opaco, senza omologo diretto nel paper. Il Tentativo C (sequenze) impara dal normale quali endpoint interni si visitano e in che ordine, vicino all'idea di presenza, ordine e sequenza degli attributi; la progressione misura quanto una sessione resti in ingresso senza raggiungere gli endpoint attesi, e i path mai visti segnalano deviazioni. B e C restano componenti e ablazioni: mostrano quali segnali servono davvero e il costo di spiegabilità di un modello opaco.

L'ibrido combina tre segnali eterogenei, come la combinazione di modelli del paper: payload di A, progressione di C e tasso di richieste deviante della finestra, misurato con mediana e MAD. Scale diverse e dipendenza fra i componenti vietano Fisher, che supporrebbe indipendenza e sommerebbe le evidenze; si usano p-value empirici calibrati solo sulla validazione, fusi con il minimo dei p-value corretto con Šidák, cioè il massimo dell'evidenza. L'allarme resta per richiesta e conserva i tre p-value, quindi è spiegabile.

## Valutazione

La valutazione fa il matching per singolo episodio: un allarme rileva un episodio se copre almeno una sua richiesta, in modo puntuale per i modelli per richiesta e per sovrapposizione di finestra per quelli a finestra. I falsi allarmi si contano solo su richieste normali; un incidente è un gruppo massimale di allarmi dello stesso IP ravvicinati nel tempo, vero se contiene una richiesta d'attacco, falso altrimenti. La metrica primaria è il recall per episodio a un budget comune di falsi incidenti per ora di traffico normale, con la relativa curva recall-falsi incidenti; secondarie sono falsi incidenti per ora, precision a livello di incidente, allarmi per migliaia di richieste normali, ritardo medio e falsi allarmi per ora, quest'ultimo esplicitamente secondario perché per l'operatore contano gli incidenti, non i singoli allarmi. Il punto operativo si sceglie sulla validazione entro budget, il test si usa una sola volta, la significatività si valuta con bootstrap appaiato sugli episodi.

<!-- TABELLA: results/tabella_valutazione.md -->

La tabella mostra tre profili distinti. T0 è tutto-o-niente su una nicchia di richieste molto lunghe: precision e spiegabilità ottime, ma recall bassi e nessuna capacità di seguire attacchi corti o ben formati. A è netto su injection e autenticazione e facile sullo scanning, mentre resta cieco su accesso e IDOR e sulle difficoltà medie e difficili dello scanning, dove i payload non alterano abbastanza la distribuzione dei caratteri. L'ibrido copre tutti i livelli e tutte le famiglie, colma i buchi di A e soddisfa i criteri; il prezzo è un tasso grezzo di allarmi per ora e per richiesta normale più alto, dominato dal componente di tasso e concentrato in due incidenti falsi di una delle run di test. Il raggruppamento in incidenti ricompone quei falsi allarmi: la precision a livello di incidente resta alta e i falsi incidenti stanno dentro il budget. Gli allarmi della metrica secondaria sono alti per costruzione dei componenti a finestra, che segnalano anche richieste normali vicine all'attacco, ma non cambiano il giudizio a livello di incidente.

<!-- TABELLA: results/tabella_confronto.md -->

La tabella di confronto raccoglie la matrice rilevatori per difficoltà, il dettaglio per famiglia OWASP, l'esito sulle challenge e la curva al variare del percentile. La matrice conferma il disegno: T0 tiene sui facili e crolla sui difficili, A è forte su injection e autenticazione e debole su accesso, IDOR e difficoltà crescenti, l'ibrido regge su tutte le celle. L'appendice delle challenge è severa: T0 va male, A e ibrido ottengono lo stesso risultato e nessuno rileva le configurazioni errate o copre tutta l'accesso; è un limite comune dei modelli sul traffico applicativo, non un pareggio rassicurante. La curva mostra il compromesso: abbassare la soglia farebbe salire il recall di A sui difficili portando i falsi incidenti fuori budget, mentre l'ibrido sceglie un punto con recall alto e falsi incidenti in budget, fissato sulla validazione e non ritoccato dopo il test.

## Spiegazione degli allarmi

Perché fidarsi di un allarme? Un generatore dedicato produce per ogni allarme istante UTC, IP, richiesta, feature che hanno contribuito, valori normali di riferimento, soglia e una frase in italiano semplice. È deterministico e non legge i registri: riceve l'allarme e i valori già calcolati dai rilevatori. Così T0 si spiega con lo scostamento della lunghezza da mediana e MAD, A con il contributo dei parametri e dei caratteri, l'ibrido con i tre p-value e il componente che ha fatto scattare l'allarme, fra payload, progressione e tasso deviante.

<!-- TABELLA: results/allarmi_esempi.md -->

Gli esempi raccolti comprendono almeno un allarme per ogni tipo d'attacco presente, due falsi allarmi e la dichiarazione esplicita dei tipi senza allarmi: servono per triage e audit e mostrano che un allarme non è una scatola nera ma una decisione ricostruibile.

## Limiti

Il laboratorio è unico e sintetico; la copertura si ferma ai log del proxy, con body troncato, e gli strumenti sono ridotti. Le challenge sono solo lato server e le configurazioni errate non vengono rilevate; le soglie calibrate sulla validazione normale possono scostarsi sul test. La finestra crea casi limite, come sessioni legittime di una sola pagina o un attaccante che imita un utente interno, e un avversario adattivo che conosca i modelli non è mai provato.

I risultati sembrano troppo puliti, e la causa è strutturale: le tre run di test sono repliche tecniche degli stessi trentasei template (stessi path, payload e metodi, con IP, tempi e seed diversi) e per singolo rilevatore gli esiti coincidono nelle tre run. I recall per difficoltà sono quindi frazioni esatte di dodici, cioè i template distinti per livello ripetuti tre volte, non centootto episodi indipendenti. Il bootstrap del protocollo tratta le repliche come episodi indipendenti e risulta perciò ottimistico; raggruppando per singolo template direzione e significatività restano su difficile e macro, ma con intervalli più larghi. È una prova comparativa di fattibilità in ambiente controllato, non una stima di generalizzazione sul mondo reale, e i valori puliti non vanno confrontati con il regime rumoroso del paper. Resta alto il tasso grezzo di allarmi, dominato dal componente di tasso: la metrica secondaria è tenuta distinta da quella a incidenti proprio per non confondere i due livelli. I tempi di calcolo dipendono dalla macchina e restano esclusi dai confronti tra host.

## Riproducibilità

L'esperimento si rigenera senza rieseguire traffico e attacchi. Log, manifest delle run, registri e impronte di integrità sono pubblicati in una release; la rigenerazione scarica i dati, verifica le impronte ed esegue rilevatori, valutazione, tabelle, spiegazioni e compilazione della relazione. Seed, durate, soglie e percorsi stanno in un'unica configurazione; ordinamento deterministico, seed fisso del modello isolante, singolo processo e numero fisso di decimali rendono i risultati confrontabili tra macchine diverse.

## Appendici

Comandi di rigenerazione, parametri di configurazione e dettagli operativi sono nel README del repository.

## Riferimenti

- Kruegel e Vigna, *Anomaly Detection of Web-based Attacks*, 2003.
- Repository del progetto: `PLAN.md`, `config.env`, `docs/log_fasi.md`.
