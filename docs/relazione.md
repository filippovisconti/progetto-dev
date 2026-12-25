---
title: "Attacco e difesa di un'applicazione web"
author: "Filippo Visconti"
---

# Domanda di fondo

Un rilevatore di anomalie addestrato solo su traffico normale può riconoscere attacchi web, e quanto resiste quando l'attacco assomiglia al normale? Ciò che se ne discosta può meritare un allarme, ma un attacco ben mimetizzato è difficile proprio perché gli assomiglia. Si costruisce un laboratorio riproducibile con un negozio vulnerabile dietro un proxy che registra le richieste, utenti virtuali, una campagna d'attacco e rilevatori addestrati senza vedere alcun attacco. La tesi è che il rilevatore migliore non sia quello che prevale sugli attacchi facili, ma quello che degrada meno sui difficili mantenendo i falsi allarmi sotto controllo.

Kruegel e Vigna (*Anomaly Detection of Web-based Attacks*) modellano lunghezza, distribuzione dei caratteri, presenza, ordine e sequenza degli attributi, si addestrano solo sul normale, combinano modelli eterogenei e mostrano su log reali falsi allarmi numerosi che richiedono soglie accorte. Nel laboratorio controllato, con etichette per episodio e metrica a incidenti, i valori contenuti sono prova di fattibilità, non stima di prestazioni reali.

# Ambiente

I termini tecnici ricorrenti sono definiti con fonti verificabili nel glossario `docs/DEFINIZIONI.md` e qui si usano in quel senso.

Il laboratorio è chiuso e isolato: ospita un'applicazione volutamente vulnerabile (OWASP Juice Shop), un proxy inverso che custodisce il log, un generatore di utenti virtuali e gli strumenti di attacco. Il traffico resta su reti interne, l'applicazione non è raggiungibile dall'esterno e nessun attacco esce verso Internet: la scelta rende l'esperimento innocuo e ripetibile anziché riprodurre una rete aziendale.

Il proxy registra per ogni richiesta istante UTC, IP, metodo, URI, stato, byte, user-agent, tempo, identificatore e body troncato oltre una soglia. Un'unica pipeline normalizza le stringhe, scarta il riscaldamento iniziale, deduplica per identificatore, ordina per istante e identificatore e segnala le righe malformate. Un laboratorio sintetico fornisce etichette esatte e confronti equi, ma non misura la varietà reale di applicazioni e utenti.

# Traffico e attacchi

Il traffico normale viene da profili di utenti virtuali che navigano il negozio con sequenze realistiche di ricerche, schede prodotto, carrello e login. Il generatore alterna ritmi per utente, pause, rumore o risposte d'errore e termini e percorsi vari: il normale non è una scia uniforme di richieste perfette. Gli IP di normali e attaccanti vengono dallo stesso grande insieme e gli IP d'attacco hanno storia benigna sugli stessi endpoint del normale: l'IP non è mai feature né segnale d'allarme, solo chiave di raggruppamento.

Gli attacchi coprono quattro famiglie (injection, accesso e IDOR, autenticazione, scanning e abuso di tasso) per tre difficoltà (facile, media, difficile): le famiglie sono i modi principali d'attacco, i livelli la capacità di nascondersi. Gli strumenti sono un sottoinsieme di quelli reali: scanner, fuzzer, tool di injection e script propri. La campagna di test ripete i cicli di trentasei episodi (quattro famiglie per tre difficoltà per tre episodi) fino alla deadline, generando per ogni ciclo nuovi identificatori e nuove varianti deterministiche con semi separati. Anche dentro ogni episodio HTTP le richieste variano per path, identificatori, payload e query, senza ripetizioni identiche; le run non ripetono lo stesso insieme al variare di IP e tempi.

# Rilevatori

Tutti i rilevatori si addestrano sul solo normale di training, calibrano soglie e percentili su training o validazione (mai sul test), apprendono normalizzazioni e statistiche di scala solo dal training, non usano IP né user-agent come feature e ordinano gli eventi deterministicamente.

Il Tentativo 0 (T0) riprende il modello sulla lunghezza degli attributi proposto nell'articolo di riferimento: confronta la lunghezza dell'URI con mediana e MAD (deviazione assoluta mediana) del normale, senza tarare la soglia sulla validazione. Mediana e MAD evitano media e deviazione standard perché la coda lunga di richieste con query e path lunghi trascinerebbe media e varianza; il compromesso è una regola rigida, sensibile solo ad attacchi che allungano molto la richiesta.

Il Tentativo A riprende il modello sulla distribuzione dei caratteri: impara dal normale la distribuzione dei caratteri dei valori dei parametri e misura il suo scostamento. Con T0 copre l'approccio per richiesta, forte su injection e autenticazione, cieco su minacce che non alterano i caratteri.

L'ibrido combina payload di A, progressione delle sessioni e tasso di richieste deviante della finestra, quest'ultimo confrontato con la storia precedente dello stesso IP, come i modelli eterogenei dell'articolo di riferimento. Scale diverse e dipendenza fra i componenti vietano il metodo di Fisher per combinare p-value, che assume indipendenza e somma le evidenze; si usano p-value empirici (proporzione di valori normali almeno così estremi, con correzione +1) calibrati solo sulla validazione, combinati mediante il minimo dei p-value e la correzione di Bonferroni per confronti multipli, valida anche con componenti dipendenti. Payload allarma per richiesta; progressione e tasso emettono un solo allarme per finestra/IP e conservano i tre p-value, quindi restano spiegabili. Il tasso usa una mediana/MAD mobile causale espressa come z modificato (0,6745 × scarto / scala) e una persistenza pre-registrata (2 finestre anomale su 3 attive) prima della fusione min-p, ispirate a Chio e Freeman (2018, cap. 3) e al laboratorio del corso.

# Valutazione

## Unità di conteggio e metriche

Per leggere le metriche occorre distinguere richiesta, allarme e incidente: una richiesta è una riga HTTP del log, un allarme la decisione del rilevatore su una richiesta o una finestra, un incidente un gruppo massimale di allarmi dello stesso IP ravvicinati nel tempo (`INCIDENT_GAP_SEC`), l'unità operativa esaminata. Un allarme o incidente è vero se intercetta almeno una richiesta d'attacco, falso altrimenti. Il matching segue il singolo episodio: un allarme rileva un episodio se ne copre almeno una richiesta, puntuale per i modelli per richiesta e per sovrapposizione di finestra per quelli a finestra; i falsi allarmi si contano solo su richieste normali.

La metrica primaria è il recall per episodio (quota di episodi rilevati) a un budget comune di falsi incidenti per ora di traffico normale, con la curva recall–falsi incidenti; secondarie sono falsi incidenti per ora, precision a livello di incidente (quota di incidenti veri), falsi allarmi per migliaia di richieste normali (falsi positivi sul solo traffico benigno), precision a livello di allarme (quota di allarmi veri), ritardo medio e falsi allarmi per ora, quest'ultimo secondario perché all'operatore contano gli incidenti, non i singoli allarmi. La tabella affianca al tasso l'intervallo medio tra falsi incidenti (uno ogni N minuti). Zero falsi incidenti non basta se mancano molti episodi: chi non allarma mai ha rumore nullo ma utilità nulla, e la colonna del recall riporta i mancati sul totale. Il punto operativo (la soglia d'allarme) si sceglie su validazione entro budget, il test si usa una sola volta e la significatività si valuta con bootstrap appaiato sugli episodi (ricampionamento con reimmissione degli episodi appaiati).

<!-- TABELLA_ORIZZONTALE: results/tabella_valutazione.md -->

T0 coglie parte degli attacchi di injection e scanning, ma genera molti falsi incidenti sopra il budget D28 e manca la maggior parte degli episodi. A e ibrido rispettano il budget e sul test non producono falsi incidenti, con recall intermedio: coprono injection e autenticazione ma non accesso/IDOR né scanning. Al punto operativo scelto su validazione l'ibrido coincide con A su tutte le difficoltà: facile e media non sono peggiori, ma i criteri di superiorità su difficile e macro falliscono e con essi i criteri globali D28; il bootstrap appaiato dà differenze nulle. La curva mostra che a soglie più permissive l'ibrido guadagna recall sui difficili ma paga falsi incidenti ben oltre il budget: la soglia scelta su validazione, entro budget, è prudente sul test e non viene ricalibrata sul test perché sarebbe data leakage (fuga d'informazione dal test). Nella metrica secondaria D22 A e ibrido restano a zero falsi allarmi, mentre T0 ne produce molti.

<!-- TABELLA: results/tabella_confronto.md -->

La tabella di confronto raccoglie matrice rilevatori per difficoltà, dettaglio per famiglia OWASP, esito sulle challenge e curva al variare del percentile. Sulle challenge A e ibrido coprono accesso, injection e autenticazione con lo stesso risultato, mentre T0 resta poco efficace; restano fuori configurazioni errate e parte dell'accesso, limite comune sul traffico applicativo. La curva conferma il compromesso: a soglie più permissive l'ibrido aumenta il recall sui difficili con falsi incidenti oltre budget, mentre il punto scelto su validazione entro budget porta il test a zero falsi incidenti e a un recall pari ad A. L'interpretazione è che il traffico normale realistico e la persistenza sul rate rendono il guadagno dell'ibrido dipendente dalla soglia e non sostenibile entro il budget al punto operativo scelto.

# Spiegazione degli allarmi

Perché fidarsi di un allarme? Un generatore dedicato produce per ogni allarme istante UTC, IP, richiesta o finestra, feature contribuenti, valori normali di riferimento, soglia e una frase in italiano. È deterministico e non legge i registri: riceve l'allarme e i valori calcolati dai rilevatori. T0 si spiega con lo scostamento della lunghezza da mediana e MAD, A con il parametro e il carattere a maggior contributo, l'ibrido con i tre p-value e il componente dominante fra payload, progressione e tasso deviante; gli esempi mostrano anche i tre allarmi con punteggio più alto.

<!-- TABELLA: results/allarmi_esempi.md -->

Gli esempi comprendono almeno un allarme per ogni tipo d'attacco, due falsi allarmi e la dichiarazione esplicita dei tipi senza allarmi: servono per triage e audit e mostrano l'allarme come decisione ricostruibile, non una scatola nera.

# Limiti

Il laboratorio è unico e sintetico; la copertura si ferma ai log del proxy Nginx (body troncato) e a strumenti ridotti. Le challenge sono solo lato server e le configurazioni errate non vengono rilevate. Il traffico normale è arricchito con ritmi per utente, pause, rumore e percorsi vari, ma resta sintetico, generato da Locust: gli episodi distinti nascono da mutazioni deterministiche delle stesse famiglie, non da attacchi reali. La dipendenza del margine dell'ibrido dalla soglia mostra che un punto scelto sulla validazione può non trasferire il vantaggio atteso al test: la soglia entro budget riduce l'ibrido al solo payload, mentre soglie più permissive accettano troppi falsi incidenti; il raggruppamento in incidenti con `INCIDENT_GAP_SEC` e la metrica secondaria D22 restano misure diverse, e la finestra crea casi limite come sessioni legittime di una pagina o un attaccante che imita un utente interno. Un avversario adattivo che conosca i modelli non è mai provato. I tempi di calcolo dipendono dalla macchina (emulata su arm) e restano esclusi dai confronti tra host; container di consegna e rete interna limitano la riproducibilità fuori dal laboratorio.

# Riproducibilità

L'esperimento si rigenera senza rieseguire traffico e attacchi. Log, manifest delle run, registri e impronte di integrità sono in una release; la rigenerazione scarica i dati, verifica le impronte ed esegue rilevatori, valutazione, tabelle, spiegazioni e compilazione. Seed, durate, soglie e percorsi stanno in configurazione e nei valori predefiniti dei moduli Python; ordinamento deterministico, seed fissi e decimali fissi rendono i risultati confrontabili tra macchine.

# Appendici

Comandi di rigenerazione, parametri di configurazione e dettagli operativi sono nel README del repository.

# Riferimenti

- Kruegel e Vigna, *Anomaly Detection of Web-based Attacks*, 2003.
- Chio e Freeman, *Machine Learning and Security*, O'Reilly, 2018 (cap. 3) e materiale `ch03-lab`.
- Glossario dei termini tecnici e fonti: `docs/DEFINIZIONI.md`.
- Repository del progetto: `docs/PLAN.md`, `config/config.env`, `docs/log_fasi.md`.
