# Attacco e difesa di un'applicazione web

## Domanda di fondo

Un rilevatore di anomalie addestrato solo sul traffico normale riconosce gli attacchi web del gruppo stesso? Quanto è facile eluderlo? Per rispondere si costruisce un negozio vulnerabile dietro un proxy, si genera traffico con utenti virtuali e una campagna di attacco, si addestrano diversi rilevatori sul solo traffico normale e si valutano i risultati su un insieme di test separato.

## Ambiente

Lo stack è definito in `docker-compose.yml` con quattro servizi, tutti su piattaforma `linux/amd64`: `juice-shop` (OWASP Juice Shop), `nginx`, `locust` e `attacker`. La rete Docker è `internal: true`: Juice Shop non espone porte sull'host e solo Nginx è raggiungibile dagli altri servizi. Il negozio è volutamente vulnerabile e non deve mai essere esposto fuori dalla rete del progetto.

Nginx scrive un log di accesso in formato JSON con campi fissi, compreso il body delle richieste POST. La configurazione usa `set_real_ip_from` sulla subnet interna e `real_ip_header X-Forwarded-For`, così nel campo `remote_addr` compare l'IP simulato di ciascun utente virtuale o strumento di attacco. Il formato del log è verificato da `scripts/verifica_log.py` e dai test sul log generato.

Tutti i parametri — immagini e digest, subnet, porte, durate, seed, pesi, soglie e percorsi — stanno in `config.env`, unica sorgente di configurazione. Su macOS arm il progetto gira in emulazione: è un limite noto, non un motivo per cambiare piattaforma.

## Traffico e attacchi

Il traffico normale è generato da Locust con tre profili pesati: Navigatore (sfoglia prodotti e pagine), Acquirente (login, ricerca, carrello, checkout) e utente distratto (errori, ricerche vuote, navigazione avanti e indietro). Ogni utente virtuale invia un IP fisso della propria subnet tramite `X-Forwarded-For`; gli account vengono registrati durante un warmup iniziale, che viene scartato nella costruzione del dataset. Seed distinti separano addestramento, validazione e test.

Le tre run sono gestite da `scripts/01_genera_traffico.sh`, che avvia lo stack, tronca il log, lancia Locust in modalità headless e scrive in `results/run_<run>.json` gli istanti di inizio e fine prevista, profilo, seed e utenti. Addestramento e validazione contengono solo traffico normale; la run di test contiene traffico normale e attacchi simultanei.

La campagna di attacco parte dal container unico `attacker` e procede per fasi: ricognizione con Nikto e ffuf su percorsi comuni, sondaggio su login e ricerca, sfruttamento con sqlmap, IDOR sul carrello, path traversal e XSS riflesso, con pause e ripetizioni. Ogni strumento invia un IP del pool dell'attaccante in `X-Forwarded-For`. Ogni azione è registrata in `registro_attacchi.csv` con inizio, fine, IP, strumento, tipo di attacco, categoria OWASP e bersaglio; il registro serve solo alla valutazione e non entra mai nei modelli.

## Rilevatori

La pipeline di dataset è condivisa da tutti i tentativi: sanificazione del raw, normalizzazione dei timestamp in UTC, tipizzazione sicura, parsing controllato di URI e body, scarto del warmup, deduplica su `request_id` e ordinamento deterministico per `(timestamp_utc, request_id)` prima di costruire le finestre. `ip` e `user_agent` restano metadati non-feature: l'IP è usato solo come chiave di raggruppamento e in valutazione e spiegazione.

Soglie, percentili e scaler si calcolano solo su addestramento o validazione, mai sul test; lo scaler viene adattato sul training e applicato invariato al test. Per il controllo del determinismo i modelli non usano casualità interna, fatta eccezione per Isolation Forest, che usa un seed esplicito e un solo thread di lavoro.

Sono previsti quattro approcci a confronto: il Tentativo 0 usa una soglia sullo scarto assoluto mediano dalla lunghezza della URI; il Tentativo A modella la distribuzione dei caratteri dei parametri secondo Kruegel e Vigna; il Tentativo B usa Isolation Forest su feature per IP in finestre temporali; il Tentativo C segue la sequenza di endpoint delle slide del corso: endpoint interni visitati senza l'ingresso abituale e path mai visti (nessun n-gramma). Il vincitore si sceglie con una regola dichiarata: tra i tentativi entro il budget di falsi allarmi orari vince il recall per episodio più alto, con spareggi su ritardo e spiegabilità. Il Tentativo D resta un'estensione facoltativa in standby.

### Sequenza, progressione del flusso e confronto onesto

La prima versione del Tentativo C segnalava i path mai visti nel training. Quando gli attacchi sono stati resi «living off the land» (con `ATTACK_REALISTIC_MODE` in `config.env`, usando solo endpoint già presenti nel normale), il recall è crollato e sono comparsi falsi allarmi: quel vantaggio dipendeva dalla novità del percorso, non dall'ordine della sequenza. Una variante senza whitelist ha dato gli stessi numeri: il segnale residuo era la presenza o l'assenza dell'endpoint d'ingresso. Il lavoro è quindi passato a una progressione del flusso vera, senza n-grammi.

La prima progressione del flusso ha appreso prerequisiti e rango di prima visita per ogni endpoint, con conteggi assoluti o normalizzati per richieste. Non ha retto: le regressioni colpiscono le sessioni normali lunghe e i conteggi assoluti sono dominati dalla lunghezza della sessione. La variante che sommava la deviazione del volume sembrava vincente, ma il confronto ha mostrato un artefatto: la deviazione era bilaterale, quindi premiava le finestre quasi vuote tipiche degli attacchi lenti, e il recall ufficiale per episodio accetta qualsiasi IP del pool attaccante.

Il modello che ha funzionato, `C-progressione`, segue l'idea delle slide sul flusso normale: dal training si apprendono gli endpoint d'ingresso (il primo path di ogni sessione) e gli endpoint interni (gli altri path del normale); una sessione esce dalla fase d'ingresso quando ha visitato `C_ORDER_MIN_INTERIOR` path interni distinti. Lo score di ogni finestra è il tempo trascorso dall'inizio della sessione finché resta in ingresso, zero quando è uscita; la soglia è il percentile di validazione `TC_VAL_PERCENTILE`, come per gli altri tentativi. Il modello non usa n-grammi né novità dei path, ogni allarme si spiega con due numeri (secondi in ingresso ed endpoint interni distinti) e il costo di calcolo è trascurabile.

Oltre al recall ufficiale per episodio si riporta il `recall_stretto`, che richiede lo stesso IP dell'episodio: il primo accetta qualsiasi IP del pool attaccante e può gonfiare i risultati dei modelli a finestra. La tabella seguente è prodotta da `esperimenti/valuta_strategie.py` sulla campagna con path noti.

<!-- TABELLA: results/esperimenti/progressione_realistico.md -->

### Fusione B+C (quinto tentativo)

Il quinto tentativo combina gli allarmi a finestra di B e C sulla stessa coppia `(IP, finestra)`: la politica AND segnala solo le finestre segnalate da entrambi, la politica OR segnala l'unione senza duplicati. Ogni allarme fuso conserva feature e soglie dei componenti; poiché B è un modello opaco, la fusione non viene dichiarata completamente spiegabile. L'harness confronta AND e OR sia con il C ufficiale sia con `C-progressione`.

L'OR eredita i falsi allarmi di B e non entra nel budget. L'AND con il C ufficiale non regge sulla campagna realistica, dove il C ufficiale ha recall basso. L'AND con `C-progressione` elimina i falsi allarmi di B, ma non supera recall e costo di `C-progressione` da sola: il quinto tentativo resta un confronto utile, non il nuovo vincitore. La tabella seguente è prodotta da `esperimenti/valuta_strategie.py`.

<!-- TABELLA: results/esperimenti/confronto_fusione.md -->

### Challenge OWASP Juice Shop

La campagna esegue anche 24 soluzioni server-side prese dalla guida ufficiale delle challenge di Juice Shop, divise nei gruppi `config`, `access`, `auth` e `injection` e registrate come episodi con la categoria OWASP corrispondente. Sono escluse le challenge che richiedono browser o DOM, blockchain, servizi esterni, interazioni UI o upload non riproducibili via HTTP. Lo script `attacchi/challenges.py` usa solo l'origine interna, non segue redirect, invia `X-Forwarded-For` con l'IP attaccante e legge il timeout da `CHALLENGE_TIMEOUT_SEC`.

Una verifica live contro Juice Shop ha confermato che tutte le 24 challenge rispondono come previsto. Nella run `dev` di 2 minuti con la campagna challenge, il C ufficiale e `C-progressione` riconoscono tutti gli episodi challenge; B non produce allarmi in quella run breve. La tabella seguente riporta il riconoscimento sui soli episodi challenge.

<!-- TABELLA: results/esperimenti/confronto_challenge_dev.md -->

## Valutazione

Le tabelle seguenti sono generate da `src/valutazione.py` a partire dai risultati, mai scritte a mano. La valutazione confronta gli allarmi con ogni episodio del registro, riporta il ritardo di rilevamento e normalizza i falsi allarmi per ora di traffico normale; la granularità del conteggio è indicata in tabella.

<!-- TABELLA: results/tabella_valutazione.md -->

<!-- TABELLA: results/tabella_confronto.md -->

## Spiegazione degli allarmi

Per ogni allarme `src/spiegazione.py` riporta timestamp, IP, richiesta, feature che hanno contribuito, valore osservato confrontato con il percentile del normale e una frase in italiano semplice. Gli esempi includono almeno un allarme per tipo di attacco trovato e due falsi allarmi.

<!-- TABELLA: results/allarmi_esempi.md -->

## Limiti

- Il container di valutazione non genera traffico: i log e gli attacchi si generano fuori, con `docker compose`, e si pubblicano come release.
- Il dataset è sintetico e costruito dal gruppo su un negozio di prova: i risultati valgono per questo ambiente e non per siti reali.
- Il rilevatore vede solo i log di Nginx. Il body delle POST è registrato entro i limiti verificati; eventuali troncamenti per payload grandi vanno dichiarati.
- La copertura degli attacchi dipende dagli strumenti del container `attacker`: Nikto, ffuf, sqlmap e script Python di campagna. ZAP è escluso dal nucleo.
- Su macOS arm la run in emulazione dura più a lungo; i tempi di calcolo non sono confrontabili tra macchine diverse e sono esclusi dal controllo di determinismo.
- La scelta del modello avviene sul test, unico insieme con attacchi: questo limite è dichiarato esplicitamente.
- La risoluzione temporale delle feature aggregate è la finestra scelta in `config.env`: episodi più brevi di una finestra non sono separabili.
- Il container di consegna richiede rete in uscita in build e all'avvio.
- Il modello di progressione assume che una sessione normale avanzi oltre la fase d'ingresso in breve tempo: un visitatore legittimo da una sola pagina potrebbe essere segnalato e un attaccante che visiti due endpoint interni normali prima di attaccare lo supera. È complementare agli altri rilevatori, non li sostituisce.
- Il recall per episodio della regola D22 accetta qualsiasi IP del pool attaccante; il recall stretto (stesso IP dell'episodio) è riportato come diagnostica a parte.
- Lo script delle challenge copre 24 soluzioni server-side su 120 della guida ufficiale; le altre richiedono browser, blockchain, servizi esterni o interazioni UI. La verifica di riconoscimento è una run `dev` breve con 4 episodi challenge: C e `C-progressione` li riconoscono, B non allarma in quel profilo. Una run `prod` completa con le challenge non è stata rieseguita.
- La fusione OR eredita i falsi allarmi di B; l'AND con `C-progressione` riduce i falsi allarmi di B ma costa più di `C-progressione` e ha recall inferiore.

## Riproducibilità

I dataset ufficiali passano da una GitHub release e sono verificati con `dati.sha256` da `scarica_dati.py`, che si ferma se un file manca o un byte è cambiato. `rigenera.sh` gira dentro il container di valutazione e non usa Docker. Per la consegna, `Dockerfile.consegna` clona il repository pubblico al tag di consegna, installa i requisiti e avvia la rigenerazione; i risultati, inclusa la relazione in PDF, sono scritti nella directory montata dall'host. Il comando per il PDF è riportato in appendice.

## Appendici

### Comando per il PDF

```bash
pandoc relazione_compilata.md -o results/relazione.pdf --pdf-engine=xelatex -V lang=it --toc --number-sections
```

## Riferimenti

- OWASP Juice Shop e OWASP Top 10:2025.
- C. Kruegel e G. Vigna, *Anomaly Detection of Web-Based Attacks*, 2003.
- `config.env` e `docs/log_fasi.md` del repository.
