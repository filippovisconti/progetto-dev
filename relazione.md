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
