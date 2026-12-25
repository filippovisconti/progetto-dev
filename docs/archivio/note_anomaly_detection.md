# Rilevamento delle anomalie (Anomaly Detection)

## 1. Overview

This lecture covers anomaly detection for cybersecurity and reliability. An anomaly is an event that deviates from an expected pattern, usually when the target event is rare, unknown, or never seen before. The lecture covers:

- Core terms and when to use supervised learning versus anomaly detection.
- Heuristic intrusion detection, including static and adaptive thresholds, and how an attacker can poison them.
- Design goals for a good detector and the components of time series (trend, season, cycle, noise).
- Feature engineering for host, network, and web-application data.
- A lab exercise with osquery in a Docker container.

Lab setup: Python 3.12, Docker image `chmod84/cyberai-lab:ch03`, six experiment scripts (01 to 06, with 05b), and the CPU-utilization dataset (57 KB) from section 04.

**Source notes:** The uploaded PDF has 21 pages. Printed slide numbers run from 4 to 24, with 1, 2, 3, and 22 absent. Page 1 is the title slide. I found no content gaps, but the numbering gap suggests slides may be missing from the source. The lab scripts and `README.md` are referenced but not included.

## 2. Core Content

### 2.1 Definitions and framing (slides 4 to 7)

**Why anomalies matter (slide 5).**
- *Time favors the attacker.* A breach often goes undetected for tens of days. Once inside, an attacker needs only a few days, sometimes less, to cause damage. Typical damage includes exfiltration, ransomware, adware, and persistence.
- *Deviation.* An anomaly is a deviation from an expectation. The same idea detects early signs of equipment failure (power grid, reliability) and fraud within legitimate transactions.
- *The past is the reference.* An anomaly is defined relative to what was observed before. Anomaly detection therefore depends on time series analysis.

Application areas:
- Network and host security: unexpected processes, unexpected connections, users querying too much.
- System reliability: early fault signals trigger preventive investigation, which costs less than downtime.
- Fraud detection: learn normal transaction patterns and alert on new deviations, even when no similar fraud is labeled.

**Terminology (slide 6).**
- *Outlier detection:* training data contains both normal points and anomalies. The algorithm must stay robust to this contamination while it models "normal." Examples: robust statistics, isolation forest, local outlier factor (LOF).
- *Novelty detection:* training data contains only normal points. Anomalies appear only in the evaluation data. Examples: forecasting, one-class SVM.
- Both are forms of anomaly detection. "Outlier" and "anomaly" are used as synonyms.
- *Regular* means not anomalous. *Normal* means Gaussian in the statistical sense. *Standard* means normal with mean 0 and unit variance. Do not confuse these terms.
- *Time series:* a sequence of observations over successive instants. It can be regular (for example, CPU % per minute) or event-driven and irregular (for example, each command typed in a Bash shell).

**Supervised or anomaly detection? (slide 7).**
- *Supervised learning* fits when you have many examples of both classes and expect future positives to resemble past ones. Example: credit card fraud, which shows large purchases after small ones, unusual locations, and products outside the customer's profile. The classifier learns these patterns from labeled history (chapter 2).
- *Anomaly detection* fits when positives are rare, unknown, or unpredictable. Examples: server breaches through zero-day exploits or newly disclosed vulnerabilities. The intrusion method cannot be profiled in advance, and the few available examples make class imbalance severe. Learn what regular data looks like and alert on deviations.
- *Practical continuum:*
  - Known attacks, well labeled: supervised classifier.
  - Few labels, stable patterns: supervised with rebalancing (chapter 2).
  - Rare, changing patterns: anomaly detection plus labels from analysts.
  - Never-seen attacks (zero-day): novelty detection.
- Real systems combine both. A supervised model handles known attacks. An anomaly detector handles the rest. Analysts turn yesterday's anomalies into tomorrow's labels.

### 2.2 Heuristic intrusion detection (slides 8 to 12)

**Scenario (slide 9).** Employees (analysts, receptionists) query a customer database. Every query is logged as (user, timestamp). A per-user log tracks query times over the last hour. Rule: more than 10 queries in the last hour triggers an alarm. An analyst then verifies it.

The simulation covers 48 hours and 20 simulated users:
- 7 receptionists: u0, u3, u6, u9, u12, u15, u18. Rate rises from 3 to 9 queries per hour.
- 7 operators: u1, u4, u7, u10, u13, u16, u19. Rate rises from 4 to 10.
- 6 analysts: u2, u5, u8, u11, u14, u17. Rate rises from 5 to 11.
- The rate of all users increases by 1 at hours 8, 16, 24, 32, 40, and 48.
- At hour 30, account u7 (an operator) is stolen and makes 400 queries instead of 7.

**Static threshold (slide 10).** Count each user's queries over the last hour. From the 11th query onward, flag an anomaly. The rule is easy to implement and easy to explain.
- Result: u7 produces 400 queries and triggers an alarm.
- Problem: 11 queries exceed the threshold of 10, which gives 6 false alarms.
- Open questions: how to set the threshold (why 10?), whether analysts need a different threshold than receptionists, whether everyone legitimately queries more at certain times, how often to update the threshold, and whether an attacker can stay under it by spreading queries across many accounts.
- Answer to these questions: let the data define the solution. Machine learning avoids answering each question by hand.

**Adaptive threshold (slide 11).** Rule: every hour, threshold = 5 × mean of the last 24 hours.
- Example values: last 24-hour mean is 8.1, and the last-hour value is 9.95.
- The first 24 hours have a mean of 2.0, so the initial threshold is 10 (fixed).
- Example: 8.1 × 5 → 40.
- Use roles: analysts query more than receptionists, so use per-role thresholds.
- Use robust statistics: the mean is easy to manipulate. The median or interquartile range (IQR) resists outliers and tampering.
- Why this is already machine learning (ML): the learned threshold is a model parameter estimated from a dataset of regular events. The hourly update is continuous training that tracks changing user behavior. Only the arbitrary multiplier 5 reveals the heuristic origin.
- Why it does not scale: one feature with one threshold works for a toy. Real systems need thresholds per feature, role, and time of day, and anomalies from combinations of conditions. The number of rules explodes.
- A binary decision is the wrong answer. A user with 11 queries and a user with 99 queries are both "anomalous," but the second deserves much higher risk. A probabilistic approach gives the likelihood that an event is anomalous. Data-driven methods provide this.

**Poisoning the mean (slide 12).** The window at hour 48 covers hours 25 to 48. Compare the mean and median of the 20 users' queries per hour.
- *Mean:* at hour 30, the mean is 26.6 instead of 6.95. Calculation: (7×6 + 6×7 + 400 + 6×8) / 20 = 532 / 20.
  - Hour 30 weighs 1/24 in the 24-hour mean, so the mean rises by about 0.8, from 8.1 to 8.9.
  - Threshold: 8.9 × 5 → 44, compared with 8.1 × 5 → 40. That is an increase of 4.
  - The threshold stays raised while hour 30 remains in the window: 33 instead of 29 at hour 30, and 44 instead of 40 at hour 48.
  - Result: a patient attacker can raise the threshold, which is a form of data poisoning.
- *Median:* u7 is one value among 20 and does not shift the median. The median is 7 at hour 30 and 8 over the 24-hour window. The threshold is 30 at hour 30 and 40 at hour 48, with or without u7.
- Result: u7 is still caught immediately, because its 400 queries exceed the threshold of 28 at hour 30. But the mean-based threshold is corrupted for 24 hours. The median-based threshold is not.

**Lab setup (slide 13).**
- Commands: create an empty folder (mounted to `/work`), pull the Docker image once, and run the container with the folder mounted. Inside the container, run `01_ids_heuristics.py`. This script simulates queries and uses no data.
- For sections 04 and 05, run `prepare_dataset.py --download` once to fetch the CPU series (57 KB).
- Without Docker: create a virtual environment (as in chapter 1), then run `pip install -r requirements.txt`.
- Data: the CPU-utilization series are per-host percentages per minute. Series A (420 minutes of training plus 60 of test) is regular. Series B (600 plus 60) drops to about 0.05% at 04:53. That drop is the anomaly that experiments 02, 03, and 05 must find.
- Experiments: `01_ids_heuristics.py`, `02_statistical_metrics.py`, `03_arima_forecasting.py`, `04_outlier_detectors.py`, `05_nn_forecast_anomaly.py` (plus 05b), and `06_osquery_host.py`.
- Libraries: Python 3.12, statsmodels (autoregressive models), scikit-learn, Keras 3 with TensorFlow 2.21 (for 05b), and osquery 5.24 (for 06). Everything runs in the container. Seeds are fixed, so slide numbers are reproducible. Details are in `README.md`.

### 2.3 Design goals and time series structure (slides 14 to 17)

**Six goals of an optimal detector (slide 15).**
1. *Few false positives and false negatives.* Each false alarm wastes analyst time. Too many false alarms get ignored ("a white rabbit in a snowstorm").
2. *Easy to configure, tune, and maintain.* Beyond a handful of parameters, users fall back on defaults or random values. Changing a parameter should visibly change the quantity, quality, and nature of alarms.
3. *Adapts to changing trends.* Seasonality (daytime traffic, weekday and weekend patterns, sales seasons, tax deadlines) and organic drift (viral promotions) must not produce false alarms.
4. *Works on datasets of different nature.* Few security datasets are Gaussian. Use density estimation with other kernels (exponential, tophat, cosine, Epanechnikov), with no assumption about the data.
5. *Efficient and real-time.* Operators want alarms within minutes of the signal. Detectors must work in streaming mode with minimal latency, which excludes slow or heavy techniques.
6. *Explainable alarms.* A static rule, rerun, explains itself. An adaptive model without an explicit boundary often cannot say which property triggered the alarm. Explainability speeds investigations under pressure.

**Time series components (slide 16).** Synthetic data, one point per hour. The five curves share the same vertical scale.
- *Trend:* the long-term direction, after removing oscillations. Often nonlinear, captured by a low-degree polynomial.
- *Season:* a periodic repetition tied to the nature of the data. Examples: day and night, summer and winter, weekdays and weekends, moon phases.
- *Cycle:* recurring similarities with variable period, like market cycles. A cycle is not simply a longer season.
- *Noise:* measurement errors, sampling frequency, and external factors. Noise creates a jagged series that hides the peaks you want to find.
- *Consequence:* naive linear regression fails on seasonal, noisy series. A detector without a seasonality mechanism raises a false alarm each time a pattern repeats legitimately. Always visualize the series first. Where seasonality is strong, use seasonal models such as seasonal Holt-Winters (section 04).

**Season or cycle? (slide 17).**
- *Season:* fixed period tied to the calendar (day, week, year). The next peak is known in advance. Similar amplitude from period to period. Duration from one day (day/night) to one year (summer/winter). Examples: morning logins, Sunday backups, end-of-month peaks. Handling: compare with the same moment in the previous period.
- *Cycle:* variable period. The calendar is irrelevant. You know it will happen but not when. Amplitude changes from wave to wave. Usually longer in duration, but duration does not define it. Examples: waves of scans, phishing campaigns, market cycles. Handling: a moving baseline that follows slow waves.
- *Test:* can you say in advance when the next peak will arrive? Yes means season. No means cycle. The only difference is the fixed period dictated by the calendar. Duration does not decide: a season can last a year, and a cycle can last a few days.

### 2.4 Feature engineering for three domains (slides 18 to 24)

**Goal (slide 18).** Distill complex event streams into a compact time series without losing important information. Sometimes the series already exists, such as the CPU of a process, minute by minute. Usually you must build it: collect raw events (logs, processes, connections) and count something per interval, for example failed logins per hour.

**Host intrusions (slides 18 and 19).**
- Indicators of compromise (IoC) to collect:
  - Running processes.
  - Active or new user accounts.
  - Loaded kernel modules.
  - DNS lookups.
  - Network connections.
  - System scheduler changes.
  - Daemon, background, or persistent processes.
  - Startup operations and launchd entries (Mac).
  - System registry database and `.plist` files (Mac).
  - Temporary file folders.
  - Browser extensions.
  The list is not complete, but it covers where intrusions most often leave traces.
- osquery treats the operating system as a SQL database. `osqueryi` runs ad hoc queries. `osqueryd` runs scheduled queries.
  - `SELECT * FROM users;`
  - `SELECT pid, name, resident_size FROM processes ORDER BY resident_size DESC LIMIT 5;` (the five most memory-hungry processes)
  - `SELECT * FROM processes WHERE on_disk = 0;` (binary removed from disk)
- From query to time series: malware often deletes its own executable after launch. The query `on_disk = 0`, repeated every 30 minutes, returns the following log rows:
  - 2017-06-04T18:24:17+00:00 []
  - 2017-06-04T18:54:17+00:00 []
  - 2017-06-04T19:24:17+00:00 ["/tmp/YBBHNCA8J0"]
  - 2017-06-04T19:54:17+00:00 []
  Counting processes per row gives the series 0, 0, 1, 0. The third sample is the anomaly.

**osquery in practice (slide 20).**
- *Snapshot or differential:* `osqueryd` runs each scheduled query at fixed intervals (for example, `on_disk = 0` every 30 minutes) and writes results to the log. Snapshot logs write the full result. Differential logs write only rows that appeared or disappeared since the last run. Differential logs are more compact but harder to analyze. The time series comes from the log.
- *Query packs:* sets of queries grouped by domain and enabled in the configuration.
  - `incidentresponse`: firewall, crontab, iptables, listening ports, open files and sockets, shell history.
  - `osx-attacks`: plist files, processes, and known malware apps for macOS.
- *Limits for security:*
  - Not designed for untrusted environments. Its operations and logs are not obfuscated. Malware with the same privileges can interfere with collection, logs, or the database to hide traces.
  - No built-in orchestration. Easy on one host, hard on a fleet. Integrate with Chef, Puppet, Ansible, or SaltStack, or use Fleet (formerly Kolide Fleet) or doorman for distributed command and control.
- *Mitigations:* send events to a central server immediately (as Wazuh does), record events in the kernel instead of sampling them (auditd), run the agent as root, and treat the agent's silence as an alarm.
- *Alternatives:*
  - `/proc` and similar interfaces: use what Unix systems expose natively. Lightweight and often sufficient.
  - Linux Auditing System (auditd): much more mature. Forensics experts and operations veterans have relied on it for decades.
  - EDR (endpoint detection and response) agents: the same goal, with continuous host introspection.

**Lab exercise: osquery in the container (slide 21).** Run as user `lab` without root.
1. Copy `/usr/bin/sleep` to `/tmp/YBBHNCA8J0`. Run it in the background with argument 600. This is the "malware," with pid 9.
2. Query: `SELECT pid, name, path, on_disk FROM processes WHERE name = 'YBBHNCA8J0';` Result: on_disk = 1.
3. Delete `/tmp/YBBHNCA8J0`. Run the query `WHERE on_disk = 0`. Result: pid 9, on_disk = 0.
4. Check `ls -l /proc/9/exe`. Result: the link points to `/tmp/YBBHNCA8J0 (deleted)`. The process still runs.
5. Stop the process with `kill %1`.

Key points:
- osqueryi is the SQL shell. It has 164 tables on Linux (`.tables`). Show columns with `.schema`.
- The kernel keeps the file while the process lives. After `rm`, on_disk changes from 1 to 0, and `/proc/9/exe` shows `(deleted)`.
- Docker gives the container its own PID namespace. `processes` lists only the container's own processes, a handful. A container-based agent cannot see host activity.

**Four discussion questions (slide 23).**
1. Sampling interval: with one query every 30 minutes, what remains in the series of a malware that lives 5 minutes? What does a 10-second interval cost? Does the query result need a static threshold or forecasting?
2. False positives: software updates replace executables of active services, so `on_disk = 0` also appears there. How do you distinguish these from malware? Consider path, package, hash, parent process.
3. Agent location: inside the container, `processes` lists only the container's processes. What escapes an agent inside it? The osqueryd process and its log belong to the container, and so does the "malware." Can the malware affect osqueryd?
4. Other signals: test `listening_ports`, `process_open_sockets`, `crontab`, `suid_bin`, and `kernel_modules`. Which describe the container, which describe the host kernel, and which stay empty, and why?

**Answers (slide 24).**
1. Sampling interval:
   - At 30-minute intervals, a malware that lives 5 minutes appears in one sample out of six (5/30). Usually the series stays at 0.
   - At 10-second intervals, the malware appears in about 30 consecutive samples, but the executions are 180 times as many. This means more CPU on each host and more log rows.
   - On the query result, forecasting is not needed. On a healthy host the value is always 0, so the static threshold "more than 0" is enough.
2. False positives:
   - An update leaves traces that malware does not. Check the path (`/usr/sbin`, writable only by root, versus `/tmp` or `/dev/shm`), the package that owns the file (`dpkg -S`) and its recent update, the executable hash (still readable from `/proc/PID/exe`), and the parent process (systemd, not a shell).
   - After restarting the service, on_disk returns to 1.
3. Agent location:
   - From the container, osquery cannot see the host's processes, connections, or files, or those of other containers. A malware outside the container escapes it. To monitor the host, run the agent on the host.
   - The "malware," with the same user, can stop osqueryd and delete or falsify logs and databases. Run the agent as root and ship logs off the host immediately.
4. Other signals: the container has its own processes, network, and file system (namespaces), but the kernel is the host's.
   - `listening_ports`: almost empty. Only osqueryi's local socket (`~/.osquery/shell.em`). No service listens.
   - `process_open_sockets`: almost empty. Only sockets of the container's processes, which means osqueryi itself.
   - `crontab`: from the container. It shows two lines from `/etc/cron.d/e2scrub_all` (package e2fsprogs), but cron is not running, so nothing executes them.
   - `suid_bin`: from the container. It lists setuid programs in the image (su, passwd, mount), not those of the host.
   - `kernel_modules`: from the host kernel, which is shared. With Docker Desktop, it reflects the Docker virtual machine.
 -
### Coverage and gaps

- The file contains 22 pages. Their footer numbers are 25, 26, 28, 30, 31, 32, 33, 34, 35, 36, 37, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, and 50.
- Slides 27, 29, 38, and 49 are not in the file. Their content is unknown, so this summary is not complete.
- Slide 19 refers to "section 02" ("an attacker moves the mean, not the median"). That section is not in the file.
- Slide 6 marks some OWASP categories in teal as attacks often seen in access logs. Text extraction does not show which categories are teal, so the marking is not recorded here.
- Slides 13 and 15 show shortened script output. The error lines were removed on the slides. The script source is not in the file.
- Slide 14 says the 600-minute training series for series B gives 500 windows. A window of 100 minutes with a step of 1 gives 501 windows. The slide's figure is kept as written. The cause of the difference is not stated.
- Slides 7 and 17 are section dividers. They contain only decorative graphics and short summaries.

## 2. Core Content

### 2.1 Host auditing with auditd (slide 25)

auditd is the Linux audit daemon. The Linux audit system compares each system call with the loaded rules. Rules sit in `/etc/audit/rules.d/`, one per line. When a rule matches, auditd writes the event to `/var/log/audit/audit.log`. The log has no sampling, so even a process that runs for one second is recorded. auditd runs on the host kernel and does not run inside the course container.

Rule 1 finds who modifies the account file:

```
-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa -k identita
```

- `-a always,exit`: checks the rule when a system call exits. Logs the event on every match.
- `-F arch=b64`: applies only to 64-bit system calls.
- `-F path=/etc/passwd`: the account file.
- `-F perm=wa`: triggers on write or attribute change.
- `-k identita`: a label. Search with `ausearch -k identita`.

Rule 2 finds who starts a program:

```
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k exec
```

- `-S execve`: the system call that starts a program.
- `-F auid>=1000`: only human users. The audit user ID (auid) is the user who logged in. `sudo` does not change it.
- `-F auid!=unset`: excludes processes with no login, such as services.
- `-k exec`: a label. Search with `ausearch -k exec`.

Example log lines:

- `alice, acting as root, successfully opened-file /etc/passwd using /usr/sbin/useradd` (rule 1)
- `alice successfully executed /tmp/YBBHNCA8J0` (rule 2, a process that lived one second)
- `alice, acting as root, successfully executed /usr/sbin/useradd` (rule 2, run with sudo; the auid stays `alice`)

Cost: every started program creates an event, and rules run on every system call. Keep rules narrow to control CPU and log volume.

### 2.2 Wazuh: a full monitoring platform (slide 26)

A SIEM (security information and event management) system collects logs and events from all systems, stores them, and correlates them to raise alerts. An XDR (extended detection and response) system detects threats on hosts, containers, and cloud services, and responds. An example response is blocking an IP address. Wazuh 4.14 is open source and does both.

Wazuh has four components:

| Component | Role |
|---|---|
| Wazuh agent | One per host (Linux, Windows, macOS). Sends events to the server. |
| Wazuh server | Decoders and rules turn events into alerts. |
| Wazuh indexer | Stores and indexes data. Fork of OpenSearch. |
| Wazuh dashboard | Web interface for analysts. Fork of OpenSearch Dashboards. |

The server can send active responses back to the agent.

The agent collects:

- System and application logs, including auditd logs and output from scheduled commands.
- FIM (file integrity monitoring): files created, deleted, or changed in watched folders.
- Inventory: operating system, packages, processes, and open ports. The server compares this with known vulnerabilities.
- Malware and rootkits. Detection also works without signatures, using anomaly checks.
- Container and cloud data: Docker container events and logs from AWS, Azure, and Google Cloud.
- osquery results. osquery is installed separately. The agent manages it and forwards its results. The server can raise alerts from them.

### 2.3 Network intrusion detection (slides 28 and 30)

**Stateful packet inspection (SPI)** reads only metadata: headers and trailers at OSI layers 3 and 4. It never reads the payload. It tracks connection state. For each packet, it asks whether the packet is part of a handshake, part of an existing connection, or unrelated. Because it sees IP addresses and ports, it enforces access control (the classic firewall). It detects layer 3 and 4 attacks: IP spoofing, ARP cache poisoning, SYN flooding, and DoS. It cannot see anything at the application layer.

**Deep packet inspection (DPI)** reads the data inside packets and finds application-layer signals for spam, malware, intrusions, and subtle anomalies. Real-time DPI on streams is hard. The system must decrypt, parse, and analyze traffic at line speed.

- Bro (now Zeek) extracts signals from live traffic with an event engine. A policy engine reacts to them.
- Example: profile the body of POST requests to a web endpoint. Compare against a baseline to detect a `'` character (SQL injection).

**Snort** is the de facto open source IDS (intrusion detection system). It captures packets, analyzes traffic in real time on IP networks, and fires rules on conditions. It also compares traffic with a baseline profile. It has a large community and many add-ons.

**Pivoting (island hopping):** an attacker uses a public, vulnerable component with internal access as a stepping stone to another component, such as a protected database. A proxy on the compromised host can open a tunnel to the outside. DPI on internal traffic can detect this.

**TLS (man in the middle):** DPI on encrypted traffic must terminate TLS. The traffic is then no longer secure end to end. A poor re-encryption is itself a risk. Design interception with care.

**Current network datasets.** The slide compares four datasets, all with the same 43 NetFlow-style features:

| Dataset | Year, source | Traffic | Flows | Attack share and types | Features | Flow tool |
|---|---|---|---|---|---|---|
| UNSW-NB15 | 2015, ACCS | Normal and synthetic attacks (IXIA PerfectStorm); 100 GB of captures | 2.5 M | 12.7%; 9 categories: fuzzers, exploits, DoS, worms, reconnaissance, backdoors | 49 | Argus, Zeek |
| BoT-IoT | 2018, ACCS | Simulated IoT network with normal and botnet traffic; 69 GB | 3.7 M (5% extract) | 99.99%; DDoS, DoS, reconnaissance, data theft | 42 | Argus |
| ToN-IoT | 2020, ACCS | Large realistic network with IoT; also OS telemetry and logs | 22.3 M | 96.4%; scanning, DDoS, passwords, XSS, injection, ransomware, backdoors | 44 | Zeek |
| CSE-CIC-IDS2018 | 2018, CSE and CIC | Five departments and a server room; simulated users; external attacks | 16.2 M | 16.9%; brute force, botnets, DoS and DDoS, infiltration, web attacks | 75 | CICFlowMeter |

Abbreviations: ACCS is the Australian Centre for Cyber Security. CSE is the Communications Security Establishment (Canada). CIC is the Canadian Institute for Cybersecurity.

Findings:

- Only three features are shared by all four datasets: flow duration, packet count, and byte count. Some features are hand-made statistics, such as bytes in the last 100 seconds. A model trained on one dataset cannot be tested on another.
- BoT-IoT and ToN-IoT are almost all attacks. BoT-IoT has 477 normal flows among 3.7 M. Real networks are the opposite, with attacks as a tiny share. UNSW-NB15 and CSE-CIC-IDS2018 are mostly normal traffic.

**Proposal:** use the same 43 NetFlow features (NetFlow is the flow export format used by routers), extracted from the same captures. The authors built four new datasets and their union, NF-UQ-NIDS-v2, with 76 M flows. An Extra Trees classifier (a random forest relative) scored F1 between 0.97 and 1.00 on each dataset. Training and testing used the same dataset, so these scores do not show transfer. Shared features allow testing across networks.

### 2.4 Web intrusion detection from access logs (slides 31 and 32)

Example access log line:

```
123.123.123.123 - jsmith [17/Dec/2016:18:55:05 +0800] "GET /index.html HTTP/1.0" 200 2046
  "http://referer.com/" "Mozilla/5.0 (Macintosh; ...) ... Safari/536.27.14"
```

Fields: client IP, identity, user, date and time, request, status code, bytes, referrer, user agent.

Features to extract:

- **Access statistics per IP:** high frequency, periodicity, or volume from one IP or subnet is suspicious. This is the simplest count series.
- **Abnormal URL strings:** self-references (`/./`) or backward references (`/../`) indicate path traversal. Decoded entities, escape sequences, and a trailing null byte can evade naive rule engines.
- **Unusual referrers:** a page reached with an unexpected referrer often means unwanted access to an endpoint.
- **Endpoint sequence:** the normal flow is `POST /login`, then `GET /a`, `/b`, `/c`. Repeated GETs of `/b` and `/c` without `/login` or `/a` suggest bots, fuzzing, or reconnaissance.
- **User agent patterns:** frequency analysis. Flag strings never seen before, and very old clients such as "Mosaic/0.9" (1993), which are almost certainly forged.
- **POST bodies, if logged:** not logged by default. Apache uses mod_dumpio, Nginx uses `$request_body`, and IIS uses Advanced Logging. Needed to detect attacks in input data.

In 2008, Meyer (SANS) showed that web logs alone detected most attacks in the OWASP Top Ten of that time: XSS, injection, CSRF (cross-site request forgery), and insecure direct object references. No DPI was needed.

**OWASP Top 10:2025** (OWASP is the Open Worldwide Application Security Project). It lists the ten most critical web application risks. This is the eighth edition. The first was in 2003.

- A01 Broken Access Control: reaching other users' data or functions, for example by changing an ID in the URL.
- A02 Security Misconfiguration: default settings, debug pages, or unneeded services left exposed.
- A03 Software Supply Chain Failures: vulnerable or tampered libraries, compromised builds or updates.
- A04 Cryptographic Failures: sensitive data unencrypted, or encrypted with weak algorithms or keys.
- A05 Injection: untrusted input run as a command (SQL injection, XSS, system commands).
- A06 Insecure Design: flaws in the design, before any code is written.
- A07 Authentication Failures: weak passwords, stolen credentials tried at scale, poorly managed sessions.
- A08 Software or Data Integrity Failures: code or data accepted without integrity checks (unsigned updates).
- A09 Security Logging and Alerting Failures: attacks that leave no logs and raise no alerts.
- A10 Mishandling of Exceptional Conditions: errors and exceptions handled badly, revealing details.

Attacks that travel in the HTTP request (URL, parameters, status codes) appear in access logs. The previous slide's features often catch them. Other risks are software or process defects. They show in logs only when someone exploits them.

### 2.5 Five families of data-driven methods (slides 33 to 35)

Each family answers one question:

| # | Family | Question | Examples | Use when |
|---|---|---|---|---|
| 1 | Forecasting | Is the current value what the past predicted? | Statistical models, neural networks | One time series, one measure at a time |
| 2 | Statistical metrics | Is this value far from the usual center? | Mean and standard deviation, median, Grubbs test | One measure; simple and explainable |
| 3 | Goodness of fit | Does the data have the expected shape? | Chi-square test and similar; elliptic envelope | Few dimensions; known distribution |
| 4 | Unsupervised ML | Is the point outside the regular data region? Can it be isolated with few cuts? | One-class SVM, isolation forest | Complex shapes; many dimensions |
| 5 | Density | Is the data around the point as dense as around its neighbors? | k-nearest neighbors (k-NN), local outlier factor (LOF) | Many dimensions; dirty data |

**Clean or dirty training data decides the method.**

- Clean data (only regular values): use **novelty detection**. The model learns where regular data lies. Anomalies appear later, in new data.
- Dirty data (anomalies already in training): use **outlier detection**. A method that is fooled will widen the regular region to include the anomalies. The method must resist contamination.

Robustness of each family to dirty data:

| Family | Robust to dirty data? | Reason |
|---|---|---|
| Forecasting | No | Learns anomalies as regular |
| Statistical metrics (median) | Yes | The median does not move |
| Goodness of fit | Partly | Needs a robust estimate of shape |
| One-class SVM | No | The boundary deforms |
| Isolation forest | Yes | Anomalies stay easy to isolate |
| Density (LOF) | Yes | Training anomalies also sit in sparse areas |

Cleaning data is hard and sometimes impossible. When in doubt, treat the data as dirty. No algorithm works for everything: test, measure, and iterate.

### 2.6 Forecasting (slides 36 to 43)

**Principle:** predict the present and flag the gap. Use a time series with a rhythm, such as CPU load in percent per minute.

1. **Learn from the past.** The model studies history and learns to predict the next value. The labels are free: for each minute, the label is the value of the following minute.
2. **Predict with a band.** For the next minutes, the model gives an expected value and a band. The band shows where values should fall if behavior is regular.
3. **Compare.** If the observed value leaves the band, it is a deviation the past does not explain. Raise an alert.

An analogy: after several dry weeks, the forecast says dry. Rain is a deviation.

**ARIMA** (autoregressive integrated moving average) combines three ideas:

- **AR, autoregressive, order p (memory of values):** the next value is a weighted average of the last p values. The weights are learned from data. Example: p = 3.
- **I, integrated, order d (differences):** if a series keeps rising, model its change at each step. Taking differences makes prediction easier. d = 1 gives velocity, and d = 2 gives acceleration. d is the number of times to difference. The model builder chooses it.
- **MA, moving average, order q (memory of errors):** correct the forecast using recent errors. If the last forecast was too low, raise the next one slightly. q is the number of past errors to use.

**Streaming use:** retrain every 30 minutes on the last 24 hours. Each model predicts the next 60 minutes, but only the first 30 are used, because a new model arrives then. Check incoming values every 3 minutes. An alarm should not wait for the end of the hour.

Four parameters need tuning: how often to retrain, how much history to use, how far ahead to forecast, and how often to check. Choose them by looking at the data and at cost.

**ARIMA lab** (`03_arima_forecasting.py`). For each series, the script trains ARIMA with p = 11, d = 0, q = 0 on the training minutes. It predicts the 60 test minutes with a 95% band. A 95% band is the interval where, on average, 95 of 100 regular values fall. The script counts observed values outside the band.

Results:

- Series A: training 420 minutes (18:42 to 01:41), test 60 minutes. 0 of 60 points outside the band. No alert. The forecast follows the series, and all test points stay in the band.
- Series B: training 600 minutes (18:42 to 04:41), test 60 minutes. 27 of 60 points outside the band. Anomaly alert. First breach at 04:53: observed 0.04, expected 1.59. CPU drops to near zero, and the peak at 05:14 also breaches the band, upward.

**Neural network windows.** A time series is cut into sliding windows. Each window gives an input and a label. The example series has 7 values and windows of 3 values. That gives 5 samples. Each sample uses 2 inputs and 1 label:

- (0.51; 0.29) gives 0.14
- (0.29; 0.14) gives 1.00
- (0.14; 1.00) gives 0.00
- (1.00; 0.00) gives 0.13
- (0.00; 0.13) gives 0.56

Lab setup: windows of 100 minutes, with 99 inputs and the 100th value as the label. Series B gives 500 training windows (see Section 1 for the count question). The training data has no attack labels.

**LSTM** (long short-term memory) is a recurrent neural network. It is built to remember patterns along a sequence. The slides treat it as a black box that learns "given this past, the next value." Detection then works as with ARIMA. Compare the predicted and observed values. If the deviation exceeds a threshold, raise an alarm.

**LSTM lab** (`05b_lstm_keras3.py`, Keras 3.15.1, TensorFlow 2.21.0). Trained for 3 epochs on series B:

- Loss: 0.444 at the start, 0.178 at the end. Validation loss: 0.294.
- Mean squared deviation, normalized values: 0.240 on regular minutes and 4.293 on anomalous minutes. That is 18 times higher.
- Peak: 37.3 at 05:14. This is off scale on the chart.
- Alert rule: deviation greater than the regular-minute mean plus 3 standard deviations, which gives a threshold of 1.464.
- Result: 21 alerts. 19 are inside the anomaly. 2 are false alarms, at 04:24 and 04:25, on a regular peak.

Observed behavior: the forecast tracks the CPU with a lag of a few minutes. The deviation exceeds the threshold when the CPU falls almost to zero (04:53 to 05:00) and when it recovers (05:12 to 05:24). During the other anomalous minutes, the forecast had already adjusted. Result: 19 minutes flagged out of 48 anomalous minutes.

**When forecasting works and when it does not.**

Works when:
- The series has a regular rhythm (seasonality) and a visible trend.
- The results are easy to explain: this was expected, this happened.
- LSTMs learn complex rhythms without manual description.
- Training data is clean, so anomalies come later (novelty detection).

Does not work when:
- The training data has anomalies. The model learns them as regular, so outlier detection is needed instead.
- The series is erratic, has no trend, or has highly variable amplitude.
- There is one numeric measure at a time. More features or categories require another family.
- Cost: the model must be retrained often, and LSTMs are slow to train.

### 2.7 Statistical metrics and goodness of fit (slides 45 to 50)

**The sigma band.** A value is anomalous if it is far from the center of usual values. The center is the mean. Distance is measured in σ (sigma), the standard deviation: how far values usually lie from the mean.

- Rule: anomalous if more than 2σ from the mean. Use more than 3σ to reduce alarms.
- Example: values 1 to 6 have mean 3.5 and σ = 1.7. The ±2σ band runs from 0.1 to 6.9. A new value of 9 is 3.2σ from the mean, outside the band, so it is an anomaly.
- Over time: a moving mean and a moving band (mean ± 2σ) follow the series.
- Limit: the method needs clean reference values. An anomaly in the data shifts the mean and inflates σ. The band then widens exactly when it should not.

**Contamination example.** Replace the 6 with 600, giving values 1, 2, 3, 4, 5, 600.

- Mean rises to 102.5. σ rises from 1.7 to 222.5.
- The ±2σ band runs from −342.5 to 547.5. The ±3σ band runs from −565 to 770.
- The 600 is 2.24σ from the mean. It lies inside the 3σ band (missed), and only just outside the 2σ band.
- The anomaly distorts the statistics that should detect it. An attacker can exploit this by moving the mean slowly.

**Median and MAD.** The fix is a center and a distance that outliers do not move.

- Median: the middle value. Example: 3.5 for values 1 to 6.
- MAD (median absolute deviation): the median of the distances from the median. It does for the median what σ does for the mean.
- Example with 600: the median stays 3.5 and the MAD stays 1.5. The 600 lies 398 MAD from the median. The MAD for values 1 to 6 uses distances 0.5, 0.5, 1.5, 1.5, 2.5, 2.5. Its middle value is 1.5.
- Robust: barely affected by odd values or by values inserted on purpose.
- Lab rule: anomalous if more than about 5 MAD from the median.

**Grubbs test.** It removes the most extreme value and repeats. Example data: login failures per hour over ten hours: 4, 5, 3, 6, 4, 5, 4, 30, 5, 18.

- Round 1 (10 values): 30 lies 2.47σ from the mean. The threshold is 2.29σ. 30 is an outlier, so remove it.
- Round 2 (9 values): 18 lies 2.62σ from the mean. The threshold is 2.22σ. 18 is an outlier, so remove it.
- Round 3 (8 values): 3 lies 1.62σ from the mean. The threshold is 2.13σ. 3 is inside the range, so stop.

The cycle: (1) take the value farthest from the mean; (2) decide whether it is too far, assuming a normal distribution (the threshold depends on the number of values); (3) if yes, it is an outlier. Remove it and repeat. If no, stop.

Uses:
- Cleaning: remove outliers from the reference data before computing the mean and σ, so they do not inflate the band.
- Detection: in a batch, the removed values are the anomalies, here 30 and 18.

Limits:
- Assumes a normal distribution. On the lab CPU data, it finds nothing.
- One outlier per round. Slow, and not suited to streams.
- Similar outliers mask each other. In the example, 30 and 29 would both pass.

**Simple statistics: when enough.** The slide scores the method against six objectives:

| # | Objective | Score |
|---|---|---|
| 1 | Few false positives and negatives | Partly. Learns little, and often underperforms the more powerful methods later in the lesson. |
| 2 | Easy to configure, run, and maintain | Yes. Few parameters, easy to understand. |
| 3 | Adapts to changing trends | Yes, with a moving reference (mean or median of recent hours). |
| 4 | Works on datasets of different natures | Partly. σ and Grubbs assume a normal distribution. |
| 5 | Efficient and real-time | Yes. Simple calculations, very fast. |
| 6 | Explainable alerts | Yes. Reproducible and easy to explain. |

Practical rule: (1) start with simple statistics: mean, median, and MAD; (2) measure on real data against the six objectives; (3) move to a more complex method only if the numbers require it.

Synthesis: this is not machine learning in the strict sense. It meets almost all objectives: four yes and two partly. The cost of simplicity is limited learning capacity.


### 2.1 Distribution fit (slides 51-52)

**Idea.** If regular data has a known shape, compare the observed shape with the expected shape. Where they differ, there are anomalies.

**Worked examples on slide 51:**
- **API calls per day.** Calls are counted per interval of 50 calls, from about 600 to 1,800. The observed data follows the expected normal distribution. About 25 days do not fit: they are anomalies that the normal distribution does not explain.
- **Visits after a promotion.** Daily visits are plotted for days 1 to 30 after a promotion. The observed curve shows a drop, then a rebound that the drop does not explain.

**Limit.** These tests work mainly on one-dimensional data. Real data rarely has a simple shape, so practical use is limited.

**Three goodness-of-fit tests (slide 52):**

| Test | Compares | Use when | Output |
|---|---|---|---|
| χ² (chi-square) | Observed vs. expected counts per interval | Categorical data, or values already counted or grouped in intervals (events per hour, per port, visits per day) | Difference across bins. Example: over 1,250, 33 days observed vs. 7 expected |
| Kolmogorov–Smirnov | Two cumulative curves (share of days below each value) | Continuous values, no intervals | Largest vertical distance between the curves. Example: 0.08 |
| Cramér–von Mises | Same cumulative curves | Same as K-S, but more sensitive when the difference is spread across many small deviations | Sum of all squared distances along the curve |

### 2.2 One-class SVM (slide 58)

**Definition.** A one-class SVM (support vector machine) learns a boundary around regular points only. The boundary can have several islands. Points outside it are anomalies.

**Parameter gamma (γ).** Gamma sets how tight the boundary is.

| gamma | Boundary | Result on the slide example |
|---|---|---|
| 0.05 (small) | One loose region | The anomaly in the middle falls inside |
| 0.5 (medium) | Two islands | The 4 anomalies stay outside |
| 10 (large) | Many small regions | 18 of 50 regular points fall outside |

**Parameter nu (ν).** Nu is the share of training points the boundary may leave outside. Set it near the expected share of anomalies.

**Constraint.** Train only on clean data. Anomalies in the training set distort the boundary, so the method fails on dirty data. It suits novelty detection: train on clean data, then monitor for outliers that appear later.

### 2.3 Isolation forest (slide 59)

**Idea.** Anomalies are isolated with few cuts. The method cuts at random (one random feature and one random value) inside each piece, repeating until each point is alone.

**Tree depth.** Each cut creates a node. The number of cuts needed to isolate a point is its depth in the tree.
- A point that differs from the rest is isolated early, near the root.
- A regular point ends deep in the tree.

**Example from the slide.** The root splits all 71 points. A second cut isolates an anomaly in 2 cuts. A regular point of the cloud needs 8 cuts.

**Score.** Build many trees. The score is the average number of cuts across trees.

**Threshold.** The contamination parameter sets the threshold. With contamination at 1%, the 1% of points that are isolated fastest are flagged.

**Advantages.** Few comparisons per point. Works well on data streams. Handles many features and dirty data.

**Limit.** With few features there is little to cut. The 2-D example on the slide is not the method's natural setting.

### 2.4 k-NN distance (slide 60)

**k-NN (k nearest neighbors).** The distance to the k-th nearest neighbor measures how dense the area around a point is. Distant neighbors mean sparse space, which marks an anomaly.

**Link to k-means.** k-means from Chapter 2 can do the same: measure the distance to the nearest cluster center.

**Example, k = 5.** Three points:
- Dense area: 5th neighbor at 0.4.
- Isolated point: 5th neighbor at 1.8. Anomaly.
- Regular point in a sparse group: 5th neighbor at 1.5.

**Limit: one threshold.** A threshold of 1.0 flags the isolated point. It also flags 6 regular points in the sparse group. Groups with different densities need local comparisons. Use LOF for that.

### 2.5 LOF (local outlier factor) (slide 61)

**Idea in three steps:**
1. **Reachability distance (typical distance).** For each point, the average distance to its 5 neighbors. Small in dense areas, large in sparse areas.
2. **Same measure for each neighbor.**
3. **LOF = the point's typical distance ÷ its neighbors' typical distance.** A value near 1 means the point is as isolated as its neighbors (regular). A value well above 1 means the point is more isolated than its neighbors (anomaly).

**Example on the slide:**
- Isolated point: 1.7 vs. 0.4 for its neighbors. LOF 4.4. Anomaly.
- Edge of a sparse group: 1.1 vs. 0.8. LOF 1.4. Regular.

**Comparison with k-NN.** The k-NN values for these two points were similar (1.8 and 1.5). A LOF threshold of 2 flags only the isolated point. LOF also handles dirty data and many features.

**Lab reference.** The lab script is `04_outlier_detectors.py`.

### 2.6 Choosing a family (slide 64)

| If the data is… | Try | Watch out for |
|---|---|---|
| One time series, regular rhythm | Forecasting | Do not use with dirty data. It learns anomalies as normal. |
| One metric, simple rule needed | Statistical metrics | Seasonal data needs a moving reference. With dirty data, use median and MAD. |
| Clean, complex shape, many dimensions | One-class SVM | Train only on regular data. Tune gamma and nu. |
| Many features, fast decisions | Isolation forest | With very few features it has little to cut. |
| Groups with different densities, dirty data | LOF | Needs numeric features. Neighbor search has a cost. |

**Rule from the slide.** Start simple, measure, then try. No method always wins. The table only chooses the first attempt.

### 2.7 Why a human stays in the loop (slide 66)

**Error cost.** A wrong recommendation costs little: the user ignores it. A missed anomaly can be a breach. Too many false alarms make analysts stop watching, including the real alarms.

**Typical pipeline:** detector → alarm → **a person verifies** → action. Fully automatic detection, from alarm to action, is rare.

**Three challenges:**
- **The model does not say why.** A rule can be read. A model often cannot explain an alarm. This is the semantic gap. Investigations take longer. Explaining matters as much as being right.
- **Evaluation is hard.** Future anomalies are not in today's data. No test set covers everything the detector will meet in the field.
- **The attacker adapts.** A skilled attacker invests in evading the detector if the payoff justifies it. Defenses against tampering are required.

### 2.8 Response and mitigation (slide 67)

**Three stages:**
1. **Collect: SIEM** (security information and event management). Gathers alarms from all detectors in one place, correlates them across systems, and summarizes them for non-security staff.
2. **Investigate: DFIR** (digital forensics and incident response). This is human work: triage alarms, collect evidence, determine what the attacker wanted. ML helps search the data.
3. **React without revealing detection.** Blocking stops damage immediately but tells the attacker how they were detected, so they change approach. If possible, observe quietly and limit the damage.

**Stealth banning.** Originally from social networks. The attacker's posts appear to work, but they are not visible to anyone else. The attacker sees their own message published. Others see nothing. The attacker loses feedback on what works.

### 2.9 Designing the system (slides 68-69)

**Part 1: explainable, fast, maintainable (slide 68)**
- **Explainable.** A simple model explains itself but learns little. A powerful model (neural networks, forests) is a black box. Add a separate component that reads the alarm and states the most likely reasons in plain words. Explaining matters as much as guessing right.
- **Fast.** On data streams, the cost of each decision counts. Where resources are scarce (phones, devices), a lighter method can win. For large volumes, split the work across machines. Accuracy is not the only measure.
- **Maintainable.** A detector lasts longer if it is easy to understand and configure. Example: replace an elliptic envelope with an isolation forest by changing one component, not the whole system. Change a parameter without recompiling.

**Part 2: feedback in a hostile environment (slide 69)**

**Analyst feedback loop.** Analysts flag false alarms and missed anomalies. The model adjusts from this feedback. An attacker can also send data and fake feedback into the loop.

**Threats:**
- **Poisoning.** A model that learns from incoming data is fed crafted false examples, which move its boundary.
- **Evasion.** Examples built for a specific model pass the detector without triggering it.

**Four defenses:**
- **Never update blindly.** Inspect everything that becomes training data.
- **Robust statistics.** Median and MAD slow down attempts to shift the data.
- **A fixed test set.** Plus periodic checks on incoming data, the boundary, and the results.
- **Clear processes.** Poisoning and evasion are threats with an owner.

## 3. Gaps

- **Slides 62 and 63 are missing** from the file. The content runs from slide 61 (LOF) to slide 64 (choosing a family). Any material on those slides is not covered here.
- **Slide 59 tree diagram.** Some node labels are hard to read in the image: the left-branch leaf sizes and the exact point count on the second cut. The text above reports only the values I could read clearly.
- **Slide 51 charts.** Chart values are read visually. The axis labels are legible, but the exact expected and observed curve values are not labeled.
- **Slide 61 LOF numbers.** The ratio 1.7 ÷ 0.4 is 4.25, not 4.4. The slide's LOF likely uses unrounded neighbor values. The slide's figures are reported as shown.
- **Slide 60 threshold.** The text says a threshold of 1.0 catches "6 regular points." This count is from the slide and was not verified.
