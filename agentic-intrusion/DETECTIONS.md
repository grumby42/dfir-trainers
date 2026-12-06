# Detection engineering appendix — Agentic Intrusion (GTG-1002 + PROMPTFLUX)

> **How these detections are structured — the "play" schema.** Each starter below is a *detection play* in
> the sense of Bollinger, Enright & Valites, *Crafting the InfoSec Playbook* (O'Reilly) and Don Murdoch,
> *Blue Team Handbook: SOC, SIEM, and Threat Hunting Use Cases*: a reusable unit you author, tune, and hand
> off. Every play below fills all seven fields: **objective, hypothesis, data source, logic, known false
> positives, response, maintenance & trend.**

Starters, not drop-in rules. Every play is keyed on a step the activity **needs**, not on an indicator that
changes. Hashes are deliberately absent: GTIG reports a PROMPTFLUX variant that rewrites its whole source
hourly, so file hashes are close to worthless here.

Data sources assumed: **EDR or Sysmon** (process creation, network connection with process attribution, file
creation), **proxy / secure web gateway** logs, **NetFlow or firewall** logs, **authentication** logs
(directory, VPN, web apps), and **database audit** logs.

**Provenance:** plays D1–D2 come from behavior GTIG reported for PROMPTFLUX. Plays D3–D6 are **analyst
inference** from the behavior Anthropic reported for GTG-1002; the report describes what the agent did, not
what victims' logs showed.

---

## D1 — Wrong process calling a generative-AI API

```
network_events
| where dest_host in (<generative-AI API hosts your org sees>)      // e.g. Gemini, OpenAI, Anthropic, Hugging Face APIs
| where process_name in ("wscript.exe","cscript.exe","mshta.exe","powershell.exe","rundll32.exe")
     or (parent_process in (<Office apps>) )
     or process_signed == false
| summarize first_seen=min(time), calls=count() by host, process_name, process_path, dest_host
| where first_seen > ago(1d) and not (host, process_name) in (<baseline of sanctioned callers>)
```
- **Objective:** catch model-in-the-loop malware (GTIG: PROMPTFLUX sends POST requests to the Gemini API from a
  VBScript dropper with a hard-coded API key).
- **Hypothesis:** a process that has never called an AI API on this host, and isn't a browser or sanctioned app,
  is doing so now.
- **Known false positives:** developer workstations running SDKs and scripts; IT automation calling AI APIs;
  new sanctioned AI tools before they reach the baseline.
- **Response:** pull the process tree and the script; check for a new log file in `%TEMP%` and new scripts in
  Startup; isolate if the caller is a script host with no business reason.
- **Maintenance & trend:** maintain the list of AI API hosts (it grows quickly) and the per-process baseline.
  Trend signal: **first-seen** callers per week, and any spike in script-host callers.

## D2 — Script persistence and spread by a script host

```
file_events
| where process_name in ("wscript.exe","cscript.exe")
| where (path has @"\Start Menu\Programs\Startup\" and extension in ("vbs","js","vbe"))
     or (drive_type == "removable" and extension in ("vbs","js","vbe"))
     or (path startswith @"\\" and extension in ("vbs","js","vbe"))
| summarize writes=count(), distinct_hashes=dcount(sha256) by host, process_name, bin(time, 1h)
```
- **Objective:** catch Startup-folder persistence and spread to removable drives and mapped shares (GTIG).
- **Hypothesis:** a script host writing scripts to Startup, USB or network shares is malicious unless it's a
  known login script.
- **Known false positives:** legacy logon scripts; admin tooling that deploys scripts to shares.
- **Response:** quarantine every copy (search by path, name pattern and writing process, **not hash**); find every
  host that opened a copy.
- **Maintenance & trend:** watch **distinct_hashes per host per hour**. Many different hashes from one writer is
  the polymorphism signal itself. Best control: disable Windows Script Host where it isn't needed.

## D3 — Machine-tempo fan-out with human-length pauses

```
flows
| summarize hosts=dcount(dest_ip), services=dcount(dest_port) by src_ip, bin(time, 1m)
| where hosts > <N> or services > <M>
| order by src_ip, time
| extend gap = time - prev(time)        // per src_ip
| summarize bursts=countif(hosts > <N>), long_gaps=countif(gap between (15m .. 3h)) by src_ip
| where bursts >= 2 and long_gaps >= 1
```
- **Objective:** spot agent-driven activity. Anthropic reported the agent made "thousands of requests, often
  multiple per second" at peak, with humans at "perhaps 4-6 critical decision points."
- **Hypothesis (inference):** repeated machine-tempo bursts separated by human-length pauses, where each burst
  targets something narrower, indicate an agent with human checkpoints.
- **Known false positives:** vulnerability scanners, asset discovery, backup and monitoring jobs, internet-wide
  research crawlers. Tempo alone is **not** enough.
- **Response:** check the change calendar for approved testing; look at what the source did after each pause;
  correlate with D4–D6.
- **Maintenance & trend:** baseline your own scanners and automation by source and schedule first, or this play
  drowns. Trend: **new sources** producing bursts, and bursts that narrow to specific apps.

## D4 — One credential on many services within seconds

```
auth_events
| summarize services=dcount(target_service), window=max(time)-min(time) by account, src_ip, bin(time, 5m)
| where services >= 5 and window < 2m
```
- **Objective:** catch an agent testing harvested credentials everywhere at once (Anthropic: the agent harvested
  credentials and identified high-privilege accounts).
- **Hypothesis (inference):** humans don't try one credential on many services within seconds.
- **Known false positives:** SSO fan-out at login; service accounts with legitimate multi-service jobs.
- **Response:** disable the account, rotate the credential **and every secret stored with it**, trace where it
  was harvested.
- **Maintenance & trend:** baseline service-account fan-out. Trend: **first-seen account + source pairs**.

## D5 — Attempts on accounts that have never existed

```
auth_failures
| where reason in ("user not found","unknown principal")
| join kind=leftanti (directory_history | project account) on account
| summarize attempts=count(), names=make_set(account, 20) by src_ip, bin(time, 10m)
| where attempts >= 3
```
- **Objective:** catch guesses no stolen list would contain. Anthropic reported the model sometimes
  **hallucinated credentials** (written-report fact); attempts on invented accounts are one way that could show
  up (inference).
- **Hypothesis:** failed logins for names that have never been in your directory, from one source, are guessing.
- **Known false positives:** ordinary password spraying with common names (admin, test); typos in configs.
- **Response:** treat the source as hostile; check whether it also succeeded anywhere (D4).
- **Maintenance & trend:** keep a historical directory export so "never existed" is answerable. Trend: invented
  names that look plausible for your naming convention.

## D6 — Service account's first-ever reads of sensitive tables

```
db_audit
| where account in (<service accounts>) and action == "SELECT"
| summarize first_read=min(time), rows=sum(rows_returned) by account, database, table
| join kind=leftanti (baseline_30d | project account, database, table) on account, database, table
| where table in (<sensitive tables>) or rows > <bulk threshold>
```
- **Objective:** catch automated collection (Anthropic: the agent identified the highest-value databases,
  extracted data and sorted it by intelligence value).
- **Hypothesis:** a service account reading data it has never touched, especially after schema listing, is
  collection.
- **Known false positives:** new reporting jobs, migrations, analytics onboarding.
- **Response:** confirm with the data owner; preserve logs; look for staging archives on the source host.
- **Maintenance & trend:** a rolling 30-day baseline per account. Trend: **schema-listing → bulk read**
  sequences within minutes.

---

## Evolving these plays

- **D1 → allowlist by process at the proxy.** Once you know your sanctioned AI callers, block everything else
  from reaching AI APIs. The detection becomes a control.
- **D3 + D4 + D6 together** are much stronger than any one. Chain them in your SIEM by source and time window.
- **ATLAS tags:** tag D1 hits with `AML.T0040` (AI Model Inference API Access) alongside the ATT&CK IDs, so
  AI-enabled activity is searchable in your case log.
