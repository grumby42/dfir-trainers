# SOC Workstation v2 — a training desktop in the browser

One offline page that works like an MDR analyst's desk: an incident inbox, an incident workbench, a SIEM, an
EDR process-tree viewer, a network view, a cloud identity timeline, a pivot search across every dataset, a
decoder, a phishing header lab, a case notebook, and a launcher for the [Alert Queue](../alert-queue/).

**[Open the workstation](index.html)** · no install, no network calls, no telemetry. Notes, answers and shift
results save in your browser. Deep links work: `index.html#case=linux_log4shell_jndi` or `index.html#app=cloud`.

## What changed in v2

The v2 layout follows the shape of current MDR and XDR consoles as their vendors describe them publicly:
alerts grouped into incidents, process lineage, an AI verdict that comes with an evidence chain, and response
actions that a human approves. It doesn't copy any vendor's screens, and the AI summaries are scripted.

| Area | What it does |
|---|---|
| **Inbox** | Twenty incidents by severity. Practice mode shows them all; **timed shift** releases one every 2, 4 or 8 minutes with practice SLAs (Critical 15 min, High 30, Medium 60, Low 120) and ends with a shift report (.md / .json). |
| **Incident workbench** | Tabs for each incident: **Overview** (brief, asset and identity context, storyline), **Questions** (checked against the data), **Verify the AI** (a scripted AI summary; mark each claim supported or not, using the query beside it; some claims are wrong), **Respond** (verdict plus 14 response actions, each logged with a UTC time, graded with reasons for harmful choices), **Remediate** (persistence, web shell and audit-tampering incidents: number the clean-up steps; graded on missing steps, harmful steps and order), **Report** (ticket note with a rubric; the capstone has a full customer report), **Answer key** (with SPL and KQL equivalents). |
| **Storyline** | The first event behind each question, in time order, on lanes for each host, network source or cloud identity. Click a step to run it in the SIEM. |
| **SIEM** | Pipe query language (`field=value`, wildcards, `OR`, `where`, `stats count by`, `sort`, `head`, `table`, `dedup`), events-over-time histogram, clickable field sidebar, stats bar charts, a **beacon-interval** chart, CSV export. |
| **EDR** | Two views. **Process tree:** Sysmon process GUIDs on Windows and Linux, flagged branches, an icon for each kind of program (shell, script host, built-in admin tool, discovery command, OS component and so on, by file name only) and badges counting each process's connections, file writes, registry changes and process opens. Selecting a process draws its lineage graph: parents, children, and the destinations, files, keys and processes it touched; click a box to move along the chain. One-click decoding of PowerShell `-enc` and shell base64. **Files, registry & autostarts:** per-host trees of files written and registry changes with autostart locations highlighted, an inventory of Run keys, services, scheduled tasks, WMI subscriptions and Startup-folder files created during the recording, and for each flagged entry a diagram of how it's wired: trigger, action, account, where the code is stored if the command reads it from the registry, and the launch if one was recorded. |
| **Network** | Diagram of who talks to whom, with addresses placed by whether they are mostly the logged source or destination, private and other addresses marked, host names where the host logged the connection itself, and hover to isolate one address. Conversation table from Zeek `conn` logs or Sysmon network events, with HTTP and file transfers. |
| **Replay** (incident tab) | Plays the recording back on lanes by event type (process, PowerShell, network, DNS, file, registry, persistence, process access, logon, cloud API). Every recorded event is a dot; diamonds mark the events behind the case questions and AI claims; a feed lists each key event as the playhead reaches it, and clicking one runs its query in the SIEM. Long quiet gaps can be squeezed, with the real gap labeled. Built from the case data when opened, so any incident added later gets a replay with no extra work. Unlocks after you grade the response, or on request, because it shows where the answers are. |
| **Focused / Full recording** (SIEM, EDR, Network, Replay) | **Focused** is the curated set the case questions are written against: attack events whole, routine noise sampled down. **Full recording** decodes every event OTRF captured for that recording, carried in the page gzip-compressed: 197,414 events across thirteen recordings in 1.9 MB (the WMI recording alone is 79,896 events). It decodes in well under a second, and at most two full recordings stay in memory at once. Questions, grading, the storyline and replay key events always use Focused; Full is for practicing at real volume. Every focused event appears in the full set with identical field values (checked when the packs were built), so every event a hint query relies on is also in Full; some queries return more rows there. Needs a browser with DecompressionStream (Chrome or Edge 80+, Firefox 113+, Safari 16.4+). The cloud, Zeek and Linux recordings ship Focused only. |
| **Cloud** | CloudTrail identity timeline (one lane per identity) and an identity table that flags role sessions used with a CLI from outside AWS. |
| **Pivot** | Ctrl+K searches every field of every dataset for an IP, host, user or hash and opens the hit in the SIEM. |
| **Mail lab, Decoder, Notebook** | As in v1. |

## The incidents

| Incident | Data | Verdict | ATT&CK (v20.1) |
|---|---|---|---|
| LSASS dump via comsvcs.dll | Windows Sysmon | True positive | T1003.001 |
| Regsvr32 scriptlet launcher + C2 | Windows Sysmon | True positive | T1218.010 |
| PsExec-style service execution | Windows Sysmon + Security | True positive | T1569.002 (dataset tagged T1021) |
| Remote scheduled task | Windows Sysmon | True positive | T1053.005 |
| BITS download of a script | Windows Sysmon | True positive | T1197 |
| NTDS.dit copied from a volume shadow copy | Windows Sysmon | True positive | T1003.003 |
| **Capstone: lateral movement, end to end** | Windows, two hosts | True positive | cross-host, with customer report |
| Cloud: instance-role keys used against S3 | AWS CloudTrail | True positive | T1552.005, T1078.004, T1530 |
| Network: payload download and C2 on a non-standard port | Zeek | True positive | T1204.002, T1571 |
| Linux: Log4Shell on a Tomcat server | Sysmon for Linux + auditd | True positive | T1190, T1059.004 |
| Persistence: Run key with a hidden payload | Windows Sysmon + PowerShell logs | True positive | T1547.001 |
| Persistence: scheduled task that survives a reboot | Windows Sysmon + Security | True positive | T1053.005 |
| Persistence: WMI event subscription | Windows Sysmon + Security + WMI-Activity | True positive | T1546.003 |
| Defense evasion: audit logging switched off | Windows Sysmon + Security (4719, 4912) | True positive | T1685.001 (was T1562.002) |
| Exchange web shell (ProxyLogon) | Windows Sysmon + Security | True positive | T1505.003, T1190 |
| Credential dumping: Task Manager over RDP | Windows Sysmon + Security + TerminalServices | True positive | T1003.001, T1021.001 |
| Cobalt Strike named pipes: real attack or test? | Windows Sysmon + Security | Benign true positive (authorized test) | T1134.001 (simulated) |
| Triage: burst of EC2 discovery calls by an admin | AWS CloudTrail | Benign true positive | |
| Triage: possible DGA, random single-word lookups | Zeek | False positive | |
| Triage: package queries as `nobody` on a web server | Sysmon for Linux | Benign true positive | |

The three persistence incidents use Empire's persistence modules recorded by OTRF. In the Run key and scheduled task cases the trigger and the stored payload are separate (the WMI consumer carries its payload inline), and the task and WMI cases include a reboot, so the relaunch is in the data. Times in these three come from each event's own timestamp (Sysmon UtcTime, or EventTime converted to UTC). The four newest incidents (audit policy, ProxyLogon, RDP dump, Cobalt Strike test) also use event timestamps; where a recording stored Security-log times as local time labelled UTC, they were shifted by the offset measured against Sysmon UtcTime on the same events (7, 5 and 16 hours). In the older cases the time column is when the log collector received the event, usually a second or two after it happened. See also [`PERSISTENCE.md`](../PERSISTENCE.md).

The three triage alerts share data with real incidents on purpose: an alert can be benign on a host that's
compromised for another reason. The Cobalt Strike case is the opposite trap: every signal is real Cobalt Strike tradecraft, produced by Nextron Systems' APT Simulator during a test that is on the customer's change calendar. The verdict depends on confirming that with the test owner, not on the signals.

The ProxyLogon recording ran the public proof-of-concept on the Exchange server against `localhost`, so the requests come from the server itself; the case says so. In a real attack the source addresses are in the IIS and HttpProxy logs, which this recording doesn't include.

## Data and accuracy

- Log data comes from **[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)** (MIT License,
  © 2021 Open Threat Research Forge): recordings of attacker techniques run in lab environments by Roberto and
  Jose Rodriguez and contributors. Repetitive noise events were sampled down so the page stays fast; events tied
  to the technique were kept whole. Hostnames and IPs are from those labs. The cloud dataset replaced its real
  source IP with `1.2.3.4`, which matters in that case. In the RDP recording the same placeholder stood for the RDP client's address; it is replaced here with the documentation address `203.0.113.45` (RFC 5737). The Zeek sensor saw mostly one direction of traffic. The two temporary AWS access key IDs in the CloudTrail records were replaced with `ASIA-REDACTED-…` placeholders (they were expired lab keys, already public in OTRF, but secret scanners flag them).
- Case questions, AI-summary claims and response plans were written for this trainer. Every question and claim
  was checked against the rows; ATT&CK IDs come from OTRF's metadata, plus five added for this trainer
  (T1552.005, T1571, T1059.004, T1190, T1021.001); the audit-policy recording's T1562.002 was revoked in ATT&CK v20 and is shown as T1685.001; all were verified against MITRE ATT&CK v20.1. The NTDS dataset had no matching metadata file, so its key was written from the data.
- **Asset and identity context on each incident is invented** for training and labeled that way.
- The query language is a teaching subset modeled on SPL and KQL, not either product. Field names in real
  environments differ; the answer keys show real-syntax equivalents.
- The mail lab is synthetic and uses reserved example domains and documentation IP ranges.

Built by **Theodore "Ted" Gransbury** · [github.com/grumby42](https://github.com/grumby42). Assembled with AI
assistance (Claude). Not affiliated with OTRF or any vendor. MIT licensed (see [`LICENSE`](../LICENSE)); dataset license in [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
