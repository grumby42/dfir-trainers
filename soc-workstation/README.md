# SOC Workstation — a training desktop in the browser

One offline page that works like an analyst's desk: a SIEM, an EDR process-tree viewer, a decoder, a phishing
header lab, investigation cases with checked answers, a case notebook, and a launcher for the
[Alert Queue](../alert-queue/).

**[Open the workstation](index.html)** · no install, no network calls, no telemetry. Notes and answers save in your
browser.

## Apps

| App | What it does |
|---|---|
| **Cases** | Six investigations built on real lab recordings of attacker techniques. Each has 4–6 questions checked against the data, hints that run as SIEM queries, and an answer key with SPL and Defender-style KQL equivalents. |
| **SIEM** | Pipe query language (`field=value`, wildcards, `OR`, `where`, `stats count by`, `sort`, `head`, `table`, `dedup`), events-over-time histogram, clickable field/value sidebar, stats bar charts, a **beacon-interval** chart for spotting regular call-backs, CSV export. |
| **EDR** | Process trees rebuilt from Sysmon process GUIDs per host, flagged branches, and per-process command line, parent, hashes, network, files, registry and process access. One-click decoding of PowerShell `-enc` payloads. |
| **Mail lab** | Four reported messages with raw headers: parsed From/Reply-To/Return-Path domains, SPF/DKIM/DMARC, the Received chain first hop first, defanged links with shown-text vs. real destination. Decide and act; graded with reasons. |
| **Decoder** | PowerShell `-enc` (Base64 UTF-16LE), Base64, URL decode, defang and refang. |
| **Notebook** | Side panel for timestamps, findings and IOCs; export as text. |

## The cases

| Case | Technique (ATT&CK v20.1) |
|---|---|
| LSASS dump via comsvcs.dll | T1003.001 |
| Regsvr32 scriptlet launcher + C2 beaconing | T1218.010 |
| PsExec-style service execution | T1569.002 (dataset tagged T1021) |
| Remote scheduled task | T1053.005 |
| BITS download of a script | T1197 |
| NTDS.dit copied from a volume shadow copy | T1003.003 |
| **Capstone: lateral movement, end to end** | Cross-host: 4624 Type 3 source and account, 4697/7045 service, decoded PowerShell stager, C2, first discovery command, then a customer report checked against a rubric and exported as Markdown |

## Data and accuracy

- Log data comes from **[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)** (MIT License,
  © 2021 Open Threat Research Forge): recordings of attacker techniques run in lab environments by Roberto and
  Jose Rodriguez and contributors. Repetitive noise events were sampled down so the page stays fast; events tied
  to the technique were kept whole. Hostnames and IPs are from those labs.
- Case questions were written for this trainer and checked against the rows. ATT&CK IDs come from OTRF's
  dataset metadata, verified against MITRE ATT&CK v20.1. The NTDS dataset had no matching metadata file, so its
  key was written from the data.
- The query language is a teaching subset modeled on SPL and KQL, not either product. Field names in real
  environments differ; the answer keys show real-syntax equivalents.
- The mail lab is synthetic and uses reserved example domains and documentation IP ranges.

Built by **Theodore "Ted" Gransbury** · [github.com/grumby42](https://github.com/grumby42). Assembled with AI
assistance (Claude). Not affiliated with OTRF or any vendor. MIT licensed (see [`LICENSE`](../LICENSE)); dataset license in [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
