# DFIR Trainers

Interactive, **single-file, fully-offline** HTML trainers that walk you through
real DFIR investigations **turn-by-turn** — intrusions and insider data-exfil —
the reasoning, the frameworks, the bias checks, and the detection engineering,
not just a list of IOCs. Eight cases across distinct evidence domains: endpoint,
web-app, network, cloud-sync/file-provenance, identity + hypervisor, cloud
identity / OAuth app abuse, AI-enabled intrusion (agent tempo + model-in-the-loop malware),
and paste-and-run social engineering (ClickFix) through to stolen sessions.

Each trainer is built to a shared template and a strict fact-check standard (see
**[`TRAINER_SPEC.md`](TRAINER_SPEC.md)**). Every technical claim is checked
line-by-line against primary vendor reporting; indicators shown in-app are
**synthetic placeholders**, not real IOCs; and all research credit belongs to the
teams who did the original work. **Every trainer lists its primary sources** — in its README (*Credit where it’s due*) and in an in-app **Reading Room** — so any claim can be traced to the report it came from.

Open any trainer's `index.html` in a modern browser — no install, no
dependencies, no network calls, no telemetry.

**Built by Theodore "Ted" Gransbury** — an independent portfolio of educational DFIR reconstructions, **assembled with AI assistance (Claude)** and fact-checked line-by-line against primary vendor and researcher reporting. The research credit belongs entirely to the teams cited in each trainer; this is reconstruction and teaching, not original threat research.
[github.com/grumby42](https://github.com/grumby42) · [linkedin.com/in/tgransbury](https://www.linkedin.com/in/tgransbury)

---

## Trainers

| Trainer | Case | Status |
|---|---|---|
| **[Squidoor / FinalDraft](squidoor/)** | CL-STA-0049 — suspected Chinese espionage backdoor (endpoint + cloud dead-drop C2) | ✅ Published |
| **[ToolShell / SharePoint](toolshell/)** | CVE-2025-49704/49706 + 53770/53771 — on-prem SharePoint RCE; stolen MachineKey; multi-actor | ✅ Published |
| **[Salt Typhoon](salt-typhoon/)** | PRC-affiliated intrusions into telecom core (network-device DFIR, no EDR, LOTL, long dwell) | ✅ Published |
| **[OneDrive Data-Exfil](onedrive/)** | Insider exfiltration to a personal OneDrive (cloud-sync/file-provenance forensics; proves-vs-doesn't; version drift) | ✅ Published |
| **[Scattered Spider](scattered-spider/)** | UNC3944 / Octo Tempest — identity-first intrusion (help-desk social engineering → hypervisor-layer ransomware) | ✅ Published |
| **[Cloud Identity](cloud-identity/)** | Midnight Blizzard / APT29 — password spray → OAuth app abuse → self-granted `full_access_as_app` → mailbox collection over EWS (cloud identity, no malware) | ✅ Published |
| **[Agentic Intrusion](agentic-intrusion/)** | GTG-1002 + PROMPTFLUX — AI-orchestrated espionage (agent runs 80–90% of the intrusion at machine tempo, with human checkpoints) + model-in-the-loop malware that asks an LLM to rewrite it (caller-based detection, tempo as a lead, attribution held at "actor unknown") | ✅ Published |
| **[ClickFix](clickfix/)** | Paste-and-run social engineering across the Run box, Windows Terminal, the CrashFix browser-extension variant and macOS; infostealers, persistence and session-cookie replay (lineage + content over lure domains, RunMRU as corroborator, clean-up order, "actor unknown" for a commodity technique) | ✅ Published |

---

## Tabletop & IR-readiness (facilitator)

Beyond the analyst trainers, **[`tabletop/`](tabletop/)** runs any case — plus five readiness-only scenarios (ransomware-extortion decision, breach-notification clock, vendor compromise, BEC wire-fraud, malicious/negligent insider) — as a **facilitated tabletop**: decision injects with role owners, a maturity rating per inject, and a one-page after-action scored against **NIST SP 800-61r3 / CSF 2.0**. It is the advisory-side companion to the trainers — for IR-readiness reviews and exercises, not analyst drills. Served at `…/tabletop/`.

**[`alert-queue/`](alert-queue/)** is the tier-1 companion: a timed MDR shift of 26 synthetic alerts across EDR, email, identity, network and DLP, mostly false positives and authorized activity, with two multi-alert incidents to correlate. You choose a disposition and action, write the ticket note, get graded against a model note and rubric, and finish with a shift handoff. Pack 2 ("Noise that isn't") adds 16 look-alike pairs, Pack 3 adds 9 identity and SaaS alerts, Pack 4 adds 14 ClickFix and persistence alerts in look-alike pairs, chaos mode adds mid-shift interruptions, and an Investigate tab lists the pivots you'd run next for each alert type. Served at `…/alert-queue/`.


**[`soc-workstation/`](soc-workstation/)** turns the browser into an analyst desk. Version 2 adds an incident inbox with a timed-shift mode and an incident workbench modeled on current MDR/XDR consoles: storyline, questions checked against the data, a scripted AI summary to verify claim by claim, response actions with an action log, and a ticket or customer report. Apps: SIEM (pipe queries, charts, beacon intervals), EDR process trees for Windows and Linux, a Zeek/Sysmon network graph, a CloudTrail identity timeline, a pivot search across all data, a decoder and a phishing header lab. Twenty incidents on real lab recordings from OTRF Security-Datasets (MIT): sixteen true positives across Windows, Exchange, Linux (Log4Shell), network (Zeek) and AWS, including three persistence incidents (Run key, scheduled task, WMI subscription), an Exchange web shell, audit logging switched off and an LSASS dump over RDP, several with a remediation step that grades the clean-up order; plus four benign alerts to rule out, one of them an authorized Cobalt Strike simulation. A Focused/Full switch loads the complete recordings (197,414 events), and a replay tab plays each incident back. Served at `…/soc-workstation/`.

**[`PERSISTENCE.md`](PERSISTENCE.md)** is a reference for finding and removing persistence on Windows, cloud, Linux and macOS: where each mechanism lives, what shows it, its ATT&CK ID, and the removal order.

**[`email/`](email/)** is a source-cited desk reference for email triage, not a trainer: who really sent a message, what SPF, DKIM, DMARC and ARC results do and do not prove, Microsoft 365 header fields, Sublime's objects, verdicts, actions and query language, an analysis of Sublime's open rules and their gaps, attack patterns with ATT&CK IDs, scoping and containment after a click, ticket-note and client-message templates, notification clocks and frameworks, and learning resources. Single-file HTML with search, built for phone, tablet and laptop. Served at `…/email/`. It comes with a timed practice lab, `email/practice.html`: twelve synthetic emails to investigate cold, with model answers and ticket notes.

**[`remediation/`](remediation/)** is a source-cited desk reference for Windows live response, not a trainer: the order of work (contain, reset, scope, list, collect, remove, verify, harden), the cmd and PowerShell commands to find and remove each persistence mechanism with a link to Microsoft's reference page for each, clean-up by infection type (paste-and-run, infostealer, remote-access tool, unauthorised remote-management software, browser extension, fileless, hands-on-keyboard), what CrowdStrike and SentinelOne shells can do, verification, a remediation note template and interview drills. Commands were checked against Microsoft's documentation and ATT&CK v20.2 but were not run on a Windows machine. Its [`lab/`](remediation/lab/) folder holds scripts that plant harmless practice persistence on a throwaway Windows VM and grade the clean-up.

**[`pocket/`](pocket/)** is a phone-sized study page for the two references above: pre-work media and three question sets (where is it, what's next, commands). Not a trainer.

**[`SOURCES.md`](SOURCES.md)** lists the public advisories, write-ups, datasets and frameworks behind the repo, with TLP sharing rules.

---

## Who these are for

Threat hunters, SOC analysts (Tier 1–3), incident responders / DFIR analysts,
detection engineers, and CTI analysts — with secondary value for SOC / hunt team
leads, red / purple teamers, and MSSP / MDR service-delivery managers and
consultants.

These teach **how to think** through an investigation — relevance and sufficiency
calls, framework reasoning, bias discipline, and turning findings into
detections. They are **not** hands-on labs; pair them with a real range
(DetectionLab, Atomic Red Team, CyberDefenders, your own VMs) for execution
against live tools and data. Each trainer now also ships a **`RANGE.md`** — a free, mostly-local build-a-range guide that reproduces that case's own artifacts hands-on, with honest fidelity tiers and a clear emulation boundary.

---

## How to use

- **Locally:** download the repo (or just a trainer's `index.html`) and open it
  in a browser.
- **GitHub Pages:** enable Pages (Settings → Pages → deploy from `main` / root).
  Each trainer serves at `/<trainer>/` — e.g. `…/squidoor/`.

Keyboard: `←` / `→` to navigate a walkthrough.

---

## Building new trainers

New trainers must meet **[`TRAINER_SPEC.md`](TRAINER_SPEC.md)** — the template
contract, the fact-check rigor bar, the credit/licensing rules, and the repo
structure. The **[`_template/`](_template/)** folder explains how to start one
from the Squidoor reference implementation.

The guiding principle, same for every case: **no hallucinated, fabricated, or
guessed facts; ≥2 primary sources read first-hand; no fabricated IOCs; credit
where it's due.**

---

## License

Code and original content are released under the **MIT License** (see
[`LICENSE`](LICENSE)). The license covers *these trainers* — it does not extend to
the cited third-party research, trademarks, or report content, which remain the
property of their respective owners. Not affiliated with, sponsored by, or
endorsed by any party named in a trainer.

---

*Index generated 2026-10-16T20:24Z · Squidoor trainer build `HUNT-20261015-2250Z`.*
