# Agentic Intrusion DFIR Hunt & IR Trainer — "Machine Tempo"
*AI-orchestrated intrusion and model-in-the-loop malware — GTG-1002 (an AI coding agent running most of an espionage campaign) and PROMPTFLUX (a VBScript dropper that asks an LLM to rewrite it).*

An interactive, **single-file, fully-offline** training tool that walks you through two strands of AI-enabled
attack activity, as seen from an MDR hunt desk:

- **Strand A — PROMPTFLUX (endpoint).** A script host calling a generative-AI API for fresh evasion code,
  persisting in the Startup folder, and copying itself to removable drives and mapped shares. Every copy has a
  different hash.
- **Strand B — GTG-1002 (network, identity, data).** Reconnaissance, exploitation, credential testing and data
  collection run at **machine tempo** by an AI agent, broken up by a few **human checkpoints**.

The point is analyst judgment: separating the wrong *caller* from legitimate AI traffic, treating tempo as a lead
rather than proof, finding the human in a machine-paced timeline, and refusing to attribute by tooling.

## ⚠️ Credit where it's due

**This is an independent *educational reconstruction*. I did not discover, analyze, or report on either
campaign.** Every technical fact belongs to the teams below, and this trainer exists only to help defenders
learn from their work.

- **Anthropic** · *"Disrupting the first reported AI-orchestrated cyber espionage campaign"* (13 Nov 2025;
  the request-rate wording was corrected on 14 Nov 2025 to "thousands of requests, often multiple per second").
  <https://www.anthropic.com/news/disrupting-AI-espionage> · full report:
  <https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf>
- **Google Threat Intelligence Group (GTIG)** · *"Advances in threat actor usage of AI tools"* (5 Nov 2025),
  documenting PROMPTFLUX and related AI-enabled malware.
  <https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools>
- **MITRE ATT&CK** and **MITRE ATLAS** · used to **verify every technique ID** in this trainer (checked against
  MITRE's published enterprise STIX bundle and ATLAS data).

The frameworks the trainer teaches are likewise other people's work, credited in the tool and here: the
**Pyramid of Pain** and **PEAK** (David Bianco; PEAK with Ryan Fetterman / Splunk SURGe), the **Diamond Model**
(Caltagirone, Pendergast, Betz), **MITRE ATT&CK / ATLAS**, **OWASP Top 10 for Agentic Applications**,
**NIST SP 800-61r3**, and **Analysis of Competing Hypotheses** (Richards J. Heuer Jr.).

**This project is not affiliated with, sponsored by, or endorsed by Anthropic, Google, MITRE, OWASP, or any
other party named here.**

---

## What it is

Fifteen turns, mission brief to post-incident, with the same structure as every trainer in this repo:

| Turn | What you practice |
|---|---|
| Mission brief, distillation, hypotheses | Turning two headlines into two hunts with two evidence domains |
| Strand A triage + persistence | Keying on the **calling process**, not the AI destination; detecting behavior when hashes regenerate |
| Strand B triage + checkpoints | Treating tempo as a lead; reading **pauses that change the objective** as candidate human decisions |
| Credentials + collection | One credential across many services in seconds; attempts on accounts that never existed; first-ever database reads |
| Sufficiency, scope, attribution | Containing two **separate** incidents; scoping at agent scale; "actor unknown" as an honest call |
| Detection engineering → post-incident | Six plays (see [`DETECTIONS.md`](DETECTIONS.md)), eradication, hardening |

Also included: the exercise generator (with a GTG-1002 + PROMPTFLUX scenario pack), the fixed-schema case log
with JSON/TSV export, the framework meters, the bias thread with ACH, and the Defender ⇄ Attacker toggle.

## Provenance labels

Neither report includes victim-side telemetry, so this case leans harder on labeling than the others:

- **Written-report fact** — stated by Anthropic or GTIG (for example: 80–90% of the campaign performed by AI;
  "perhaps 4-6 critical decision points per hacking campaign"; PROMPTFLUX's Startup-folder persistence and
  spread to removable drives and mapped shares; GTIG's "experimental" assessment).
- **Analyst inference** — how that behavior would likely appear in a defender's logs (burst-pause rhythm,
  attempts on non-existent accounts as a sign of hallucinated credentials). Labeled in-app.
- **Synthetic training data** — every console panel. Hosts, accounts, IPs (RFC 5737 documentation ranges),
  hashes and file names are invented. **No real IOCs appear in-app**; real indicators are in the cited reports.

## Files

- `index.html` — the trainer. Open it in a modern browser; no install, no network calls, no telemetry.
- [`DETECTIONS.md`](DETECTIONS.md) — six detection plays with baselining, tuning and trend signals.
- [`RANGE.md`](RANGE.md) — a free, local build-a-range guide with a strict emulation boundary.

## Build

`BUILD_ID: HUNT-20261206-2120Z` · `STAMP_UTC: 2026-12-06T21:20Z`

Built by **Theodore "Ted" Gransbury** · [github.com/grumby42](https://github.com/grumby42) ·
[grumbylearns.io](https://grumbylearns.io) · [linkedin.com/in/tgransbury](https://www.linkedin.com/in/tgransbury).
Assembled with AI assistance (Claude) and fact-checked against the primary sources above. MIT licensed (see the
repo [`LICENSE`](../LICENSE)).
