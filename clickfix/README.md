# ClickFix DFIR Hunt & IR Trainer — "The User Ran It"
*Paste-and-run social engineering (ClickFix) across the Run box, Windows Terminal, the CrashFix browser-extension
variant and macOS, followed through infostealers, persistence and replayed sessions.*

An interactive, **single-file, fully-offline** training tool that walks you through a ClickFix investigation as
seen from an MDR hunt desk. One synthetic customer, four infected hosts, three delivery paths and one replayed
session: the point is that a cleaned PC isn't a clean customer, and that an empty RunMRU isn't an all-clear.

## ⚠️ Credit where it's due

**This is an independent *educational reconstruction*. I did not discover, analyze, or report on any of these
campaigns.** Every technical fact belongs to the teams below.

- **Microsoft Threat Intelligence** · *"Think before you ClickFix: Analyzing the ClickFix social engineering
  technique"* (21 Aug 2025).
  <https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique>
- **Microsoft Threat Intelligence** · *"New ClickFix variant 'CrashFix' deploying Python Remote Access Trojan"*
  (5 Feb 2026). <https://www.microsoft.com/en-us/security/blog/2026/02/05/clickfix-variant-crashfix-deploying-python-rat-trojan/>
- **Red Canary** · *Threat Detection Report: Malicious Copy and Paste* (prevalence, data sources and the
  analytics used in [`DETECTIONS.md`](DETECTIONS.md)). <https://redcanary.com/threat-detection-report/techniques/malicious-copy-and-paste/>
- **RH-ISAC** · *"Current ClickFix threat landscape developments"* (17 Jul 2026), including variants and
  nation-state use reported by Proofpoint. <https://rhisac.org/threat-intelligence/current-clickfix-threat-landscape-developments/>
- Two Microsoft posts are cited through news coverage that this build could read; read Microsoft's originals
  for full detail:
  - **The Hacker News** on Microsoft's 6 Mar 2026 Windows Terminal campaign disclosure.
    <https://thehackernews.com/2026/03/microsoft-reveals-clickfix-campaign.html>
  - **Cybersecurity News** on Microsoft's 3 Oct 2026 browser-cache campaign post (5 Oct 2026).
    <https://cybersecuritynews.com/clickfix-fake-captcha-attack/>
- **MITRE ATT&CK** · used to **verify every technique ID** (enterprise STIX bundle, v20.1).

Frameworks taught are credited in the tool: **Pyramid of Pain** and **PEAK** (David Bianco; PEAK with Ryan
Fetterman / Splunk SURGe), the **Diamond Model** (Caltagirone, Pendergast, Betz), **NIST SP 800-61r3**, and
**Analysis of Competing Hypotheses** (Richards J. Heuer Jr.).

**This project is not affiliated with, sponsored by, or endorsed by Microsoft, Red Canary, RH-ISAC, Proofpoint,
MITRE, or any other party named here.**

---

## What it is

Fifteen turns, mission brief to post-incident, with the same structure as every trainer in this repo:

| Turn | What you practice |
|---|---|
| Mission brief, distillation, hypotheses | Hunting the paste, not the lure page; one hypothesis per delivery path |
| Run-box triage, payload, identity | Lineage + command content + RunMRU; a stealer's two scopes (host and identities); ACH on a replayed session |
| Windows Terminal, CrashFix, macOS | Paths that skip RunMRU; counting every persistence entry; dscl and xattr on a Mac |
| Sufficiency, scope, attribution | Contain on confirmed facts; scope by every key; "actor unknown" for a commodity technique |
| Detection engineering → post-incident | Seven plays (see [`DETECTIONS.md`](DETECTIONS.md)), clean-up order, hardening |

Also included: the exercise generator (ClickFix pack first), the fixed-schema case log with JSON/TSV export, the
framework meters, the bias thread with ACH, and the Defender ⇄ Attacker toggle.

## Provenance labels

- **Written-report fact:** stated by Microsoft, Red Canary or RH-ISAC, or by the news coverage of Microsoft's
  posts named above. Examples: RunMRU isn't written if the command fails; Lumma is the most prolific payload in
  Microsoft's reporting; Red Canary says paste-and-run "has quickly become the second most popular initial access vector", trailing only phishing.
- **Analyst inference:** how the behavior is likely to appear in a defender's logs (for example, a session ID
  reused from a new IP with MFA satisfied by the token). Labeled in-app.
- **Synthetic training data:** every console panel. The customer, hosts, users, IPs (RFC 5737 documentation
  ranges), domains (`.example`) and file and task names are invented. **No real IOCs appear in-app**; real
  indicators are in the cited reports.

## Files

- `index.html` — the trainer. Open it in a modern browser; no install, no network calls, no telemetry.
- [`DETECTIONS.md`](DETECTIONS.md) — seven detection plays with baselining, tuning and trend signals.
- [`RANGE.md`](RANGE.md) — a free, local build-a-range guide with a strict emulation boundary.

Related: Alert Queue **Pack 4** ([`../alert-queue/`](../alert-queue/)) has 14 ClickFix and persistence alerts in
look-alike pairs, and the [SOC Workstation](../soc-workstation/) has three persistence incidents on real lab data
with a remediation step.

## Build

`BUILD_ID: HUNT-20261209-1140Z · ATT&CK v20.1` · `STAMP_UTC: 2026-12-09T11:40Z`

Built by **Theodore "Ted" Gransbury** · [github.com/grumby42](https://github.com/grumby42) ·
[linkedin.com/in/tgransbury](https://www.linkedin.com/in/tgransbury).
Assembled with AI assistance (Claude) and fact-checked against the sources above. MIT licensed (see the repo
[`LICENSE`](../LICENSE)).
