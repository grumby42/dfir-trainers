# Alert Queue Trainer — tier-1 MDR shift practice

The walkthrough trainers in this repo teach one deep investigation at a time. Tier-1 work is different: a queue
of alerts, mostly false positives or authorized activity, a few real ones, a clock running, and a ticket note for
every decision. This tool practices that.

**[Open the trainer](index.html)** · single file, fully offline, no network calls, no telemetry.

## What you practice

- **Disposition:** true positive, benign true positive (the rule fired correctly on authorized activity), or
  false positive.
- **Action:** close, notify the customer, or escalate to incident response, including when escalation would be
  over-escalating.
- **Ticket notes** that another analyst or the customer can act on, checked against a six-point rubric and the
  key facts each alert needs.
- **Correlation:** two incidents are spread across several alerts (an MFA-fatigue account takeover with an inbox
  rule and an OAuth consent; a domain-controller credential dump with a workstation scanning the network).
- **SLA pressure:** practice SLAs by severity (Critical 3 min, High 5, Medium 8, Low 12, real time).
- **Shift handoff:** a handoff note pre-filled from your queue, plus a JSON export of the whole shift.

Two modes: **Practice** (answer, model note and rubric after every alert) and **Shift** (feedback only at the
end, like a real queue). The queue is reshuffled each shift and sorted by severity. Progress saves in your
browser so you can resume.

## The 26 alerts

Sources: EDR, email security, identity, network and DLP, across four fictional small-business customers.
Roughly a third are true positives, more than a real queue, so practice time goes to decisions that matter. The
noise is the realistic kind: RMM patching, VPN egress "impossible travel," scheduled vulnerability scans, approved
change tickets, an authorized pentest, backups, test files, a phone retrying an old password.

## Pack 2: Noise that isn't

16 alerts in look-alike pairs, where the same tool or pattern is harmless in one and an attack in the other:
slow beaconing vs. a software heartbeat, a valid login by the wrong person (help-desk MFA reset) vs. an
after-hours admin, an unapproved remote tool vs. the MSP's, certutil downloading and decoding vs. listing
certificates, rclone exfiltration vs. a nightly archive, overseas sign-ins, open ports, pentest scope, and
high-entropy DNS from an AV agent. Several are grounded in [CISA AA23-320A (Scattered Spider)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a),
[CISA AA25-071A (Medusa)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a) and the
[LOLBAS project](https://lolbas-project.github.io/lolbas/Binaries/Certutil), cited in each alert's feedback;
those alerts use the techniques and tool names the sources document, never their indicators.

## Pack 3: Identity and SaaS

9 alerts where no malware or exploit is needed: a phone call that gets a user to authorize an attacker's CRM app,
a stolen third-party integration token hunting for secrets, a replayed session cookie after MFA, a password-only
service account on a cloud data platform, a credible extortion email, secrets sitting in CRM records, and
look-alike benign versions. Grounded in Google Threat Intelligence Group's reports on
[UNC6040](https://cloud.google.com/blog/topics/threat-intelligence/voice-phishing-data-extortion) (voice phishing
and data extortion, 2025) and [UNC6395](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift)
(data theft through Salesloft Drift tokens, 2025), using their techniques, not their indicators.

## Pack 4: ClickFix and persistence

14 alerts in look-alike pairs: a user pasting a download cradle from a fake CAPTCHA vs. IT running a documented
fix from the Run box; the Windows Terminal variant vs. a developer's normal Terminal use; a CrashFix-style
Python RAT task vs. a backup agent's task; a fake OneDrive Run value vs. the real one; a malicious WMI subscription
vs. the built-in SCM Event Log one; a replayed session cookie vs. a user's new home ISP; the macOS stealer chain vs.
a Homebrew install. Two alerts are linked: the stealer in D01 leads to the session replay in D11 after the PC was
already cleaned. Grounded in Microsoft's [ClickFix](https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique)
(Aug 2025) and [CrashFix](https://www.microsoft.com/en-us/security/blog/2026/02/05/clickfix-variant-crashfix-deploying-python-rat-trojan/)
(Feb 2026) posts, coverage of Microsoft's [Windows Terminal campaign](https://thehackernews.com/2026/03/microsoft-reveals-clickfix-campaign.html)
(Mar 2026) and [RH-ISAC](https://rhisac.org/threat-intelligence/current-clickfix-threat-landscape-developments/)
(Jul 2026), using their techniques, not their indicators. The full case is in the [ClickFix trainer](../clickfix/).

## Chaos mode and insurance context

- **Chaos mode** (any pack): some alerts arrive mid-shift, and a customer, your SOC lead or another analyst
  interrupts with a question you must answer in writing. The results show what a good reply covers.
- **Insurance context:** every true positive that goes to incident response shows what a cyber-insured customer
  typically needs to do next (prompt notice to the insurer, approved responders and counsel, no solo dealing with
  extortionists).

## Investigate tab

Each alert has an **Investigate** tab listing the pivots an analyst would run next for that alert type (EDR,
email, identity, network, DLP, SaaS): process tree, same hash on other hosts, message trace, sign-in history,
token use, destination reputation and so on. The trainer doesn't simulate their results; tick the ones you'd run
and add them to the ticket note. For incidents where you do run the queries, use the
[SOC Workstation](../soc-workstation/).

## Accuracy

- **Every** customer, host, user, IP address (RFC 5737 documentation ranges), domain (`.example` / `.test`) and
  hash is invented. **No real indicators of compromise.**
- Tool output is generic ("EDR," "email security") and doesn't reproduce any vendor's console.
- ATT&CK technique IDs on true positives are verified against **MITRE ATT&CK v20.1** (T1003.001, T1046, T1059.005,
  T1078.004, T1110.003, T1219.002, T1490, T1528, T1564.008, T1566.002, T1567.002, T1621; Pack 2 adds T1071.001, T1098.005, T1105, T1110.001, T1114.003, T1133, T1140; Pack 3 adds T1078.004, T1528, T1550.001, T1550.004, T1552.001, T1566.004, T1657; Pack 4 adds T1036.004, T1036.005, T1053.005, T1055, T1059.004, T1176.001, T1204.004, T1539, T1546.003, T1547.001, T1553.001, T1555.001, T1555.003, T1564.008, T1685).
- One alert echoes PROMPTFLUX-style behavior reported by Google Threat Intelligence Group (Nov 2025); see the
  [Agentic Intrusion trainer](../agentic-intrusion/) for the full case and sources.

## Build

`BUILD_ID: HUNT-20261209-1124Z · ATT&CK v20.1` · `Packs 2–3, chaos mode and Investigate tab added 2026-12-07; Pack 4 added 2026-12-09`

Built by **Theodore "Ted" Gransbury** · [github.com/grumby42](https://github.com/grumby42) ·
[linkedin.com/in/tgransbury](https://www.linkedin.com/in/tgransbury). Assembled with AI assistance (Claude).
Independent educational project; not affiliated with any vendor. MIT licensed (see [`LICENSE`](../LICENSE)).
