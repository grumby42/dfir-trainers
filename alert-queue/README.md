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

## Accuracy

- **Every** customer, host, user, IP address (RFC 5737 documentation ranges), domain (`.example` / `.test`) and
  hash is invented. **No real indicators of compromise.**
- Tool output is generic ("EDR," "email security") and doesn't reproduce any vendor's console.
- ATT&CK technique IDs on true positives are verified against **MITRE ATT&CK v20.1** (T1003.001, T1046, T1059.005,
  T1078.004, T1110.003, T1219.002, T1490, T1528, T1564.008, T1566.002, T1567.002, T1621).
- One alert echoes PROMPTFLUX-style behavior reported by Google Threat Intelligence Group (Nov 2025); see the
  [Agentic Intrusion trainer](../agentic-intrusion/) for the full case and sources.

## Build

`BUILD_ID: HUNT-20261207-1625Z · ATT&CK v20.1` · `STAMP_UTC: 2026-12-07T16:25Z`

Built by **Theodore "Ted" Gransbury** · [github.com/grumby42](https://github.com/grumby42) ·
[linkedin.com/in/tgransbury](https://www.linkedin.com/in/tgransbury). Assembled with AI assistance (Claude).
Independent educational project; not affiliated with any vendor. MIT licensed (see [`LICENSE`](../LICENSE)).
