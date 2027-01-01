# Email analysis reference

A source-cited desk reference for working email alerts and user reports as an MDR analyst. Unlike the trainers in
this repo it is not a walkthrough or a game: it is the page you keep open on shift.

**[Open the reference](index.html)** · single file, fully offline, no network calls, no telemetry. Works on a
phone, a tablet and a laptop, with search, a contents drawer, copy buttons on every template and a light or dark
theme.

**[Triage card](card.html)** — the five questions, the escalate-now list and the 20-minute cold-investigation method on one printable page.

**Build:** `HUNT-20270101-1917Z` · stamped `2027-01-01T19:17:05Z`

**[Open the investigation lab](practice.html)** · twelve synthetic emails to investigate cold against a 20-minute
clock. Four are plain, five are built so the easy checks pass, and three are legitimate mail that looks bad. Each
has the message as the recipient sees it, raw headers, lookups that stand in for your tools, a verdict and
severity to commit to, then a model answer, key findings to mark yourself against and a model ticket note.
Everything in it is invented training data.

## What is in it

1. Triage in five questions, a stop-and-escalate list, a timed method for investigating an email cold, and how long it should take
2. Message anatomy: envelope, From, Reply-To, Received
3. SPF, DKIM, DMARC (RFC 7489 and its 2026 replacement RFC 9989) and ARC, and what each result does not prove
4. Microsoft 365 header fields
5. Sublime: objects, verdicts, actions, user reports, hunts and what the Analyst role can do
6. Reading MQL
7. Sublime's open rules: logic, strengths and gaps, measured on the public repository
8. Attack patterns and the open rule that names each
9. After the click: scoping, evidence clocks, containment for Microsoft 365 and Google Workspace, what was read, payment fraud
10. Safe handling of links and files, and a lookup toolbox
11. Ticket notes, client messages and recommendations tied to findings
12. Frameworks and notification clocks
13. ATT&CK map (v20.2)
14. Learning resources with cost, time and level
15. Upgrade queue

## How it was checked

- Every factual statement links to its source. Sources were fetched and read on 2026-12-30 and are listed, with
  what was and was not read, at the bottom of the page.
- Working practice and inference are labelled **practice** or **analysis** so they cannot be mistaken for sourced
  fact.
- Three independent review passes (email-standards specialist, SOC lead, DFIR investigator) fact-checked the first
  draft. Their corrections are applied. What they could not verify is listed in the page's upgrade queue.
- All example addresses, domains and IPs are synthetic. There are no real indicators.
- Sublime rule counts come from the public [sublime-rules](https://github.com/sublime-security/sublime-rules)
  repository (MIT, © Sublime Security) at commit `b4ce289`. ATT&CK IDs were checked against MITRE's Enterprise
  ATT&CK STIX data, version 20.2.

## Credit

Research credit belongs to the teams cited on the page: the IETF RFC authors, Sublime Security, Microsoft, Google,
MITRE, Huntress, Red Canary, the FBI IC3, NIST, CIS and others. This is a reference assembled from their published
work with AI assistance (Claude). It is not original threat research and is not affiliated with or endorsed by any
vendor named.
