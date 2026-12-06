# Agentic Intrusion — build-a-range (hands-on next step)

The trainer builds the *how to think*. This builds the *hands-on*: you generate the **telemetry patterns** the
detection plays look for, using harmless stand-ins, and then hunt them in your own logs.

> **Difficulty: Easy–medium.** **Compute: one Windows VM + one Linux VM (or your existing ESXi range).**
> **Cost: $0** (an AI API free tier is optional).
> **Fidelity: medium. You reproduce the *shapes* in the logs, not the campaigns.**

## Emulation boundary (read first)

- **No malware, no self-modifying code, no offensive AI agent.** You will not build or run anything that
  rewrites itself, evades antivirus, or attacks a system.
- **Everything targets your own lab VMs.** Never scan or authenticate against anything you don't own.
- **Synthetic artifacts only.** Use the stand-in names below, not names from the reports. Pull real IOCs from the
  Anthropic and GTIG reports (linked in the [README](README.md)) if you need them for a real hunt.

---

## What you'll need (all free)

- A **Windows VM** with **Sysmon** (SwiftOnSecurity or Olaf Hartong config) for process, network and file events.
- A **Linux VM** to act as the "source" for tempo tests, and as a small database host (PostgreSQL or MariaDB with
  query logging on).
- A log viewer: **Wazuh** or **Elastic Security** (free, self-hosted), or just Event Viewer plus `jq`.
- Optional: a free-tier AI API key you control, for Lab 1's "real call" variant.

---

## Lab 1 — The wrong caller (D1)

1. On the Windows VM, create a harmless `caller_example.vbs` that makes one HTTPS request to a **benign** URL
   (for example `https://example.com`). Run it with `wscript.exe`.
2. Optional "real call" variant: point the request at an AI API you control, with a prompt like
   "reply with the word OK." Nothing about evasion, nothing that writes code.
3. Find the event in Sysmon (Event ID 3, network connection) and confirm the **process name is wscript.exe**.
4. Compare it with a browser visiting the same host. Write D1 so it fires on the first and not the second.

## Lab 2 — Persistence and spread shapes (D2)

1. Have a harmless script copy a text-only `note_example.vbs` (containing just a comment) into your user's Startup
   folder, onto a USB stick (or a mounted virtual disk), and onto a test share.
2. Change one comment line between copies so each copy has a **different hash**.
3. Hunt with D2: count distinct hashes per writing process per hour. Then clean up all copies.

## Lab 3 — Tempo and pauses (D3)

1. From the Linux VM, run `nmap` against **your Windows VM only** with an aggressive timing template. That's
   burst 1.
2. Wait 20–40 minutes. Then run a narrow, targeted scan of two ports. That's burst 2.
3. In NetFlow or firewall logs, find both bursts and the gap. Then run your **legitimate** scheduled jobs and see
   how many false positives D3 produces before you baseline.

## Lab 4 — Credentials and invented accounts (D4, D5)

1. Create a test service account and a few services that authenticate against it (SMB share, a local web app,
   SSH on the Linux VM).
2. From one source, try the account on every service within 60 seconds. That's D4.
3. Try three usernames that have never existed in your lab directory. That's D5.

## Lab 5 — First-ever reads (D6)

1. Give a test service account read access to a small database with a table of fake records.
2. Run a normal daily query for a week of simulated history, then run schema listing followed by full reads of
   every table.
3. Hunt with D6 against your baseline.

---

## Fidelity tiers

| Tier | What you reproduce | What you don't |
|---|---|---|
| **High** | Process-attributed AI-API calls, Startup/USB/share writes, D4/D5 auth patterns | The malware's real code and evasion |
| **Medium** | Burst-pause tempo shapes, first-ever DB reads | An actual agent's decision-making |
| **None (by design)** | — | Self-modification, exploitation, real exfiltration |

When you finish, run the trainer's **case log** with your lab findings and export the JSON. That's a portfolio
artifact you can show in an interview.
