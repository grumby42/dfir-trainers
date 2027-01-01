# Windows remediation reference

**[Open the page](index.html)** — a single-file, offline desk reference for live response on a Windows host:
what is running, where persistence hides, the cmd and PowerShell commands to find and remove each kind, clean-up
by infection type, what the EDR shells can do, verification, a ticket-note template and interview drills.

**[Remediation card](card.html)** — the order of work, the persistence checklist with one find and one remove command each, and the ClickFix evidence table; prints on two sides of one sheet.

**Build:** `HUNT-20270101-1917Z` · stamped `2027-01-01T19:17:05Z`

## What it covers

1. The order of work: contain, reset and revoke, scope, list every foothold, collect, remove in one window, verify, harden; clean versus reimage
2. Shell basics: cmd, PowerShell and EDR shells; registry hives and views; a command quick reference
3. Looking first: processes, parents, command lines, network connections, hashes and signatures
4. Persistence, one mechanism at a time: Run keys, Startup folder, scheduled tasks, services, WMI subscriptions,
   Winlogon, IFEO, AppInit, logon scripts, COM and DLL hijacks, BITS, accounts, browser extensions, antivirus
   exclusions, and an Autoruns sweep
5. Clean-up by infection type: paste-and-run, infostealer, remote-access tool, unauthorised remote-management
   software, browser extension, fileless persistence, hands-on-keyboard and ransomware
6. CrowdStrike and SentinelOne: remote shells, working backwards from an alert through process lineage, finding registry changes in event search, and telling true positives, benign true positives, false positives and false negatives apart
7. Verification and a remediation note template
8. Interview drills with model answers
9. Videos and labs that show the attacker and defender sides
10. ATT&CK map, upgrade queue and sources

## How it was checked

- Command syntax was taken from Microsoft Learn's command and cmdlet reference pages, each linked beside the
  command. The pages were read through a fetch tool that summarises them.
- ATT&CK IDs and names were checked by script against MITRE's Enterprise ATT&CK STIX data, v20.2.
- Link labels, in-page anchors, links into the email reference and table shapes were checked by script.
- **The commands were not run on a Windows machine.** That is item 1 in the page's upgrade queue.
- All hosts, users, paths and names in examples are synthetic.

Lines marked *practice* on the page are working practice or inference, not sourced facts.

## Credit

Built by Theodore "Ted" Gransbury with AI assistance (Claude). Research credit belongs to Microsoft, MITRE, CISA
and the vendors cited on the page. Not affiliated with or endorsed by any vendor named. MIT licence.

**Practice lab:** [`lab/`](lab/) plants harmless practice persistence on a throwaway Windows VM and grades the clean-up.
