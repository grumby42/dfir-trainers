# Sources and reading list

Where the cases and alerts in this repo come from, and where to keep learning. Everything listed here is
public. **Nothing in this repo uses TLP:GREEN, TLP:AMBER or TLP:RED material**, and nothing should.

## Sharing rules (Traffic Light Protocol 2.0)

| Label | Who may see it | Use in this repo |
|---|---|---|
| TLP:CLEAR | Anyone | Yes, with citation |
| TLP:GREEN | Your community (e.g. ISAC members), not the public | No. Personal learning only |
| TLP:AMBER / AMBER+STRICT | Your organization (and its clients, for AMBER) | No |
| TLP:RED | Named recipients only | No |

Reference: [FIRST TLP 2.0](https://www.first.org/tlp/).

## Government advisories (public)

- [CISA Cybersecurity Advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) — joint advisories with TTPs, ATT&CK mappings and mitigations. Used here: [AA23-320A Scattered Spider](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a), [AA25-071A Medusa](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a), AA25-239A (Salt Typhoon).
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- FBI FLASH and PIN alerts via [IC3](https://www.ic3.gov/) (check each document's TLP marking)
- Allied national cyber centers: UK NCSC, Canada's Cyber Centre, Australia's ASD/ACSC ([Scattered Spider advisory](https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/scattered-spider))
- HHS HC3 threat profiles (some marked TLP:CLEAR)

## Intrusion write-ups and root-cause analysis

- [The DFIR Report](https://thedfirreport.com/) — full intrusion timelines down to commands
- Cyber Safety Review Board reports (Log4j, Lapsus$, Microsoft cloud email intrusion); still public
- Used in the ClickFix trainer and Alert Queue Pack 4: Microsoft Threat Intelligence on [ClickFix](https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique) (Aug 2025) and [CrashFix](https://www.microsoft.com/en-us/security/blog/2026/02/05/clickfix-variant-crashfix-deploying-python-rat-trojan/) (Feb 2026); Red Canary's [Malicious Copy and Paste](https://redcanary.com/threat-detection-report/techniques/malicious-copy-and-paste/); RH-ISAC's [ClickFix landscape](https://rhisac.org/threat-intelligence/current-clickfix-threat-landscape-developments/) (Jul 2026, public page); news coverage of Microsoft's [Windows Terminal](https://thehackernews.com/2026/03/microsoft-reveals-clickfix-campaign.html) (Mar 2026) and [browser-cache](https://cybersecuritynews.com/clickfix-fake-captcha-attack/) (Oct 2026) campaign posts.
- Used in Alert Queue Pack 3: Google Threat Intelligence Group reports on [UNC6040](https://cloud.google.com/blog/topics/threat-intelligence/voice-phishing-data-extortion) and [UNC6395](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift).
- Vendor threat research: Microsoft Threat Intelligence, Google Threat Intelligence Group / Mandiant, Unit 42, Talos, Red Canary, Huntress, Elastic Security Labs, Sophos
- Annual reports: Verizon DBIR, Mandiant M-Trends, Red Canary Threat Detection Report, Sophos Active Adversary
- [SANS Internet Storm Center diaries](https://isc.sans.edu/) — short analyst write-ups
- Official breach disclosures: SEC 8-K Item 1.05 filings, the HHS OCR breach portal, state attorney-general breach lists

## Living off the land

- [LOLBAS](https://lolbas-project.github.io/) (Windows binaries) · [LOLRMM](https://lolrmm.io/) (remote management tools) · [LOLDrivers](https://www.loldrivers.io/) · [GTFOBins](https://gtfobins.github.io/) (Linux)

## Detections and test data

- [SigmaHQ](https://github.com/SigmaHQ/sigma) · [MITRE CAR](https://car.mitre.org/) · [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- **Used in this repo:** [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT) powers the SOC Workstation cases: Windows Sysmon and Security logs (including Empire's Run key, scheduled task and WMI persistence recordings), Sysmon for Linux and auditd (Log4Shell), Zeek (LSASS campaign 03), AWS CloudTrail (EC2 proxy to S3), and the audit-policy tampering, Exchange ProxyLogon, RDP Task Manager LSASS dump and APT Simulator Cobalt Strike recordings.
- Facts behind those four cases: Microsoft, [HAFNIUM targeting Exchange Servers with 0-day exploits](https://www.microsoft.com/en-us/security/blog/2021/03/02/hafnium-targeting-exchange-servers/) (CVE-2021-26855 SSRF, CVE-2021-27065 file write, web-shell folders, HttpProxy and ECP log checks); Microsoft Learn, [auditpol clear](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-clear); WA Cyber Security Unit, [S0154 Cobalt Strike named pipes](https://soc.cyber.wa.gov.au/guidelines/TTP_Hunt/ADS_forms/S0154-CobaltStrike-NamedPipe/) (MSSE-x-server default format); [Nextron Systems APT Simulator](https://github.com/NextronSystems/APTSimulator) (the tool behind the OTRF recording).
- Practice datasets: Splunk Boss of the SOC (BOTS), [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets), [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) (PCAPs with exercises)

## Console design references (public announcements)

The SOC Workstation v2 layout follows features vendors have described publicly; nothing is copied from their products.

- SentinelOne: [Purple AI agentic investigation for all customers](https://www.sentinelone.com/press/sentinelone-opens-purple-ai-agentic-investigation-to-all-customers-bringing-frontier-ai-directly-into-the-soc/) (June 2026: verdicts with an auditable evidence chain, adjustable human-in-the-loop), [Wayfinder Frontier AI Services](https://www.sentinelone.com/press/sentinelone-unveils-wayfinder-ai/) (April 2026)
- CrowdStrike: [Next evolution of the agentic SOC](https://crowdstrike.com/en-us/blog/crowdstrike-delivers-next-evolution-of-agentic-soc) (Sept 2026: specialist agents converging on a verdict, approval steps in Charlotte Agentic SOAR), [Agentic Security Workforce](https://ir.crowdstrike.com/news-releases/news-release-details/crowdstrike-unleashes-agentic-security-workforce-transform) (Sept 2025)

## Using personal blogs

Read them, cite them, summarize in your own words, link back. Don't copy posts into this repo: they're
copyrighted. Prefer RSS feeds and respect robots.txt.

## Frameworks

[MITRE ATT&CK](https://attack.mitre.org/) (this repo is checked against v20.1) · [MITRE ATLAS](https://atlas.mitre.org/) · [NIST SP 800-61r3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) · [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)
