# Persistence reference — where it hides, what shows it, how to remove it

A quick reference for analysts who find one persistence entry and need to find the rest. Practice it on real lab
data in the [SOC Workstation](soc-workstation/) (Run key, scheduled task and WMI subscription incidents, each with a
remediation step) and on synthetic alerts in [Alert Queue Pack 4](alert-queue/).

ATT&CK IDs were checked against MITRE ATT&CK v20.1. Event IDs are Windows Security, System and Sysmon event IDs
with Sysmon's default meanings; what your EDR calls them will differ. **Sysinternals Autoruns** lists most Windows
entries below in one view.

## Windows

| Mechanism | Where it lives | What shows it | ATT&CK |
|---|---|---|---|
| Run / RunOnce keys | `HKCU` and `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` (and `RunOnce`) | Sysmon 13 (registry value set); Autoruns | T1547.001 |
| Startup folder | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` and the all-users equivalent | Sysmon 11 (file created); Autoruns | T1547.001 |
| Scheduled task | Task Scheduler; task files in `C:\Windows\System32\Tasks` | Security 4698 (created, includes the task XML); TaskScheduler/Operational 106 | T1053.005 |
| Windows service | `HKLM\SYSTEM\CurrentControlSet\Services` | System 7045; Security 4697 | T1543.003 |
| WMI event subscription | `root\subscription`: an `__EventFilter`, a consumer and a binding | Sysmon 19 (filter), 20 (consumer), 21 (binding); WMI-Activity/Operational 5861 | T1546.003 |
| Winlogon Shell / Userinit | `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon` | Sysmon 13 on those values | T1547.004 |
| Image File Execution Options debugger | `...\Image File Execution Options\<program>\Debugger` | Sysmon 13 | T1546.012 |
| Accessibility features | Replaced or redirected `sethc.exe`, `utilman.exe` and similar | File hash change; IFEO entries for them | T1546.008 |
| COM hijack | `HKCU\Software\Classes\CLSID\{...}\InprocServer32` | Sysmon 12/13 under `HKCU\Software\Classes` | T1546.015 |
| DLL hijack or side-load | A signed program loading a DLL from a user-writable folder | Sysmon 7 (image loaded): unsigned DLL beside a signed EXE | T1574.001 |
| Browser extension | Browser profile; forced-install policy keys | New extension ID; policy registry changes | T1176.001 |
| BITS job | BITS queue | Bits-Client/Operational log; `bitsadmin /list /allusers` | T1197 |
| New account | Local SAM or Active Directory | Security 4720 (created); 4732 (added to a local group) | T1136 |
| Remote access tool | Installed service plus its outbound connections | New service (7045) and connections to an unapproved vendor | T1219 |
| Logon script | `HKCU\Environment\UserInitMprLogonScript` | Sysmon 13 | T1037.001 |

## Cloud and Microsoft 365

| Mechanism | Where it lives | What shows it | ATT&CK |
|---|---|---|---|
| OAuth app consent | A user or admin consents to an app that then holds tokens to their data | Entra audit log ("Consent to application"); enterprise app permissions | T1528 |
| Admin role assignment | A new or existing account given a directory admin role | Entra audit log ("Add member to role") | T1098.003 |
| Added app credentials | Credentials or certificates added to an app or service principal | Entra audit log | T1098.001 |
| New MFA device | A device or method registered to the user | Entra audit log ("user registered security info") | T1098.005 |
| Mail forwarding or hiding rules | Inbox rules and forwarding settings | Unified audit log (New-InboxRule, Set-Mailbox) | T1114.003, T1564.008 |

## Linux and macOS

| Mechanism | Where it lives | What shows it | ATT&CK |
|---|---|---|---|
| cron | `/etc/crontab`, `/etc/cron.*`, `/var/spool/cron` | auditd file watches; cron logs | T1053.003 |
| systemd service | `/etc/systemd/system`, `~/.config/systemd/user` | New unit files; `systemctl list-unit-files` | T1543.002 |
| Shell profile | `.bashrc`, `.bash_profile`, `.zshrc`, `/etc/profile.d` | File changes in those paths | T1546.004 |
| SSH key | `~/.ssh/authorized_keys` | File changes; new key fingerprints | T1098.004 |
| macOS LaunchAgent / LaunchDaemon | `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons` | New plist files | T1543.001, T1543.004 |

## Two things the lab data shows

From the OTRF recordings used in the SOC Workstation (Empire's persistence modules):

- **The trigger and the code are often stored apart.** In the Run key and scheduled task cases, each trigger starts PowerShell
  that reads its script from a separate registry value (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Debug` and
  `HKLM\SOFTWARE\Microsoft\Network\debug`). Deleting only the trigger leaves the code in place. (The WMI consumer
  carries its payload inline.)
- **Persistence can wait.** The WMI filter fires only when system uptime is between 240 and 325 seconds. A check
  made right after a reboot sees nothing.

## Response order

1. **Contain what's confirmed, now.** Under the agreed playbook (or with the customer's approval), isolate the host,
   disable or contain accounts the attacker used, and revoke sessions and reset passwords from a clean device.
2. **Preserve evidence.** Collect a triage package before changing anything: memory, event logs, an Autoruns export,
   task XML, a `root\subscription` export. Killing processes destroys what's in memory.
3. **Scope.** Search every host for the same trigger name, payload location, hash and C2 before eradication, so
   cleaning one machine doesn't miss the others. A C2 address in a private range means another internal host is
   compromised: contain and investigate it.
4. **List every entry.** Attackers often set more than one. Microsoft's CrashFix reporting shows a Run key in one
   chain and a scheduled task in post-compromise chains. Check Autoruns, tasks, services, WMI, extensions and
   Defender exclusions.
5. **Eradicate in one window.** With the host isolated, suspend or kill the payload and remove every persistence entry
   and stored payload together, so nothing restarts what you killed or rewrites what you removed. For a SYSTEM-level
   implant, recommend reimaging; manual clean-up only if the customer declines.
6. **Verify.** Reboot, wait long enough for delayed triggers, confirm no removed entry came back, and watch the host
   for 24 to 72 hours.
7. **Close the loop.** Find and close the initial access route; block the indicators fleet-wide; send the customer a
   summary with what was removed, how it was verified and the residual risk; record each action with its time and
   approver.

Sources: MITRE ATT&CK (<https://attack.mitre.org/>); OTRF Security-Datasets (<https://github.com/OTRF/Security-Datasets>,
MIT); Microsoft Threat Intelligence on CrashFix (5 Feb 2026,
<https://www.microsoft.com/en-us/security/blog/2026/02/05/clickfix-variant-crashfix-deploying-python-rat-trojan/>);
Sysinternals Autoruns (<https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns>).
