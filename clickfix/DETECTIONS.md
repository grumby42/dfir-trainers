# Detection engineering appendix — ClickFix (paste-and-run)

> **How these detections are structured — the "play" schema.** Each starter below is a *detection play* in
> the sense of Bollinger, Enright & Valites, *Crafting the InfoSec Playbook* (O'Reilly) and Don Murdoch,
> *Blue Team Handbook: SOC, SIEM, and Threat Hunting Use Cases*: a reusable unit you author, tune, and hand
> off. Every play below fills all seven fields: **objective, hypothesis, data source, logic, known false
> positives, response, maintenance & trend.**

Starters, not drop-in rules. The pseudocode is tool-agnostic; field names follow common EDR/Sysmon usage. Lure
domains and payload hashes are deliberately absent: they change daily. Every play keys on a step the attacker
**needs**: the paste starting a shell, and the payload making itself stay or stealing something.

**Provenance:** P1–P3 and P5 come from detection guidance in Microsoft's ClickFix analysis (Aug 2025) and Red
Canary's Threat Detection Report. P4 and P6 come from behavior Microsoft reported (Feb 2026 CrashFix, Aug 2025
macOS chain, and the Mar 2026 Terminal campaign as covered by The Hacker News). P7 is **analyst inference**
about how session replay after cookie theft appears in identity logs.

Anchor rules to compare against: SigmaHQ's process-creation rules for suspicious PowerShell download cradles and
mshta with URLs (<https://github.com/SigmaHQ/sigma>). Red Canary cites Atomic Red Team tests T1566.002 #1 and
T1204.002 #12 for emulating paste-and-run (see [RANGE.md](RANGE.md)).

---

## P1 — Shell or LOLBin started from Explorer, or from a shell running under Windows Terminal, with download or encoded content

```
let content = @"(https?://|\biwr\b|\birm\b|\biex\b|Invoke-(WebRequest|RestMethod|Expression)|FromBase64String|-e(nc|ncodedcommand)?\s|-w(indowstyle)?\s+(h|hidden|1)\b|[0-9a-fA-F]{400,})";
let lolbins = dynamic(["powershell.exe","pwsh.exe","cmd.exe","mshta.exe","msiexec.exe","rundll32.exe","wscript.exe","curl.exe"]);
process_events
| where process_name in (lolbins) and command_line matches regex content
| where parent_name == "explorer.exe"                                            // Run box (and Explorer address bar)
     or (parent_name in ("powershell.exe","pwsh.exe","cmd.exe")
         and grandparent_name == "WindowsTerminal.exe")                          // Terminal: the paste runs in the
                                                                                  // interactive shell; key on what it starts
| project time, host, user, grandparent_name, parent_name, process_name, command_line
```
- **Objective:** catch the paste on Windows, through the Run box or Windows Terminal.
- **Hypothesis:** a shell or LOLBin with a URL, a download cradle or encoded content, started by Explorer or by a
  shell running under Windows Terminal, is a pasted command unless an admin or developer ran it for a known reason.
- **Data source:** EDR process events or Sysmon Event ID 1 (parent and, where your tool has it, grandparent). A
  paste into Terminal runs inside the already-open interactive shell, whose own command line is just
  `powershell.exe`, so also collect **PowerShell 4104** (script block logging) and the user's **PSReadLine history**
  (`%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`) for the Terminal path.
- **Known false positives:** IT staff running documented fixes from the Run box; developers and admins in Terminal
  (rarely with hex or encoded content); some vendor support scripts.
- **Response:** pull the process tree for 10 minutes after; check RunMRU (P2) or PSReadLine history; look for P4
  follow-ons; check what credentials the browser held.
- **Maintenance & trend:** baseline per role (IT and developers vs. everyone else). Watch **first-seen** command
  shapes and any spike across customers in the same week, which often means one lure site is busy. finger.exe is
  handled in P5 because its parent is usually cmd.exe and the copy is renamed.

## P2 — RunMRU entry that looks like a pasted command (corroborator)

```
registry_events
| where key_path has @"\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
| where value_data has_any ("powershell","mshta","curl","msiexec","cmd /c","http","iex","captcha","verif","robot","human")
| project time, host, user, value_name, value_data
```
- **Objective:** confirm the Run-box path and recover the exact text the user pasted.
- **Hypothesis:** a RunMRU value holding a LOLBin, a URL or CAPTCHA wording came from a ClickFix lure.
- **Data source:** Sysmon Event ID 13 or EDR registry telemetry; RunMRU in a live response or triage collection.
- **Known false positives:** admins' own Run-box history.
- **Response:** use the text to scope other hosts (same command, same URL).
- **Maintenance & trend:** treat as a **corroborator**, not a sole detector. Microsoft notes RunMRU isn't written if
  the command fails, and the Terminal and File Explorer variants don't use the Run box. For those, use PSReadLine
  history and 4104 (Terminal) and `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths` (File
  Explorer address bar; confirm in your lab what it records).

## P3 — mshta, or Explorer-launched msiexec, with an http(s) address

```
process_events
| where (process_name == "mshta.exe" and command_line has_any ("http://","https://"))
     or (parent_name == "explorer.exe" and process_name == "msiexec.exe" and command_line has_any ("http://","https://"))
```
- **Objective:** two narrow analytics Red Canary reports; it calls the mshta one among its "easiest and
  highest-converting."
- **Hypothesis:** mshta fetching from the web, or a user launching msiexec against a URL from Explorer, is malicious
  until shown otherwise.
- **Data source:** EDR process events / Sysmon 1.
- **Known false positives:** rare for mshta; occasional legitimate web installers for msiexec.
- **Response:** as P1.
- **Maintenance & trend:** near-zero baseline for mshta; any rise is worth a hunt.

## P4 — Persistence or defense changes within minutes of a P1 hit

```
let pastes = P1 | project host, user, t0=time;
union
 (registry_events | where key_path has @"\CurrentVersion\Run" and action == "set"),
 (scheduled_task_events | where action == "created"),
 (defender_events | where change has "exclusion" and action == "added"),
 (browser_extension_events | where action == "installed")
| join kind=inner pastes on host
| where time between (t0 .. t0 + 10m)
```
- **Objective:** confirm the payload landed and enumerate every foothold.
- **Hypothesis:** a Run value, scheduled task, Defender exclusion or new extension shortly after a P1 hit is the
  payload persisting (Microsoft reported a Run key and a 5-minute scheduled task for CrashFix, and scheduled
  tasks plus Defender exclusions for the Terminal campaign).
- **Data source:** EDR registry, task and Defender-configuration events; Security 4698; Sysmon 12/13.
- **Known false positives:** software installs that follow an admin's command; per-user updaters that write their own
  Run values and tasks (OneDrive, Teams, Chrome, Edge). Compare signer and path, not the name.
- **Response:** contain under the playbook, collect triage, then list every foothold; with the host isolated, kill the
  payload and remove its persistence in the same window, and confirm nothing was recreated.
- **Maintenance & trend:** track the time from paste to persistence; a shrinking gap means more automation in the
  kit.

## P5 — finger.exe making outbound connections

```
network_events | where process_name in ("finger.exe") or original_file_name == "finger.exe"
```
- **Objective:** catch the CrashFix technique of copying finger.exe to a new name and using it to fetch a script
  (Microsoft, Feb 2026).
- **Hypothesis:** finger traffic from a desktop is almost never legitimate today (analyst inference).
- **Data source:** EDR network events with original file name; firewall logs for TCP 79.
- **Known false positives:** essentially none on modern desktops; confirm with the customer.
- **Response:** as P1; Microsoft recommends restricting finger egress.
- **Maintenance & trend:** key on **original file name** or hash of the signed binary, because the copy is renamed.

## P6 — macOS: password checks and quarantine removal from a Terminal session

```
process_events (macOS)
| where (process_name == "dscl" and command_line has "-authonly")
     or (process_name == "xattr" and (command_line has "-c" or command_line has "-d com.apple.quarantine")
         and command_line has "/tmp/")
| where process_ancestry has "Terminal"        // in Terminal.app the shell's parent is login, so check ancestry
```
- **Objective:** catch the Atomic Stealer chain Microsoft described: repeated password prompts checked with
  `dscl . -authonly`, a download to /tmp, `sudo -S xattr -c`, then execution.
- **Hypothesis:** a script validating the user's password and stripping attributes from a /tmp file is a stealer.
  (Files fetched with curl usually carry no quarantine attribute; the `xattr -c` step is the attacker's safeguard,
  and still a useful tell.)
- **Data source:** macOS EDR process events (Endpoint Security framework) with process ancestry.
- **Known false positives:** rare; some admin scripts use `dscl` for account checks.
- **Response:** isolate; treat the password and keychain contents as stolen. The `dscl -authonly` command line
  contains the plaintext password, so **restrict access to and purge those telemetry records**.
- **Maintenance & trend:** watch for new Mac lures; the copied command differs from the Windows one shown on screen.

## P7 — Session replay after a stealer hit

```
let stealer_users = P1_or_P6_hits | distinct user;
signins
| where user in (stealer_users)
| join kind=inner (signins | summarize first_ip=arg_min(time, ip), first_device=arg_min(time, device_id) by session_id) on session_id
| where ip != first_ip and (device_id != first_device or isempty(device_id))
| where not(ip_asn in (<your secure web gateway / VPN / private-relay ASNs>))
```
- **Objective:** link a ClickFix host to the identity takeover that follows.
- **Hypothesis:** for a user with a stealer hit, the same session ID showing up from a new IP and a different or
  unknown device is cookie replay (analyst inference; ATT&CK T1550.004).
- **Data source:** identity provider sign-in logs with session IDs and device IDs; EDR for the paste. "MFA satisfied
  by claim in the token" appears on most ordinary single-sign-on sign-ins, so it supports the story but isn't a
  signal by itself. Entra ID Protection's anomalous-token detection is a related signal where licensed.
- **Known false positives:** secure web gateway and VPN exit IPs (Zscaler, Netskope, Cloudflare WARP, iCloud Private
  Relay) are classed as hosting or anonymizer ranges; allowlist them by ASN. Users moving between networks on the
  same managed device.
- **Response:** revoke sessions, reset password from a clean device, review mailbox rules and recent activity.
- **Maintenance & trend:** count stealer hits that end with no identity follow-up; that number should be zero.

---

## Baseline and tune

1. Run P1–P3 for two weeks in report-only mode; record who runs commands from the Run box and Terminal.
2. Exclude by **role and command shape**, not by user name alone.
3. Promote P3, P5 and P6 first (near-zero baselines), then P1 with exclusions, then P4 and P7 as correlations.
