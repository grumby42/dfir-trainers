# ClickFix — build-a-range (hands-on next step)

The trainer builds the *how to think*. This builds the *hands-on*: you produce the **telemetry patterns** the
plays in [DETECTIONS.md](DETECTIONS.md) look for, using harmless commands, then hunt them and practice the
clean-up.

> **Difficulty: Easy.** **Compute: one Windows VM (a Mac is optional).** **Cost: $0.**
> **Fidelity: medium. You reproduce the shapes in the logs, not the campaigns.**

## Emulation boundary (read first)

- **No malware and no real lure pages.** Every command below opens Calculator, writes a text file or fetches
  `https://example.com`.
- **Your own lab VM only.** Snapshot it first; revert when done.
- **Synthetic names only.** Use the stand-ins below, not names from the reports.

---

## What you'll need (all free)

- A **Windows VM** with **Sysmon** (SwiftOnSecurity or Olaf Hartong config) and **Sysinternals Autoruns**.
- Optional: **Atomic Red Team** (Invoke-AtomicRedTeam). Red Canary cites T1566.002 Atomic Test #1 (paste-and-run
  with encoded PowerShell launching calc.exe) and T1204.002 Atomic Test #12 (RunMRU abuse launching mshta) for
  emulating this technique. Read each test before running it.
- A log viewer: Event Viewer, or **Wazuh** / **Elastic Security** if you have them.

---

## Lab 1 — The paste (P1, P2)

1. Copy this into the clipboard, press **Win+R**, paste and press Enter:
   `powershell -w h -c "Start-Process calc.exe" # I am not a robot - Verification ID 1234`
2. Find the Sysmon Event ID 1: parent `explorer.exe`, child `powershell.exe`, the full command line.
3. Open `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` and find the entry, comment included.
4. Now open **Windows Terminal** (on Windows 11, Win+X then I), and paste this into its PowerShell tab:
   `powershell -w h -c "Start-Process calc.exe"`
   Confirm the new powershell.exe's parent is the **interactive powershell.exe**, whose parent is
   **WindowsTerminal.exe**, and that **RunMRU didn't change**. That's the gap the Terminal variant uses.
5. Find the paste in `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`, and, if you turned
   on script block logging, in PowerShell event 4104. Those are the Terminal path's equivalent of RunMRU.

## Lab 2 — The follow-on (P4) and the clean-up order

1. In an elevated PowerShell, plant three harmless footholds:
   ```
   New-ItemProperty -Path HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name LabSync -Value "notepad.exe"
   schtasks /Create /TN LabHealthCheck /SC MINUTE /MO 5 /TR "notepad.exe"
   Add-MpPreference -ExclusionPath "C:\LabExclusion"
   ```
2. Find all three: Sysmon 13 for the Run value; Security 4698 for the task (needs "Audit Other Object Access Events";
   the TaskScheduler/Operational log is disabled by default on many builds); Microsoft Defender Operational event 5007
   (configuration changed) and `Get-MpPreference` for the exclusion. Open **Autoruns** and find the first two there.
3. Clean up in the order the trainer teaches: export Autoruns and the task XML first (your evidence), then remove
   the task, the Run value and the exclusion and close any Notepad the task started, all in one go, then reboot and
   re-check Autoruns to confirm nothing came back.
   ```
   schtasks /Delete /TN LabHealthCheck /F
   Remove-ItemProperty -Path HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name LabSync
   Remove-MpPreference -ExclusionPath "C:\LabExclusion"
   ```
4. Write a short ticket note: what you found, the time of each removal, how you verified.

## Lab 3 — mshta and finger (P3, P5)

1. Run `mshta.exe https://example.com` (it opens a window showing the page; close it). Confirm P3's shape in Sysmon 1.
2. Copy `C:\Windows\System32\finger.exe` to `%TEMP%\fn.exe` and run `%TEMP%\fn.exe @example.com`. Confirm Sysmon
   Event ID 1 records the **OriginalFileName** as finger.exe even though the image name changed. Expect only a
   connection attempt on TCP 79 (example.com likely doesn't answer finger). Sysmon Event ID 3 may not appear: many
   configs include network events by image name, which the rename defeats. Windows Firewall doesn't log allowed
   connections unless you turn that on.

## Lab 4 (optional, Mac) — the shapes, not the stealer

1. In Terminal: `xattr -l ~/Downloads/<any downloaded file>` to see the quarantine attribute.
2. Copy a harmless file into `/tmp`, add a quarantine attribute with `xattr -w com.apple.quarantine "0081;00000000;Lab;" /tmp/lab.txt`,
   then remove it with `xattr -c /tmp/lab.txt`. Find the `xattr` process event in your Mac EDR or the unified log.
   **Do not** script password checks with `dscl`; reading about P6 is enough.

---

## Fidelity tiers

| Tier | What you get | What you don't |
|---|---|---|
| This range | Lineage, RunMRU, persistence and clean-up shapes | Real lures, real stealers, identity replay |
| + Atomic Red Team | Red Canary's emulation of paste-and-run and RunMRU abuse | Payload behavior beyond the test |
| + identity lab (Entra test tenant) | Sign-in and session logs to write P7 against | Cookie theft itself (don't build it) |
