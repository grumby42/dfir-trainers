# Remediation practice lab

One command turns a throwaway Windows VM or Windows Sandbox into a graded clean-up exercise.
Open **[index.html](https://grumby42.github.io/dfir-trainers/remediation/lab/)** for the quick-start guide.

**Build:** `HUNT-20270101-1921Z` · stamped `2027-01-01T19:21:01Z`

| File | What it does |
|---|---|
| `Preflight-Lab.ps1` | Read-only. Checks the machine, syntax-checks the other scripts with the local PowerShell parser, and with `-ReferenceCommands` tests the reference's read-only commands |
| `Plant-Lab.ps1` | Plants up to fifteen harmless practice footholds and the evidence that goes with them. Refuses to run off a lab VM |
| `Check-Lab.ps1` | Read-only grader. `-ShowHints` points each open item to a section of the remediation reference |
| `Reset-Lab.ps1` | Removes everything; doubles as the answer key |
| `RemediationLab.wsb` | Windows Sandbox configuration: networking off, `C:\Lab` mapped read-only |

**Not yet run on Windows.** The scripts passed a PowerShell grammar check on Linux only. Training use on a
disposable lab machine only. Every payload just appends a line to `C:\LabMarker\beacon.log`.
