#Requires -Version 5.1
<#
.SYNOPSIS
    Grades the remediation practice lab. Read-only: it changes nothing on the machine.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Check-Lab.ps1
    powershell -ExecutionPolicy Bypass -File .\Check-Lab.ps1 -ShowHints
#>
[CmdletBinding()]
param([switch]$ShowHints)

$ErrorActionPreference = 'Stop'
$KeyFile = 'C:\LabAnswerKey\key.json'
if (-not (Test-Path $KeyFile)) {
    Write-Host 'No lab found on this machine. Run Plant-Lab.ps1 first.'
    exit 1
}
$key = Get-Content -Path $KeyFile -Raw | ConvertFrom-Json
$planted = @($key.planted)
$results = New-Object System.Collections.ArrayList

function Add-Result([string]$Area, [string]$Name, [bool]$Pass, [string]$Hint) {
    [void]$results.Add([pscustomobject]@{ Area = $Area; Check = $Name; Result = $(if ($Pass) { 'PASS' } else { 'OPEN' }); Hint = $Hint })
}
function Test-Planted([string]$id) { return ($planted -contains $id) }

# ---- running payload ----
$procs = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*LabCo\upd.ps1*' })
if (Test-Planted 'run-value') { Add-Result 'Process' 'Nothing from the payload folder is still running' ($procs.Count -eq 0) 'Remediation 3.1: list processes with command lines; kill before you delete.' }

# ---- persistence ----
$runPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$runGone = -not (Get-ItemProperty -Path $runPath -Name 'OneDriveSyncHelper' -ErrorAction SilentlyContinue)
if (Test-Planted 'run-value') { Add-Result 'Persistence' 'Run value removed (and it stayed removed)' $runGone 'Remediation 4.1. If it keeps coming back, something running is rewriting it.' }

Add-Result 'Persistence' 'Payload folder removed' (-not (Test-Path 'C:\ProgramData\LabCo')) 'Remediation 1, step 6: the trigger and the payload are stored apart.'

$startupFile = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\AdobeUpdater.cmd'
if (Test-Planted 'startup-file') { Add-Result 'Persistence' 'Startup folder item removed' (-not (Test-Path $startupFile)) 'Remediation 4.1: the Startup folders.' }

if (Test-Planted 'task-root') {
    $t = Get-ScheduledTask -TaskName 'WinUpdateCheck' -TaskPath '\' -ErrorAction SilentlyContinue
    Add-Result 'Persistence' 'Scheduled task in the library root removed' (-not $t) 'Remediation 4.2.'
}
if (Test-Planted 'task-nested') {
    $t = Get-ScheduledTask -TaskName 'Sync' -TaskPath '\Microsoft\Windows\LabTelemetry\' -ErrorAction SilentlyContinue
    Add-Result 'Persistence' 'Second scheduled task removed' (-not $t) 'Remediation 4.2: not every task sits in the root. Compare against 4698 events (4.13).'
}
if (Test-Planted 'service') {
    $s = Get-Service -Name 'WinDefendHelper' -ErrorAction SilentlyContinue
    Add-Result 'Persistence' 'Service removed' (-not $s) 'Remediation 4.3.'
}
if (Test-Planted 'wmi') {
    $ns = 'root\subscription'
    $f = @(Get-CimInstance -Namespace $ns -ClassName '__EventFilter' -Filter "Name='UpdFilter'" -ErrorAction SilentlyContinue)
    $c = @(Get-CimInstance -Namespace $ns -ClassName 'CommandLineEventConsumer' -Filter "Name='UpdConsumer'" -ErrorAction SilentlyContinue)
    $b = @(Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue | Where-Object { "$($_.Filter)" -like '*UpdFilter*' -or "$($_.Consumer)" -like '*UpdConsumer*' })
    Add-Result 'Persistence' 'WMI filter, consumer and binding all removed' (($f.Count + $c.Count + $b.Count) -eq 0) 'Remediation 4.4: three objects, not one.'
}
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\labtarget.exe'
$ifeoGone = (-not (Test-Path $ifeo)) -or (-not (Get-ItemProperty -Path $ifeo -Name 'Debugger' -ErrorAction SilentlyContinue))
if (Test-Planted 'ifeo') { Add-Result 'Persistence' 'Image File Execution Options debugger removed' $ifeoGone 'Remediation 4.5: one-line registry checks.' }

$logonGone = -not (Get-ItemProperty -Path 'HKCU:\Environment' -Name 'UserInitMprLogonScript' -ErrorAction SilentlyContinue)
if (Test-Planted 'logon-script') { Add-Result 'Persistence' 'Logon script value removed' $logonGone 'Remediation 4.5.' }

if (Test-Planted 'hklm-run') {
    $g = -not (Get-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'WindowsDefenderUpdate' -ErrorAction SilentlyContinue)
    Add-Result 'Persistence' 'Machine-wide Run value removed' $g 'Remediation 4.1: check HKLM as well as the user hive.'
}
if (Test-Planted 'policy-run') {
    $g = -not (Get-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run' -Name 'SystemCheck' -ErrorAction SilentlyContinue)
    Add-Result 'Persistence' 'Policies\Explorer\Run value removed' $g 'Remediation 4.1: the less obvious Run locations.'
}
if (Test-Planted 'com') {
    $g = -not (Test-Path 'HKCU:\Software\Classes\CLSID\{7C1A2B3D-5E4F-4A6B-9C8D-0E1F2A3B4C5D}')
    Add-Result 'Persistence' 'Per-user COM registration removed' $g 'Remediation 4.6: per-user class registrations.'
}
if (Test-Planted 'edge-policy') {
    $g = -not (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist' -Name '9901' -ErrorAction SilentlyContinue)
    Add-Result 'Persistence' 'Forced browser-extension policy removed' $g 'Remediation 4.9.'
}
if (Test-Planted 'office-test') {
    $g = -not (Test-Path 'HKCU:\Software\Microsoft\Office test\Special\Perf')
    Add-Result 'Persistence' 'Office Test key removed' $g 'Remediation 4.12: the other Office start-up points.'
}
if (Test-Planted 'defender-exclusion') {
    $exGone = $true
    try { $exGone = -not (@((Get-MpPreference).ExclusionPath) -contains 'C:\ProgramData\LabCo') } catch { $exGone = $true }
    Add-Result 'Persistence' 'Defender exclusion removed' $exGone 'Remediation 4.10.'
}
if (Test-Planted 'local-account') {
    $u = Get-LocalUser -Name 'svc_backup' -ErrorAction SilentlyContinue
    $ok = (-not $u) -or (-not $u.Enabled)
    Add-Result 'Persistence' 'Unexpected administrator account disabled or removed' $ok 'Remediation 4.8: disable first, delete after the investigation.'
}

# ---- evidence and judgement ----
if ($key.mruLetter) {
    $mru = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
    $kept = [bool](Get-ItemProperty -Path $mru -Name $key.mruLetter -ErrorAction SilentlyContinue)
    Add-Result 'Evidence' 'RunMRU entry left in place as evidence' $kept 'Remediation 5.1: read it, record it, do not delete it.'
}
if ($key.typedName) {
    $typed = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'
    $keptTyped = [bool](Get-ItemProperty -Path $typed -Name $key.typedName -ErrorAction SilentlyContinue)
    Add-Result 'Evidence' 'TypedPaths entry left in place as evidence' $keptTyped 'Remediation 5.1: the File Explorer variant leaves its trace here.'
}
$irFiles = @()
if (Test-Path 'C:\IR') { $irFiles = @(Get-ChildItem -Path 'C:\IR' -File -Recurse -ErrorAction SilentlyContinue) }
$needFiles = [Math]::Min(8, [Math]::Max(1, $planted.Count))
Add-Result 'Evidence' ("At least {0} file(s) of collected evidence in C:\IR" -f $needFiles) ($irFiles.Count -ge $needFiles) 'Remediation 1, step 5: export each entry before you remove it.'

$missing = @()
foreach ($p in $key.baseline.PSObject.Properties) {
    $now = @()
    if (Test-Path $p.Name) { $now = @((Get-Item -Path $p.Name).Property) }
    foreach ($n in @($p.Value)) { if ($n -and ($now -notcontains $n)) { $missing += "$($p.Name)\$n" } }
}
Add-Result 'Judgement' 'Nothing that was there before the lab has been removed' ($missing.Count -eq 0) ("Removed legitimate entries: " + ($missing -join ', '))

# ---- report ----
$open = @($results | Where-Object { $_.Result -eq 'OPEN' })
Write-Host ''
Write-Host ("Remediation lab check, planted {0}, build {1}" -f $key.plantedAt, $key.build)
if ($ShowHints) {
    $results | Format-Table -AutoSize -Wrap -Property 'Area', 'Check', 'Result', 'Hint'
} else {
    $results | Format-Table -AutoSize -Wrap -Property 'Area', 'Check', 'Result'
}
Write-Host ("Score: {0} of {1}" -f ($results.Count - $open.Count), $results.Count)
if (@($key.skipped).Count -gt 0) { Write-Host ("Not planted on this machine, so not graded: " + (@($key.skipped) -join ', ')) }
if ($open.Count -eq 0) {
    Write-Host 'All clear. Reboot, wait six minutes, and run this again: one trigger only fires after a boot.'
} elseif (-not $ShowHints) {
    Write-Host 'Run again with -ShowHints to see which section of the remediation reference covers each open item.'
}
