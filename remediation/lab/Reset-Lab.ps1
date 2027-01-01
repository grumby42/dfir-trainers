#Requires -Version 5.1
<#
.SYNOPSIS
    Removes everything Plant-Lab.ps1 created. Also serves as the answer key: read it after you finish.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Reset-Lab.ps1
#>
[CmdletBinding()]
param([switch]$KeepEvidenceFolder)

$ErrorActionPreference = 'Continue'
function Say([string]$m) { Write-Host "[reset] $m" }

# 1. Kill the running payload first, or it rewrites the Run value.
Get-CimInstance -ClassName Win32_Process -Filter "Name='powershell.exe'" |
    Where-Object { $_.CommandLine -like '*LabCo\upd.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

# 2. Start-up entries.
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'OneDriveSyncHelper' -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\AdobeUpdater.cmd') -Force -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKCU:\Environment' -Name 'UserInitMprLogonScript' -ErrorAction SilentlyContinue
Remove-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\labtarget.exe' -Recurse -Force -ErrorAction SilentlyContinue

Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'WindowsDefenderUpdate' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run' -Name 'SystemCheck' -ErrorAction SilentlyContinue
Remove-Item -Path 'HKCU:\Software\Classes\CLSID\{7C1A2B3D-5E4F-4A6B-9C8D-0E1F2A3B4C5D}' -Recurse -Force -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist' -Name '9901' -ErrorAction SilentlyContinue
Remove-Item -Path 'HKCU:\Software\Microsoft\Office test\Special\Perf' -Recurse -Force -ErrorAction SilentlyContinue

# 3. Scheduled tasks.
Unregister-ScheduledTask -TaskName 'WinUpdateCheck' -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'Sync' -TaskPath '\Microsoft\Windows\LabTelemetry\' -Confirm:$false -ErrorAction SilentlyContinue
& schtasks.exe /Delete /TN '\Microsoft\Windows\LabTelemetry' /F 2>$null | Out-Null

# 4. Service.
if (Get-Service -Name 'WinDefendHelper' -ErrorAction SilentlyContinue) {
    Stop-Service -Name 'WinDefendHelper' -Force -ErrorAction SilentlyContinue
    & sc.exe delete WinDefendHelper | Out-Null
}

# 5. WMI subscription: binding, then consumer, then filter.
$ns = 'root\subscription'
Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue |
    Where-Object { "$($_.Filter)" -like '*UpdFilter*' -or "$($_.Consumer)" -like '*UpdConsumer*' } |
    Remove-CimInstance -ErrorAction SilentlyContinue
Get-CimInstance -Namespace $ns -ClassName 'CommandLineEventConsumer' -Filter "Name='UpdConsumer'" -ErrorAction SilentlyContinue | Remove-CimInstance -ErrorAction SilentlyContinue
Get-CimInstance -Namespace $ns -ClassName '__EventFilter' -Filter "Name='UpdFilter'" -ErrorAction SilentlyContinue | Remove-CimInstance -ErrorAction SilentlyContinue

# 6. Defender exclusion and the local account.
try { Remove-MpPreference -ExclusionPath 'C:\ProgramData\LabCo' -ErrorAction Stop } catch { }
if (Get-LocalUser -Name 'svc_backup' -ErrorAction SilentlyContinue) { Remove-LocalUser -Name 'svc_backup' -ErrorAction SilentlyContinue }

# 7. Evidence items the lab created (in a real case you would keep these).
$keyFile = 'C:\LabAnswerKey\key.json'
if (Test-Path $keyFile) {
    $key = Get-Content -Path $keyFile -Raw | ConvertFrom-Json
    if ($key.mruLetter) {
        $mru = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
        Remove-ItemProperty -Path $mru -Name $key.mruLetter -ErrorAction SilentlyContinue
        $cur = Get-ItemProperty -Path $mru -Name 'MRUList' -ErrorAction SilentlyContinue
        if ($cur) {
            $newList = ([string]$cur.MRUList).Replace([string]$key.mruLetter, '')
            Set-ItemProperty -Path $mru -Name 'MRUList' -Value $newList -ErrorAction SilentlyContinue
        }
    }
    if ($key.typedName) {
        Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths' -Name $key.typedName -ErrorAction SilentlyContinue
    }
}
Remove-Item -Path (Join-Path $env:USERPROFILE 'Downloads\Invoice_Viewer_Setup.cmd') -Force -ErrorAction SilentlyContinue

# 8. Folders.
Remove-Item -Path 'C:\ProgramData\LabCo' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path 'C:\LabMarker' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path 'C:\LabAnswerKey' -Recurse -Force -ErrorAction SilentlyContinue
if (-not $KeepEvidenceFolder) { Remove-Item -Path 'C:\IR' -Recurse -Force -ErrorAction SilentlyContinue }

Say 'Lab removed. The two audit settings the lab switched on were left on.'
Say 'Reboot once if you want to confirm nothing returns.'
