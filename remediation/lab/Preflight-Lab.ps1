#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only preflight for the remediation practice lab. Changes nothing on the machine except for
    writing one report file (and one temporary .cmd file that it deletes).

.DESCRIPTION
    1. Checks this machine against the planter's guards and lists which cmdlets and tools are present.
    2. Runs the real PowerShell parser over the other lab scripts and reports any syntax errors.
    3. With -ReferenceCommands, runs the read-only commands from the remediation reference
       (https://grumby42.github.io/dfir-trainers/remediation/) and records whether each one works here.

    Nothing is created, deleted, stopped or changed. The report shows the first lines of each command's
    output, which can include user names, process names and network addresses: read it before sharing it.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Preflight-Lab.ps1
    powershell -ExecutionPolicy Bypass -File .\Preflight-Lab.ps1 -ReferenceCommands
#>
[CmdletBinding()]
param(
    [switch]$ReferenceCommands,
    [int]$MaxLines = 8,
    [string]$OutFile
)

$ErrorActionPreference = 'Continue'
$LabBuild = 'HUNT-20270101-1912Z'
if (-not $OutFile) {
    $OutFile = Join-Path $env:TEMP ("lab-preflight-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
$report = New-Object System.Collections.ArrayList
function Out-Line([string]$text) {
    [void]$report.Add($text)
    Write-Host $text
}
function Shorten($value) {
    $lines = @("$value" -split "`r?`n" | Where-Object { $_ -ne '' })
    $shown = @($lines | Select-Object -First $MaxLines | ForEach-Object { if ($_.Length -gt 200) { $_.Substring(0, 200) + ' ...' } else { $_ } })
    if ($lines.Count -gt $MaxLines) { $shown += ("... ({0} more lines)" -f ($lines.Count - $MaxLines)) }
    return $shown
}

Out-Line "Remediation lab preflight, build $LabBuild, run $(Get-Date -Format s)"
Out-Line ''

# ---------- 1. environment ----------
Out-Line '== 1. This machine =='
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$looksVirtual = ("$($cs.Manufacturer) $($cs.Model)" -match 'Virtual|VMware|VirtualBox|KVM|QEMU|Parallels|Xen|innotek') -or ($env:USERNAME -eq 'WDAGUtilityAccount')
Out-Line ("Windows            : {0} (build {1})" -f $os.Caption, $os.BuildNumber)
Out-Line ("PowerShell         : {0} {1}, language mode {2}" -f $PSVersionTable.PSEdition, $PSVersionTable.PSVersion, $ExecutionContext.SessionState.LanguageMode)
Out-Line ("Hardware           : {0} {1}" -f $cs.Manufacturer, $cs.Model)
Out-Line ("Administrator      : {0}" -f $isAdmin)
Out-Line ("Domain joined      : {0}" -f $cs.PartOfDomain)
Out-Line ("Looks like a VM    : {0}" -f $looksVirtual)
Out-Line ("Lab already planted: {0}" -f (Test-Path 'C:\LabAnswerKey'))
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    Out-Line ("Defender           : service {0}, real-time {1}" -f $mp.AMServiceEnabled, $mp.RealTimeProtectionEnabled)
} catch { Out-Line 'Defender           : not available here (the planter will skip the exclusion item)' }
try {
    $null = Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventFilter' -ErrorAction Stop
    Out-Line 'WMI subscriptions  : namespace readable'
} catch { Out-Line ("WMI subscriptions  : NOT readable ({0})" -f $_.Exception.Message) }

$need = @('New-CimInstance', 'Get-ScheduledTask', 'Unregister-ScheduledTask', 'New-Service', 'New-LocalUser', 'Add-LocalGroupMember',
          'Add-MpPreference', 'Get-MpPreference', 'Get-NetTCPConnection', 'Get-FileHash', 'Get-AuthenticodeSignature', 'Get-BitsTransfer',
          'schtasks.exe', 'sc.exe', 'reg.exe', 'auditpol.exe', 'tasklist.exe', 'netstat.exe', 'whoami.exe', 'bitsadmin.exe', 'autorunsc.exe', 'autorunsc64.exe')
$missing = @()
foreach ($n in $need) { if (-not (Get-Command -Name $n -ErrorAction SilentlyContinue)) { $missing += $n } }
if ($missing.Count -eq 0) { Out-Line 'Commands           : all present' } else { Out-Line ("Commands missing   : {0}" -f ($missing -join ', ')) }

$blockers = @()
if (-not $isAdmin)        { $blockers += 'not running as Administrator' }
if ($cs.PartOfDomain)     { $blockers += 'machine is domain-joined' }
if (-not $looksVirtual)   { $blockers += 'does not look like a VM (planter needs -ThisIsNotAVMAndIAcceptThat)' }
if (Test-Path 'C:\LabAnswerKey') { $blockers += 'lab already planted (run Reset-Lab.ps1)' }
if ($blockers.Count -eq 0) { Out-Line 'PLANTER WOULD RUN  : yes' } else { Out-Line ("PLANTER WOULD RUN  : no: {0}" -f ($blockers -join '; ')) }
Out-Line ''

# ---------- 2. real parser check of the other scripts ----------
Out-Line '== 2. Syntax check with this machine''s PowerShell parser =='
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
foreach ($name in 'Plant-Lab.ps1', 'Check-Lab.ps1', 'Reset-Lab.ps1') {
    $path = Join-Path $here $name
    if (-not (Test-Path $path)) { Out-Line ("{0,-16}: not found beside this script" -f $name); continue }
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if (@($errors).Count -eq 0) {
        Out-Line ("{0,-16}: no syntax errors" -f $name)
    } else {
        Out-Line ("{0,-16}: {1} SYNTAX ERROR(S)" -f $name, @($errors).Count)
        foreach ($e in $errors) { Out-Line ("    line {0}: {1}" -f $e.Extent.StartLineNumber, $e.Message) }
    }
}
Out-Line ''

# ---------- 3. the reference's read-only commands ----------
if ($ReferenceCommands) {
    Out-Line '== 3. Read-only commands from the remediation reference =='
    $sid  = $identity.User.Value
    $user = $env:USERNAME
    $exe  = (Get-Process -Id $PID).Path
    $tmp  = Join-Path $env:TEMP 'lab-preflight-line.cmd'

    # s = section of the reference, k = cmd or ps, c = the command, a = $true when "not found" is a normal answer
    $tests = @(
        @{ s = '1.2';  k = 'cmd'; c = 'whoami /all' },
        @{ s = '2.2';  k = 'cmd'; c = 'reg query HKU' },
        @{ s = '2.2';  k = 'cmd'; c = 'reg query "HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Run"'; a = $true },
        @{ s = '3.1';  k = 'ps';  c = 'Get-CimInstance -ClassName Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CreationDate, ExecutablePath, CommandLine' },
        @{ s = '3.1';  k = 'ps';  c = 'Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = {PID}" | Invoke-CimMethod -MethodName GetOwner' },
        @{ s = '3.1';  k = 'cmd'; c = 'tasklist /v /fo csv' },
        @{ s = '3.1';  k = 'cmd'; c = 'tasklist /svc' },
        @{ s = '3.1';  k = 'cmd'; c = 'tasklist /m version.dll' },
        @{ s = '3.2';  k = 'cmd'; c = 'netstat -ano' },
        @{ s = '3.2';  k = 'ps';  c = 'Get-NetTCPConnection -State Established'; a = $true },
        @{ s = '3.3';  k = 'ps';  c = 'Get-FileHash "{EXE}"' },
        @{ s = '3.3';  k = 'ps';  c = 'Get-AuthenticodeSignature -FilePath "{EXE}"' },
        @{ s = '4.1';  k = 'cmd'; c = 'reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run'; a = $true },
        @{ s = '4.1';  k = 'cmd'; c = 'reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'; a = $true },
        @{ s = '4.1';  k = 'cmd'; c = 'reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run'; a = $true },
        @{ s = '4.1';  k = 'cmd'; c = 'reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'; a = $true },
        @{ s = '4.1';  k = 'cmd'; c = 'reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run /reg:32'; a = $true },
        @{ s = '4.1';  k = 'cmd'; c = 'reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'; a = $true },
        @{ s = '4.1';  k = 'cmd'; c = 'reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'; a = $true },
        @{ s = '4.1';  k = 'cmd'; c = 'reg query "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows" /v load'; a = $true },
        @{ s = '4.1';  k = 'cmd'; c = 'reg query "HKLM\System\CurrentControlSet\Control\Session Manager" /v BootExecute' },
        @{ s = '4.1';  k = 'cmd'; c = 'dir /a "C:\Users\{USER}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"'; a = $true },
        @{ s = '4.1';  k = 'cmd'; c = 'dir /a "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"'; a = $true },
        @{ s = '4.2';  k = 'cmd'; c = 'schtasks /query /fo LIST /v' },
        @{ s = '4.2';  k = 'ps';  c = 'Get-ScheduledTask' },
        @{ s = '4.2';  k = 'cmd'; c = 'reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree" /s' },
        @{ s = '4.2';  k = 'cmd'; c = 'dir /a /s C:\Windows\System32\Tasks' },
        @{ s = '4.3';  k = 'ps';  c = 'Get-CimInstance -ClassName Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName' },
        @{ s = '4.3';  k = 'cmd'; c = 'sc.exe query state= all' },
        @{ s = '4.4';  k = 'ps';  c = 'Get-CimInstance -Namespace root/subscription -ClassName __EventFilter'; a = $true },
        @{ s = '4.4';  k = 'ps';  c = 'Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | Select-Object Name, @{n=''Class'';e={$_.CimClass.CimClassName}}'; a = $true },
        @{ s = '4.4';  k = 'ps';  c = 'Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding'; a = $true },
        @{ s = '4.5';  k = 'cmd'; c = 'reg query "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit' },
        @{ s = '4.5';  k = 'cmd'; c = 'reg query "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell' },
        @{ s = '4.5';  k = 'cmd'; c = 'reg query "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"'; a = $true },
        @{ s = '4.5';  k = 'cmd'; c = 'reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s /f Debugger'; a = $true },
        @{ s = '4.5';  k = 'cmd'; c = 'reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit" /s'; a = $true },
        @{ s = '4.5';  k = 'cmd'; c = 'reg query "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs'; a = $true },
        @{ s = '4.5';  k = 'cmd'; c = 'reg query HKCU\Environment /v UserInitMprLogonScript'; a = $true },
        @{ s = '4.5';  k = 'cmd'; c = 'reg query HKLM\SOFTWARE\Microsoft\Netsh' },
        @{ s = '4.5';  k = 'cmd'; c = 'reg query HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v "Security Packages"' },
        @{ s = '4.6';  k = 'cmd'; c = 'reg query "HKU\{SID}\Software\Classes\CLSID" /s'; a = $true },
        @{ s = '4.7';  k = 'cmd'; c = 'bitsadmin /list /allusers /verbose'; a = $true },
        @{ s = '4.7';  k = 'ps';  c = 'Get-BitsTransfer -AllUsers'; a = $true },
        @{ s = '4.8';  k = 'cmd'; c = 'net user' },
        @{ s = '4.8';  k = 'ps';  c = 'Get-LocalGroupMember -Group "Administrators"' },
        @{ s = '4.9';  k = 'cmd'; c = 'reg query HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist'; a = $true },
        @{ s = '4.9';  k = 'cmd'; c = 'reg query HKCU\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist'; a = $true },
        @{ s = '4.9';  k = 'cmd'; c = 'reg query HKLM\SOFTWARE\Policies\Google\Chrome /s'; a = $true },
        @{ s = '4.9';  k = 'cmd'; c = 'reg query HKCU\SOFTWARE\Policies\Google\Chrome /s'; a = $true },
        @{ s = '4.10'; k = 'ps';  c = 'Get-MpPreference | Select-Object Exclusion*'; a = $true },
        @{ s = '4.10'; k = 'ps';  c = '(Get-MpPreference | Get-Member -MemberType Property -Name Exclusion*).Name'; a = $true },
        @{ s = '4.12'; k = 'cmd'; c = 'reg query "HKU\{SID}\Software\Microsoft\Office\16.0\Outlook\Security" /v EnableUnsafeClientMailRules'; a = $true },
        @{ s = '4.12'; k = 'cmd'; c = 'reg query "HKU\{SID}\Software\Microsoft\Office test\Special\Perf"'; a = $true },
        @{ s = '4.12'; k = 'cmd'; c = 'reg query "HKLM\Software\Microsoft\Office test\Special\Perf"'; a = $true },
        @{ s = '4.13'; k = 'cmd'; c = 'auditpol /get /subcategory:"Other Object Access Events"' },
        @{ s = '4.13'; k = 'cmd'; c = 'auditpol /get /subcategory:"Security System Extension"' },
        @{ s = '5.1';  k = 'cmd'; c = 'reg query "HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"'; a = $true },
        @{ s = '5.1';  k = 'cmd'; c = 'reg query "HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths"'; a = $true }
    )

    $okCount = 0; $absentCount = 0; $failCount = 0; $i = 0
    foreach ($t in $tests) {
        $i++
        $cmd = $t.c.Replace('{SID}', $sid).Replace('{USER}', $user).Replace('{PID}', "$PID").Replace('{EXE}', $exe)
        $status = 'OK'; $detail = ''; $output = ''
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        if ($t.k -eq 'cmd') {
            Set-Content -Path $tmp -Value @('@echo off', $cmd) -Encoding ASCII
            $output = (& cmd.exe /d /c $tmp 2>&1 | ForEach-Object { "$_" }) -join "`n"
            if ($LASTEXITCODE -ne 0) { $status = 'NONZERO'; $detail = "exit code $LASTEXITCODE" }
        } else {
            try {
                $raw = & ([scriptblock]::Create($cmd)) 2>&1
                $errs = @($raw | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                $output = ($raw | Out-String -Width 200)
                if ($errs.Count -gt 0) { $status = 'ERROR'; $detail = "$($errs[0].Exception.Message)" }
            } catch { $status = 'ERROR'; $detail = "$($_.Exception.Message)" }
        }
        $watch.Stop()
        if ($status -ne 'OK' -and $t.a) { $status = 'ABSENT-OK' }
        if ($status -eq 'OK') { $okCount++ } elseif ($status -eq 'ABSENT-OK') { $absentCount++ } else { $failCount++ }
        Out-Line ("[{0:00}] {1,-9} s{2,-5} {3,-3} {4}" -f $i, $status, $t.s, $t.k, $cmd)
        if ($detail) { Out-Line ("       {0}" -f $detail) }
        foreach ($line in (Shorten $output)) { Out-Line ("       | {0}" -f $line) }
        Out-Line ("       ({0} ms)" -f $watch.ElapsedMilliseconds)
    }
    Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
    Out-Line ''
    Out-Line ("Reference commands: {0} worked, {1} returned nothing or not-found where that is normal, {2} need a look" -f $okCount, $absentCount, $failCount)
    Out-Line 'ABSENT-OK also covers a command that errored where absence is normal, so read the detail line under each one.'
} else {
    Out-Line '== 3. Skipped. Add -ReferenceCommands to test the reference''s read-only commands on this machine. =='
}

Set-Content -Path $OutFile -Value $report -Encoding UTF8
Write-Host ''
Write-Host "Report saved to $OutFile"
Write-Host 'Read it before sharing: it shows the first lines of each command''s output.'
