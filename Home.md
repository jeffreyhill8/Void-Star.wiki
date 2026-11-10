Welcome to the Void-Star wiki!
#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Hunts for malicious persistence in Windows Scheduled Tasks (MITRE ATT&CK T1053.005).

.DESCRIPTION
    Each task gets points for suspicious traits. Tasks that reach -Threshold are reported
    with enough context (resolved binary, SHA256, signer, author, run history) to investigate.

    Recommended workflow:
      1. On a KNOWN-CLEAN machine built from the same image, run:   .\Invoke-TaskHunt.ps1 -CreateBaseline
      2. Copy baseline.csv to the machines you want to hunt on.
      3. Hunt (report only):                                        .\Invoke-TaskHunt.ps1
      4. Review the report. Then contain if needed:                 .\Invoke-TaskHunt.ps1 -Remediate
         (Add -WhatIf to see what would be disabled without changing anything.)

.NOTES
    Run from an elevated (Administrator) prompt. Running as SYSTEM (e.g. PsExec -s) gives
    the most complete view of the registry-based "ghost task" check.
#>

# CmdletBinding(SupportsShouldProcess) gives us the free -WhatIf and -Confirm switches,
# so remediation can be dry-run safely.
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$Remediate,                                   # Disable flagged tasks (after exporting evidence)
    [int]$Threshold = 5,                                  # Minimum score to report
    [string]$BaselinePath = '.\baseline.csv',             # Known-good task list
    [switch]$CreateBaseline,                              # Write a baseline from this machine and exit
    [string]$OutDir = ".\TaskHunt_$($env:COMPUTERNAME)_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------------------------
# 1. SCORING WEIGHTS
#    Each flag counts ONCE per task, no matter how many actions trip it.
#    Tune these for your environment. Higher = more suspicious.
# ---------------------------------------------------------------------------------------------
$Weights = [ordered]@{
    GhostTask            = 5  # Registered in the registry but hidden from the Task Scheduler API (the "Tarrask" technique)
    UserWritablePath     = 3  # Binary/script lives somewhere a normal user can write
    SuspiciousArgs       = 3  # Encoded commands, hidden windows, download cradles, URLs
    ModifiedFromBaseline = 3  # Known task name, but its action changed (hijacked legitimate task)
    NonMsInMsFolder      = 3  # Sits in \Microsoft\ folder but runs a non-Microsoft binary
    Unsigned             = 2  # No valid Authenticode signature
    MissingBinary        = 2  # Target file can't be found (deleted payload, or path trickery)
    Lolbin               = 2  # Uses a built-in Windows tool attackers abuse ("living off the land")
    MsImpostor           = 2  # Name looks like Microsoft, binary is not Microsoft-signed
    RunsAsSystem         = 2  # Runs with the highest privilege on the box
    NotInBaseline        = 2  # Did not exist on the clean reference machine
    ShortRepeat          = 1  # Repeats every 15 minutes or less (beaconing / re-infection)
    HiddenSetting        = 1  # Task has the "Hidden" flag set
}

# ---------------------------------------------------------------------------------------------
# 2. DETECTION PATTERNS (regular expressions; PowerShell's -match is case-insensitive)
# ---------------------------------------------------------------------------------------------

# Folders where standard users can write files.
$UserWritableRx = '\\AppData\\|\\Temp\\|\\ProgramData\\|\\Users\\Public\\|\\Downloads\\|\\Windows\\Tasks\\|\\Windows\\Tracing\\|\\PerfLogs\\'

# Built-in binaries commonly abused by attackers. \b = word boundary, so "cmd" won't match "cmdline".
$LolbinRx = '\b(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|installutil|regasm|regsvcs|msbuild|forfiles|wmic|hh|odbcconf|cmstp)(\.exe)?\b'

# Command-line arguments typical of malicious use.
$SuspiciousArgRx = @(
    '\s-e(c|nc|ncodedcommand)?\s'       # powershell -enc <base64>  (also -e, -ec)
    '-w\w*\s+(h\w*|1)\b'                # -w hidden, -WindowStyle Hidden, -win 1
    'bypass'                            # -ExecutionPolicy Bypass
    '\biex\b|invoke-expression'         # run a string as code
    'downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|net\.webclient'
    'frombase64string'                  # decoding hidden payloads
    'https?://'                         # pulls something from the internet
    '^\\\\|\s\\\\[\w.-]+\\'             # runs from a UNC network share (\\host\share)
    'javascript:|vbscript:|scrobj\.dll' # script-in-a-URL tricks used with mshta / regsvr32
) -join '|'

# Task names that try to look like Microsoft/Windows components.
$MsNameRx = 'Windows|Microsoft|Defender|Telemetry|OneDrive|svchost|WinUpdate|Win32|SysMain|Cortana'

# ---------------------------------------------------------------------------------------------
# 3. HELPER FUNCTIONS
# ---------------------------------------------------------------------------------------------

# Turns a task's "Execute" value into a real file path on disk.
# Handles quotes, %ENVVARS%, bare names like "powershell.exe" (found via PATH),
# and relative names resolved against the task's working directory.
function Resolve-ExecutablePath {
    param([string]$Execute, [string]$WorkingDirectory)
    if ([string]::IsNullOrWhiteSpace($Execute)) { return $null }

    $p = [Environment]::ExpandEnvironmentVariables($Execute.Trim().Trim('"'))

    if ([IO.Path]::IsPathRooted($p)) {
        if (Test-Path -LiteralPath $p -PathType Leaf) { return $p } else { return $null }
    }
    if ($WorkingDirectory) {
        $candidate = Join-Path ([Environment]::ExpandEnvironmentVariables($WorkingDirectory.Trim('"'))) $p
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    $cmd = Get-Command -Name $p -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Path }
    return $null
}

# COM-handler tasks have no .exe; they load a DLL registered under a CLSID.
# Attackers use this to hide. Find the DLL path in the registry.
function Resolve-ComHandlerPath {
    param([string]$ClassId)
    if ([string]::IsNullOrWhiteSpace($ClassId)) { return $null }
    foreach ($root in 'HKLM:\SOFTWARE\Classes\CLSID', 'HKLM:\SOFTWARE\Classes\WOW6432Node\CLSID') {
        $key = Join-Path $root "$($ClassId.Trim())\InprocServer32"
        if (Test-Path -LiteralPath $key) {
            $dll = (Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).'(default)'
            if ($dll) { return [Environment]::ExpandEnvironmentVariables($dll.Trim('"')) }
        }
    }
    return $null
}

# Checks the digital signature (cached, because many tasks share binaries).
$SigCache = @{}
function Get-SignatureInfo {
    param([string]$Path)
    if (-not $Path) { return $null }
    if (-not $SigCache.ContainsKey($Path)) {
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $Path
            $signer = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' }
            $SigCache[$Path] = [pscustomobject]@{
                Status      = "$($s.Status)"   # 'Valid', 'NotSigned', 'HashMismatch', ...
                Signer      = $signer
                IsMicrosoft = ($s.Status -eq 'Valid') -and ($signer -match 'O=Microsoft Corporation' -or
                               ($s.PSObject.Properties['IsOSBinary'] -and $s.IsOSBinary))
            }
        } catch {
            $SigCache[$Path] = [pscustomobject]@{ Status = 'Error'; Signer = ''; IsMicrosoft = $false }
        }
    }
    return $SigCache[$Path]
}

# SHA256 so you can look the file up in VirusTotal / your EDR / threat intel.
function Get-Sha256 {
    param([string]$Path)
    if (-not $Path) { return $null }
    try { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash } catch { $null }
}

# Unique ID for a task: "\Folder\Name". User SIDs are normalised so per-user tasks
# (e.g. "OneDrive Standalone Update Task-S-1-5-21-...") still match the baseline across machines.
function Get-TaskKey {
    param($Task)
    "$($Task.TaskPath)$($Task.TaskName)" -replace 'S-1-5-21-[\d-]+', '<SID>'
}

# A text "fingerprint" of what a task runs. Used to detect a legitimate task whose action was swapped.
function Get-ActionFingerprint {
    param($Task)
    (@($Task.Actions) | ForEach-Object {
        if ($_.CimClass.CimClassName -eq 'MSFT_TaskComHandlerAction') { "COM:$($_.ClassId)" }
        else { "$($_.Execute) $($_.Arguments)".Trim() }
    }) -join ' | '
}

# ---------------------------------------------------------------------------------------------
# 4. COLLECT TASKS
#    NOTE: we do NOT skip \Microsoft\Windows\ - attackers hide there on purpose.
#    The baseline is what keeps the built-in tasks quiet.
# ---------------------------------------------------------------------------------------------
$allTasks = @(Get-ScheduledTask)

# ---- Baseline creation mode -----------------------------------------------------------------
if ($CreateBaseline) {
    $allTasks | ForEach-Object {
        [pscustomobject]@{ Key = Get-TaskKey $_; Fingerprint = Get-ActionFingerprint $_ }
    } | Export-Csv -LiteralPath $BaselinePath -NoTypeInformation -Encoding UTF8
    Write-Host "Baseline of $($allTasks.Count) tasks written to $BaselinePath. Only do this on a known-clean machine." -ForegroundColor Green
    return
}

# ---- Load baseline (Key -> Fingerprint lookup table) ----------------------------------------
$Baseline = @{}
if (Test-Path -LiteralPath $BaselinePath) {
    Import-Csv -LiteralPath $BaselinePath | ForEach-Object { $Baseline[$_.Key] = $_.Fingerprint }
} else {
    # Without a baseline every task would get the same +2, which tells you nothing, so the check is skipped.
    Write-Warning "No baseline at '$BaselinePath'. Baseline checks are skipped and built-in tasks will be noisy. Run with -CreateBaseline on a clean machine first."
}

# Output folder + transcript (a log of everything this run did; useful for chain of custody).
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path
Start-Transcript -LiteralPath (Join-Path $OutDir 'transcript.log') | Out-Null

# ---------------------------------------------------------------------------------------------
# 5. SCORE EACH TASK
# ---------------------------------------------------------------------------------------------
$results = foreach ($t in $allTasks) {
    $key   = Get-TaskKey $t
    $flags = [System.Collections.Generic.List[string]]::new()   # unique list of reasons
    $addFlag = { param($f) if (-not $flags.Contains($f)) { $flags.Add($f) } }

    $details = foreach ($a in @($t.Actions)) {
        # --- Work out what this action actually runs ---------------------------------------
        if ($a.CimClass.CimClassName -eq 'MSFT_TaskComHandlerAction') {
            $cmd     = "COM:$($a.ClassId) $($a.Data)"
            $argText = "$($a.Data)"
            $path    = Resolve-ComHandlerPath $a.ClassId
        } elseif ($a.CimClass.CimClassName -eq 'MSFT_TaskExecAction') {
            $cmd     = "$($a.Execute) $($a.Arguments)".Trim()
            $argText = "$($a.Arguments)"
            $path    = Resolve-ExecutablePath $a.Execute $a.WorkingDirectory
        } else {
            continue   # Email/message actions are deprecated; skip them.
        }

        $sig = Get-SignatureInfo $path

        # --- Apply the checks --------------------------------------------------------------
        # User-writable location, checked three ways:
        #  a) arguments point there   (e.g. powershell -File C:\Users\Public\x.ps1  -> signed exe, evil script)
        #  b) the binary itself lives there. Exception: validly signed binaries in ProgramData,
        #     where Defender and many vendor updaters legitimately live.
        #  c) the binary is missing but the command pointed at a writable folder.
        if ($argText -match $UserWritableRx) { & $addFlag 'UserWritablePath' }
        if ($path -and $path -match $UserWritableRx) {
            $trustedProgramData = ($path -match '\\ProgramData\\') -and $sig.Status -eq 'Valid' -and
                                  (($path -replace '\\ProgramData\\', '\') -notmatch $UserWritableRx)
            if (-not $trustedProgramData) { & $addFlag 'UserWritablePath' }
        }
        if (-not $path -and $cmd -match $UserWritableRx) { & $addFlag 'UserWritablePath' }
        if ($cmd  -match $SuspiciousArgRx)                { & $addFlag 'SuspiciousArgs' }
        if ($cmd  -match $LolbinRx)                       { & $addFlag 'Lolbin' }
        if (-not $path)                                   { & $addFlag 'MissingBinary' }
        elseif ($sig.Status -ne 'Valid')                  { & $addFlag 'Unsigned' }

        $isMs = $sig -and $sig.IsMicrosoft
        if ($t.TaskName -match $MsNameRx -and -not $isMs) { & $addFlag 'MsImpostor' }
        if ($t.TaskPath -like '\Microsoft\*' -and $path -and -not $isMs) { & $addFlag 'NonMsInMsFolder' }

        # Keep the per-action evidence for the report.
        [pscustomobject]@{
            Command = $cmd
            Path    = $path
            SHA256  = Get-Sha256 $path
            Signer  = if ($sig) { $sig.Signer } else { '' }
            SigStat = if ($sig) { $sig.Status } else { 'FileNotFound' }
        }
    }

    # --- Task-level checks (not per action) ------------------------------------------------
    if ($t.Principal.UserId -match '^(NT AUTHORITY\\)?SYSTEM$|^S-1-5-18$') { & $addFlag 'RunsAsSystem' }
    if ($t.Settings.Hidden)                                                 { & $addFlag 'HiddenSetting' }

    foreach ($tr in @($t.Triggers)) {
        $iv = if ($tr -and $tr.Repetition) { $tr.Repetition.Interval } else { $null }
        if ($iv) {
            # Intervals are ISO-8601 durations like "PT5M"; convert and compare properly.
            try { if ([Xml.XmlConvert]::ToTimeSpan($iv) -le [TimeSpan]::FromMinutes(15)) { & $addFlag 'ShortRepeat' } } catch {}
        }
    }

    if ($Baseline.Count -gt 0) {
        if (-not $Baseline.ContainsKey($key))                      { & $addFlag 'NotInBaseline' }
        elseif ($Baseline[$key] -ne (Get-ActionFingerprint $t))    { & $addFlag 'ModifiedFromBaseline' }
    }

    # --- Total score = sum of the weights of the unique flags ------------------------------
    $score = 0
    foreach ($f in $flags) { $score += $Weights[$f] }
    if ($score -lt $Threshold) { continue }

    # Run history: when did it last fire, and did it succeed?
    $info = try { Get-ScheduledTaskInfo -TaskPath $t.TaskPath -TaskName $t.TaskName } catch { $null }

    [pscustomobject]@{
        Score      = $score
        Reasons    = $flags -join '; '
        TaskPath   = $t.TaskPath
        TaskName   = $t.TaskName
        State      = "$($t.State)"
        RunAs      = $t.Principal.UserId
        Author     = $t.Author
        Created    = $t.Date
        LastRun    = if ($info) { $info.LastRunTime } else { $null }
        LastResult = if ($info) { $info.LastTaskResult } else { $null }
        NextRun    = if ($info) { $info.NextRunTime } else { $null }
        Commands   = @($details | ForEach-Object { $_.Command }) -join ' | '
        Binaries   = ($details | ForEach-Object { "$($_.Path) [$($_.SigStat)] $($_.SHA256)" }) -join ' | '
        IsGhost    = $false
    }
}
$results = @($results)

# ---------------------------------------------------------------------------------------------
# 6. GHOST TASK CHECK
#    Malware such as Tarrask deletes the "SD" (security descriptor) registry value of its task.
#    The task keeps running but disappears from Get-ScheduledTask and the Task Scheduler GUI.
#    We compare the raw registry against what the API returned.
# ---------------------------------------------------------------------------------------------
$treeRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
$apiKeys  = @{}
$allTasks | ForEach-Object { $apiKeys["$($_.TaskPath)$($_.TaskName)"] = $true }

try {
    Get-ChildItem -LiteralPath $treeRoot -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
        $props = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
        if (-not $props -or -not $props.PSObject.Properties['Id']) { return }   # folders have no Id; skip

        $taskKey = $_.Name.Substring($_.Name.IndexOf('\Tree\') + 5)            # -> \Folder\TaskName
        # Note: compare raw names here (not Get-TaskKey) because both sides come from this machine.
        $noSD    = -not $props.PSObject.Properties['SD']
        if ($noSD -or -not $apiKeys.ContainsKey($taskKey)) {
            # Try to read the task's XML file on disk to see what it runs.
            $cmd  = ''
            $file = Join-Path "$env:windir\System32\Tasks" $taskKey.TrimStart('\')
            try {
                [xml]$x = Get-Content -LiteralPath $file -Raw
                $cmd = (@($x.Task.Actions.Exec) | ForEach-Object { "$($_.Command) $($_.Arguments)".Trim() }) -join ' | '
            } catch {}

            $results += [pscustomobject]@{
                Score = $Weights.GhostTask; Reasons = if ($noSD) { 'GhostTask (SD value missing)' } else { 'GhostTask (not visible via API)' }
                TaskPath = Split-Path $taskKey -Parent; TaskName = Split-Path $taskKey -Leaf
                State = 'Unknown'; RunAs = ''; Author = ''; Created = $null; LastRun = $null; LastResult = $null
                NextRun = $null; Commands = $cmd; Binaries = ''; IsGhost = $true
            }
        }
    }
} catch {
    Write-Warning "Ghost task check incomplete: $($_.Exception.Message). Try running as SYSTEM."
}

# ---------------------------------------------------------------------------------------------
# 7. REPORT
# ---------------------------------------------------------------------------------------------
$results = @($results | Sort-Object Score -Descending)
$results | ConvertTo-Json -Depth 4 | Out-File -LiteralPath (Join-Path $OutDir 'findings.json') -Encoding utf8
$results | Export-Csv  -LiteralPath (Join-Path $OutDir 'findings.csv') -NoTypeInformation -Encoding UTF8

# ---------------------------------------------------------------------------------------------
# 8. REMEDIATION (CONTAINMENT ONLY)
#    Export the task definition as evidence FIRST, then disable it.
#    We never delete anything here. Deleting the task or payload is a manual step after review,
#    because deleting destroys evidence and might break a legitimate (false positive) app.
# ---------------------------------------------------------------------------------------------
if ($Remediate -and $results.Count -gt 0) {
    $evidenceDir = Join-Path $OutDir 'evidence'
    New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null

    foreach ($r in $results) {
        if ($r.IsGhost) {
            Write-Warning "Ghost task $($r.TaskPath)\$($r.TaskName) can't be handled through the API. Investigate manually (registry TaskCache + System32\Tasks)."
            continue
        }
        # Make a filename that is safe on disk (replace \ / : * ? " < > |).
        $safeName = ("$($r.TaskPath)$($r.TaskName)" -replace '[\\/:*?"<>|]', '_').Trim('_')
        try {
            Export-ScheduledTask -TaskPath $r.TaskPath -TaskName $r.TaskName |
                Out-File -LiteralPath (Join-Path $evidenceDir "$safeName.xml") -Encoding unicode

            # ShouldProcess = honours -WhatIf / -Confirm.
            if ($PSCmdlet.ShouldProcess("$($r.TaskPath)$($r.TaskName)", 'Disable scheduled task')) {
                Disable-ScheduledTask -TaskPath $r.TaskPath -TaskName $r.TaskName | Out-Null
                Write-Host "Disabled: $($r.TaskPath)$($r.TaskName)" -ForegroundColor Yellow
            }
        } catch {
            Write-Warning "Failed on $($r.TaskPath)$($r.TaskName): $($_.Exception.Message)"
        }
    }
    # Next steps after review: Unregister-ScheduledTask, quarantine the payload (use the SHA256 from the report),
    # and look for related persistence (Run keys, services, WMI subscriptions).
}

Stop-Transcript | Out-Null
Write-Host "`n$($results.Count) task(s) scored >= $Threshold. Report: $OutDir" -ForegroundColor Cyan
$results | Format-Table Score, TaskPath, TaskName, Reasons -AutoSize -Wrap
