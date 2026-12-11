# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 secuvera GmbH
<#
.SYNOPSIS
    AhoIIS Local - by secuvera GmbH - https://github.com/secuvera/security-tools
    Guided local check for three IIS / ASP.NET vulnerabilities - for admins who do not live in IIS every day.

      CVE-2026-142748  NemesIIS            ASP.NET / .NET Framework, unauthenticated code execution   Fix: .NET Framework update 2026-12-08
      CVE-2026-145705  iis2bleed           HTTP.sys memory disclosure (HTTP/2, HTTP/3)              Fix: Windows cumulative update 2026-12-08
      CVE-2026-105519  IIS path bypass     forms-authentication access bypass, exploited in the wild  Fix: Windows out-of-band update 2026-12-10

.DESCRIPTION
    The script walks you through four stages and decides what comes next based on the results:

      Stage 1  Patch status       per vulnerability: PATCHED / PENDING REBOOT / MISSING
                                  (also detects updates that are installed but not active yet)
      Stage 2  Signs of attack    IIS logs, ASP.NET events, new script files in web folders,
                                  processes started by IIS worker processes, Defender detections.
                                  Runs automatically when a patch is missing or not yet active.
      Stage 3  Hardening          8.3 short names, error pages, version headers, TLS, auditing,
                                  logging, Defender, Exchange specifics ...
      Stage 4  Action plan        numbered to-do list + HTML report to hand over

    When a patch is missing, you choose what comes first:
      [1] check for signs of attack, then install the updates   (recommended)
      [2] install the updates now, then check
      [3] only check - you install the updates yourself
    Updates are installed through Windows Update / WSUS only after you confirm the list, and the server is
    only rebooted after you confirm. Everything else is READ-ONLY: hardening items are shown with the
    command to fix them, the script does not change them.

    Limits: patch status is derived from build numbers and file versions (tables as of 2026-12-11).
    Stage 2 finds traces, it cannot prove that a server is clean. For a full forensic analysis of an
    Exchange server use the separate deep-analysis script.

.PARAMETER NonInteractive
    No questions, no pauses (for RMM tools / scheduled runs). Uses the default answers.
.PARAMETER Since
    Start of the log/file search (default 2026-12-01; first known NemesIIS exploitation: 2026-12-06).
.PARAMETER OutDir
    Folder for report (HTML), CSV and JSON. Default: current folder.
.PARAMETER InstallUpdates
    With -NonInteractive: check first, then install the missing updates without asking.
.PARAMETER Reboot
    With -NonInteractive: reboot at the end if an update needs it.
.PARAMETER SkipExchangeShell
    Do not load the Exchange Management Shell (EEMS mitigation check is skipped).

.NOTES
    (c) secuvera GmbH - https://www.secuvera.de - https://github.com/secuvera/security-tools
    Developed by secuvera GmbH with AI assistance (Claude, Anthropic); reviewed and tested by secuvera.
    Full legal notice, data and AI transparency statement: DISCLAIMER.md

    DISCLAIMER: provided by secuvera GmbH "as is", without warranty of any kind. Use only on systems you own or
    administer with authorization. To the extent permitted by law, secuvera GmbH accepts no liability for damage
    or consequences arising from its use (including installing updates or rebooting through this script).
    Results are indications, not a guarantee of security. Test in a non-production environment where possible.

.OUTPUTS
    Exit code 0 = all good, 1 = warnings, 2 = patch missing / not active or attack attempts found, 3 = indicators of compromise found.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Start-AhoIISLocal.ps1
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Start-AhoIISLocal.ps1 -NonInteractive -OutDir C:\Reports
#>
[CmdletBinding()]
param(
    [switch]$NonInteractive,
    [datetime]$Since = '2026-12-01',
    [string]$OutDir = (Get-Location).Path,
    [switch]$SkipExchangeShell,
    [switch]$InstallUpdates,
    [switch]$Reboot
)

$ErrorActionPreference = 'Continue'
$ToolName = 'AhoIIS Local'
$ScriptVersion = '1.0'
$Released   = '2026-12-11'   # release date of this version
$DataAsOf   = '2026-12-11'   # state of the build / KB tables
$RepoUrl    = 'https://github.com/secuvera/security-tools'
$ToolkitUrl = "$RepoUrl/tree/main/ahoiis"
$Disclaimer = 'Provided by secuvera GmbH "as is", without warranty. Use only on systems you own or administer with authorization. No liability for damage or consequences of its use (including updates and reboots started by this script), to the extent permitted by law. Results are indications, not a guarantee of security.'
$Stamp = Get-Date -Format 'yyyyMMdd-HHmm'

# =================================================================================================
# Reference data (Microsoft KB articles, Security Update Guide; as of 2026-12-11)
# Value = first fixed UBR (the number after the dot in the OS build, e.g. 20348.6019)
# =================================================================================================
$Fix105519 = @{   # CVE-2026-105519, out-of-band update 2026-12-10
    '14393'        = @{ Full = 9784;  Kb = 'KB5143581' }
    '17763'        = @{ Full = 9625;  Kb = 'KB5143582' }
    '19044'        = @{ Full = 7943;  Kb = 'KB5143583' }
    '19045'        = @{ Full = 7943;  Kb = 'KB5143583' }
    '20348'        = @{ Full = 6019;  Kb = 'KB5143584' }
    '26100-Server' = @{ Full = 34034; Hot = 33922; Kb = 'KB5143580 (Hotpatch: KB5143588)' }
    '26100-Client' = @{ Full = 10251; Hot = 10187; Kb = 'KB5143579 (Hotpatch: KB5143587)' }
    '26200'        = @{ Full = 10251; Hot = 10187; Kb = 'KB5143579 (Hotpatch: KB5143587)' }
    '26300'        = @{ Full = 10251; Hot = 10187; Kb = 'KB5143579 (Hotpatch: KB5143587)' }
    '28000'        = @{ Full = 3782;  Kb = 'KB5143578' }
}
$Fix145705 = @{   # CVE-2026-145705 iis2bleed, cumulative update 2026-12-08 (contained in the OOB update)
    '17763' = 9623; '19044' = 7940; '19045' = 7940; '20348' = 6016
    '26100-Server' = 34029; '26100-Client' = 10248; '26200' = 10248; '26300' = 10248; '28000' = 3779
}
function Get-NetFix([version]$v) {   # CVE-2026-142748: file version of System.Web.dll
    if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { return [version]'4.8.9366.0' }
    if ($v.Major -eq 4 -and $v.Minor -eq 8) { return [version]'4.8.4813.0' }
    if ($v.Major -eq 4 -and $v.Minor -eq 7) { return [version]'4.7.4152.0' }
    return $null
}
# Known Exchange Server SE builds per branch (newest last): build, name, release, KB
$ExchangeBuilds = @(
    @('15.2.2562.17', 'RTM',                'Jul 2025', 'KB5047155'),
    @('15.2.2562.20', 'RTM SU1',            'Aug 2025', 'KB5063224'),
    @('15.2.2562.27', 'RTM HU2',            'Sep 2025', 'KB5066373'),
    @('15.2.2562.29', 'RTM SU3/SU4',        'Oct/Dec 2025', 'KB5066366 / KB5071876'),
    @('15.2.2562.37', 'RTM SU5',            'Feb 2026', 'KB5074992'),
    @('15.2.2562.41', 'RTM HU6',            'May 2026', 'KB5081755'),
    @('15.2.2562.43', 'RTM SU7',            'Jun 2026', 'KB5094139'),
    @('15.2.2562.45', 'RTM Jul26SU',        'Jul 2026', 'KB5103212'),
    @('15.2.2562.49', 'RTM Sep26SU',        'Sep 2026', 'KB5121608'),
    @('15.2.2562.56', 'RTM Oct26SU',        'Oct 2026', 'KB5128895'),
    @('15.2.2562.57', 'RTM Nov26SU',        'Nov 2026', 'KB5133453'),
    @('15.2.2562.58', 'RTM Dec26SU (SU13)', 'Dec 2026', 'KB5133455'),
    @('15.2.2956.6',  'CU1 Dec26SU',        'Dec 2026', 'KB5133456')
)
$ExchangeBuildList = 'https://learn.microsoft.com/exchange/new-features/build-numbers-and-release-dates'
$CatalogUrl = 'https://www.catalog.update.microsoft.com/Search.aspx?q='
$CveUrl     = 'https://msrc.microsoft.com/update-guide/vulnerability/'

# Search tokens for NemesIIS attempts in request URLs (seen in real attacks: code fragments in the path)
$NemesTokens = @('(X(', '#If', '#Const', 'Shared+Sub+New', 'Shared%20Sub%20New', 'HttpContext.Current',
                 '%E2%80%9C', '%E2%80%9D', '%E2%80%A8', '%E2%80%A9')
# Child processes of w3wp.exe that are normal (ASP.NET compilation, error reporting)
$BenignChildren = @('csc.exe', 'cvtres.exe', 'vbc.exe', 'conhost.exe', 'werfault.exe', 'wermgr.exe')

# =================================================================================================
# Helpers
# =================================================================================================
$PatchResults = New-Object System.Collections.Generic.List[object]
$HuntResults  = New-Object System.Collections.Generic.List[object]
$HardResults  = New-Object System.Collections.Generic.List[object]
$Actions      = New-Object System.Collections.Generic.List[object]

function Get-Color([string]$s) {
    switch ($s) {
        'PATCHED'        { 'Green' }  'OK'      { 'Green' }  'NOT AFFECTED' { 'Green' }  'NONE' { 'Green' }
        'PENDING REBOOT' { 'Yellow' } 'WARN'    { 'Yellow' } 'MEDIUM'       { 'Yellow' } 'UNKNOWN' { 'Yellow' }
        'MISSING'        { 'Red' }    'HIGH'    { 'Red' }    'ATTACK' { 'Red' }
        default          { 'Gray' }
    }
}
function Write-Stage([string]$Title) {
    Write-Host ''
    Write-Host ('=' * 100) -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ('=' * 100) -ForegroundColor Cyan
}
function Get-ConsoleWidth { try { $w = $Host.UI.RawUI.WindowSize.Width; if ($w -ge 60) { return $w - 1 } } catch { }; return 119 }
function Split-ToWidth([string]$Line, [int]$Width) {
    # Wraps one line at word boundaries; continuation lines keep the line's own indent (+2)
    if ($Line.Length -le $Width) { return ,$Line }
    $indent = ([regex]::Match($Line, '^\s*')).Value + '  '
    if ($Line -match '^\s*(#[\d, ]+|-|\d+x)\s') { $indent = ' ' * ([regex]::Match($Line, '^\s*(#[\d, ]+|-|\d+x)\s+')).Length }
    $out = New-Object System.Collections.Generic.List[string]
    $cur = ''
    foreach ($w in ($Line -split ' ')) {
        $cand = if ($cur -eq '') { $w } else { "$cur $w" }
        if ($cand.Length -gt $Width -and $cur.Trim() -ne '') { $out.Add($cur); $cur = $indent + $w } else { $cur = $cand }
    }
    if ($cur -ne '') { $out.Add($cur) }
    return ,$out.ToArray()
}
function Write-Line([string]$State, [string]$Text, [string]$Sub) {
    $w = Get-ConsoleWidth
    Write-Host ('  [{0,-14}] ' -f $State) -ForegroundColor (Get-Color $State) -NoNewline
    $first = Split-ToWidth $Text ($w - 19)
    Write-Host $first[0]
    foreach ($l in ($first | Select-Object -Skip 1)) { Write-Host ('                   ' + $l.TrimStart()) }
    if ($Sub) {
        foreach ($l in ($Sub -split "`n")) {
            foreach ($p in (Split-ToWidth $l ($w - 19))) { Write-Host ('                   ' + $p) -ForegroundColor Gray }
        }
    }
}
function Write-Explain([string]$Text) { foreach ($l in ($Text -split "`n")) { Write-Host "  $l" -ForegroundColor White } }
function Ask([string]$Question, [bool]$Default = $true) {
    if ($NonInteractive) { return $Default }
    $hint = if ($Default) { '[Y/n]' } else { '[y/N]' }
    while ($true) {
        $a = Read-Host "  >> $Question $hint"
        if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
        if ($a -match '^(y|yes|j|ja)$') { return $true }
        if ($a -match '^(n|no|nein)$') { return $false }
    }
}
function Show-Busy([string]$Status, [int]$Percent = -1) {
    # Progress bar at the top of the console window - shows that the script is still working
    if ($Percent -ge 0) { Write-Progress -Activity 'secuvera IIS check' -Status $Status -PercentComplete ([Math]::Min(100, $Percent)) }
    else { Write-Progress -Activity 'secuvera IIS check' -Status $Status }
}
function Hide-Busy { Write-Progress -Activity 'secuvera IIS check' -Completed }
function Wait-Spinner([scriptblock]$Done, [string]$Status, [scriptblock]$Detail, [int]$TimeoutSec = 0) {
    # Animated line while something runs in the background; returns $false on timeout
    $frames = '|', '/', '-', '\'; $i = 0; $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $Done)) {
        if ($TimeoutSec -and $sw.Elapsed.TotalSeconds -ge $TimeoutSec) { Write-Host ("`r" + (' ' * 118) + "`r") -NoNewline; Hide-Busy; return $false }
        $d = if ($Detail) { [string](& $Detail) } else { '' }
        $line = '  {0} {1}  {2}  [{3:mm\:ss}]' -f $frames[$i % 4], $Status, $d, $sw.Elapsed
        if ($line.Length -gt 118) { $line = $line.Substring(0, 118) }
        Write-Host ("`r" + $line.PadRight(118)) -NoNewline -ForegroundColor Gray
        Show-Busy "$Status $d"
        Start-Sleep -Milliseconds 250; $i++
    }
    Write-Host ("`r" + (' ' * 118) + "`r") -NoNewline
    Hide-Busy
    return $true
}
function Get-IpType([string]$Ip) {
    # internal = RFC 1918, loopback, link-local, CGNAT, IPv6 ULA / link-local
    $a = $null
    if (-not [Net.IPAddress]::TryParse(($Ip -replace '^\[|\]$', ''), [ref]$a)) { return 'unknown' }
    $b = $a.GetAddressBytes()
    if ($a.AddressFamily -eq 'InterNetwork') {
        if ($b[0] -eq 10 -or $b[0] -eq 127 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or
            ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)) { return 'internal' }
        return 'public'
    }
    if ([Net.IPAddress]::IsLoopback($a) -or $a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or (($b[0] -band 0xFE) -eq 0xFC)) { return 'internal' }
    return 'public'
}
function ConvertTo-SafeText([string]$s, [int]$Max = 0) {
    # Log content is attacker-controlled: remove control characters (incl. terminal escape sequences)
    $c = [regex]::Replace([string]$s, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\x9B]', '?')
    if ($Max -gt 0 -and $c.Length -gt $Max) { $c = $c.Substring(0, $Max - 1) + '~' }
    return $c
}
function Resolve-StringExpr([string]$Expr) {
    # Joins string pieces of a VB / C# / PowerShell expression: "a" & Chr(47) & "b" -> a/b
    $q = '[\u0022\u201C\u201D\u201E]'
    $parts = [regex]::Matches($Expr, "(?:Chr|ChrW|char)\(\s*(\d{1,5})\s*\)|\[char\]\s*(\d{1,5})|$q([^\u0022\u201C\u201D\u201E]*)$q|'([^']*)'|(,)")
    $out = foreach ($p in $parts) {
        if ($p.Groups[1].Success) { [string][char][int]$p.Groups[1].Value }
        elseif ($p.Groups[2].Success) { [string][char][int]$p.Groups[2].Value }
        elseif ($p.Groups[3].Success) { $p.Groups[3].Value }
        elseif ($p.Groups[4].Success) { $p.Groups[4].Value }
        else { ' ' }
    }
    return (@($out) -join '')
}
function Get-CommandMeaning([string]$Cmd) {
    $m = New-Object System.Collections.Generic.List[string]
    $sev = 'test'
    if ($Cmd -match '(?i)\bwhoami\b') { $m.Add('whoami shows the account the web server runs as') }
    if ($Cmd -match '(?i)\becho\b') { $m.Add('echo prints a marker that proves the command ran') }
    if ($Cmd -match '(?i)\bset\s+/a\b') { $m.Add('set /a calculates a number as a unique proof of execution') }
    if ($Cmd -match '(?i)\b(ping|nslookup)\b') { $m.Add('ping / nslookup contacts an outside address - an out-of-band test') }
    if ($Cmd -match '(?i)\b(hostname|ipconfig|systeminfo|tasklist|net\s+(group|view|share)|nltest|quser|dir)\b') { $m.Add('collects information about the server and the network'); $sev = 'recon' }
    if ($Cmd -match '(?i)\b(certutil|bitsadmin|curl|wget|mshta|rundll32|regsvr32|msiexec)\b|https?://') { $m.Add('downloads or starts further code'); $sev = 'takeover' }
    if ($Cmd -match '(?i)powershell|pwsh') {
        $m.Add('starts PowerShell'); $sev = 'takeover'
        $enc = [regex]::Match($Cmd, '(?i)-e(nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{16,})')
        if ($enc.Success) { try { $m.Add("hidden PowerShell command: '$(ConvertTo-SafeText ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($enc.Groups[2].Value))) 200)'") } catch { } }
    }
    if ($Cmd -match '(?i)net\s+user\s+\S+.*?/add|net\s+localgroup|schtasks|reg\s+add|sc\s+create|New-Service') { $m.Add('creates accounts, scheduled tasks, services or registry entries - persistence'); $sev = 'takeover' }
    if ($Cmd -match '(?i)>\s*\S+\.(aspx|ashx|asmx|asp)|copy\s.+\.(aspx|ashx)') { $m.Add('writes a web page file - possible web shell'); $sev = 'takeover' }
    if (-not $m.Count) { $m.Add('the command is not one of the patterns this script knows - review it'); $sev = 'unknown' }
    return [pscustomobject]@{ Text = ($m -join '; '); Level = $sev }
}
function Get-PayloadInfo([string]$Request) {
    # Explains a NemesIIS request. Never throws: anything unknown ends in a clear fallback.
    $fallback = [pscustomobject]@{ Purpose = 'Unrecognised payload'; Effect = 'This request matches the NemesIIS attack pattern, but its content could not be interpreted automatically. Treat it as a possible attack and have the decoded request (HTML report / CSV) reviewed by someone with security experience.'; Command = ''; Techniques = @(); Indicators = @(); Decoded = (ConvertTo-SafeText $Request); Known = $false }
    try {
        # 1) Decode: IIS logs a space as '+'; up to three rounds of URL decoding (double encoding)
        $t = $Request -replace '\+', ' '
        for ($r = 0; $r -lt 3; $r++) { try { $n = [uri]::UnescapeDataString($t) } catch { break }; if ($n -eq $t) { break }; $t = $n }
        $t = ConvertTo-SafeText $t
        $q = '[\u0022\u201C\u201D\u201E]'

        # 2) Technique (how the request reaches the compiler)
        $tech = New-Object System.Collections.Generic.List[string]
        if ($t -match '\(X\([^)]*\)\)') { $tech.Add('cookieless-session segment (X(...)) routes the request into ASP.NET') }
        if ($t -match '#If|#Const|#End ?If') { $tech.Add('VB.NET compiler directives (#If / #Const) smuggle code into the page compilation') }
        if ($t -match 'Shared Sub New|static\s+\w+\s*\(\s*\)') { $tech.Add('a static constructor would run the code as soon as the page is compiled') }
        if ($t -match '<%|runat\s*=\s*.?server') { $tech.Add('ASP.NET page markup (<% %> / runat=server) is injected') }
        if ($t -match '(\.\.[\\/]){3,}') { $tech.Add('path traversal (../ and ..\) leads to a page that exists on every server') }
        if ($t -match 'WinSxS[\\/][^\\/ ]*aspnet_webadmin') { $tech.Add('target page: ASP.NET Web Site Administration Tool in the Windows component store (WinSxS)') }

        # 3) Indicators: URLs, host names, IP addresses inside the payload
        $ioc = New-Object System.Collections.Generic.List[string]
        foreach ($u in [regex]::Matches($t, '(?i)\b(?:https?|ftp)://[^\s\u0022\u201C\u201D\u201E''<>)]+')) { if (-not $ioc.Contains($u.Value)) { $ioc.Add($u.Value) } }
        foreach ($u in [regex]::Matches($t, '\b(?:\d{1,3}\.){3}\d{1,3}\b')) { if ($u.Value -notmatch '^4\.0\.|^0\.' -and -not $ioc.Contains($u.Value)) { $ioc.Add($u.Value) } }
        foreach ($u in [regex]::Matches($t, '(?i)\b[a-z0-9-]+\.(?:oast\.(?:fun|live|site|online|pro|me)|interact\.sh|burpcollaborator\.net|dnslog\.cn|requestbin\.net|ngrok\.io)\b')) { if (-not $ioc.Contains($u.Value)) { $ioc.Add($u.Value) } }

        # 4) Payload: what would have run (several findings possible, the strongest one is the purpose)
        $found = New-Object System.Collections.Generic.List[object]
        $hm = [regex]::Match($t, "Headers\(\s*$q([^\u0022\u201C\u201D\u201E]+)$q\s*\)\s*=\s*$q([^\u0022\u201C\u201D\u201E]*)$q")
        if (-not $hm.Success) { $hm = [regex]::Match($t, "(?:AddHeader|AppendHeader)\(\s*$q([^\u0022\u201C\u201D\u201E]+)$q\s*,\s*$q([^\u0022\u201C\u201D\u201E]*)$q") }
        if ($hm.Success) { $found.Add([pscustomobject]@{ Rank = 1; Purpose = 'Vulnerability probe'; Effect = "sets the response header '$($hm.Groups[1].Value): $($hm.Groups[2].Value)' - if the header comes back, the attacker knows injected code runs. Changes nothing on the server." }) }
        elseif ($t -match 'Response\.Write\(\s*' + $q + '[^\u0022\u201C\u201D\u201E]{1,80}' + $q + '\s*\)' -and $t -notmatch 'CreateObject|Process|WebClient|File\.') {
            $found.Add([pscustomobject]@{ Rank = 1; Purpose = 'Vulnerability probe'; Effect = 'writes a fixed text into the response - checks whether injected code runs. Changes nothing on the server.' })
        }
        if ($t -match '(?i)Thread\.Sleep|Threading\.Thread\.Sleep|Task\.Delay') { $found.Add([pscustomobject]@{ Rank = 1; Purpose = 'Vulnerability probe (timing)'; Effect = 'delays the response - the attacker measures the delay to see whether injected code runs.' }) }
        if ($t -match '(?i)Dns\.GetHost|nslookup|\.oast\.|interact\.sh|burpcollaborator') { $found.Add([pscustomobject]@{ Rank = 1; Purpose = 'Vulnerability probe (out-of-band)'; Effect = 'makes the server contact an outside address (DNS / HTTP) - if the contact arrives, the attacker knows injected code runs.' }) }
        $cmd = ''
        $ex = [regex]::Match($t, '(?i)CreateObject\(\s*' + $q + '\s*WScript\.Shell\s*' + $q + '\s*\)\s*\.\s*(?:Exec|Run)\((.+?)\)\s*(?:\.StdOut|\)|r\.End|End |$)')
        if (-not $ex.Success) { $ex = [regex]::Match($t, '(?i)Process\.Start\((.+?)\)\s*(?:\.|\)|End |$)') }
        if (-not $ex.Success) { $ex = [regex]::Match($t, '(?i)(?:FileName|Arguments)\s*=\s*(.+?)(?:\r|\n|\s(?:Dim|r\.|End |p\.)|$)') }
        if ($ex.Success) {
            $cmd = Resolve-StringExpr $ex.Groups[1].Value
            if (-not $cmd) { $cmd = $ex.Groups[1].Value }
            $cm = Get-CommandMeaning $cmd
            $rank = switch ($cm.Level) { 'takeover' { 5 } 'recon' { 4 } 'unknown' { 4 } default { 3 } }
            $eff = "runs '$(ConvertTo-SafeText $cmd 160)': $($cm.Text)."
            if ($cm.Level -eq 'test') { $eff += ' A test whether commands can be executed - if it had worked, the attacker would have had full control.' }
            if ($cm.Level -eq 'takeover') { $eff += ' This is a real takeover attempt, not just a test.' }
            $found.Add([pscustomobject]@{ Rank = $rank; Purpose = 'Remote command execution'; Effect = $eff })
        } elseif ($t -match '(?i)WScript\.Shell|Diagnostics\.Process|cmd\.exe|powershell') {
            $found.Add([pscustomobject]@{ Rank = 4; Purpose = 'Remote command execution'; Effect = 'tries to start a program or command; the exact command could not be reconstructed - review the decoded request.' })
        }
        if ($t -match '(?i)File\.(WriteAll|AppendAll|Create|Copy|Move)|CreateTextFile|StreamWriter|FileStream|SaveAs\(') {
            $fn = [regex]::Match($t, '(?i)[A-Za-z]:\\[^\u0022\u201C\u201D\u201E''<>|\r\n]+?\.(aspx|ashx|asmx|asp|config|dll|exe|ps1|bat|txt)\b')
            $found.Add([pscustomobject]@{ Rank = 5; Purpose = 'File write'; Effect = 'writes a file on the server' + $(if ($fn.Success) { " ('$($fn.Value)')" } else { '' }) + ' - typical for planting a web shell. Check whether that file exists.' })
        }
        if ($t -match '(?i)WebClient|DownloadString|DownloadFile|DownloadData|HttpWebRequest|XMLHTTP|HttpClient|WinHttp') {
            $found.Add([pscustomobject]@{ Rank = 5; Purpose = 'Download'; Effect = 'downloads content from the internet' + $(if ($ioc.Count) { " ($($ioc[0]))" } else { '' }) + ' - usually the next stage of the attack.' })
        }
        if ($t -match '(?i)Assembly\.Load|FromBase64String|Reflection\.|Activator\.CreateInstance') {
            $found.Add([pscustomobject]@{ Rank = 5; Purpose = 'In-memory code'; Effect = 'loads hidden code directly into memory (no file on disk) - a real takeover attempt.' })
        }
        if ($t -match '(?i)File\.ReadAll|OpenText|machineKey|web\.config|ConnectionStrings|Environment\.GetEnvironmentVariable') {
            $found.Add([pscustomobject]@{ Rank = 4; Purpose = 'Data theft'; Effect = 'reads files or secrets (e.g. web.config, machineKey, connection strings) - if it worked: change those secrets.' })
        }
        # Base64 blobs that decode to readable text
        foreach ($b in [regex]::Matches($t, '[A-Za-z0-9+/]{40,}={0,2}')) {
            try {
                $bytes = [Convert]::FromBase64String($b.Value)
                $txt = [Text.Encoding]::UTF8.GetString($bytes); if ($txt -match '\x00') { $txt = [Text.Encoding]::Unicode.GetString($bytes) }
                if (($txt -replace '[\x20-\x7E\r\n\t]', '').Length -lt [Math]::Max(1, $txt.Length / 20)) { $found.Add([pscustomobject]@{ Rank = 4; Purpose = 'Hidden content (Base64)'; Effect = "contains Base64-encoded text: '$(ConvertTo-SafeText $txt 160)'" }) }
            } catch { }
        }

        if (-not $found.Count) {
            $fallback.Techniques = @($tech); $fallback.Indicators = @($ioc); $fallback.Decoded = $t
            return $fallback
        }
        $top = $found | Sort-Object Rank -Descending | Select-Object -First 1
        $effect = (@($found | Sort-Object Rank -Descending | ForEach-Object { $_.Effect } | Select-Object -Unique) -join ' Also: ')
        return [pscustomobject]@{ Purpose = $top.Purpose; Effect = $effect; Command = $cmd; Techniques = @($tech); Indicators = @($ioc); Decoded = $t; Known = $true }
    } catch {
        $fallback.Effect += " (Analysis error: $($_.Exception.Message))"
        return $fallback
    }
}
function Get-StatusClass([string]$Status) {
    # success / exec = the attack may have worked; rejected = it did not; open = cannot be decided from the log
    switch -Regex ($Status) {
        '^2\d\d$'          { 'success'; break }
        '^500$'            { 'exec'; break }
        '^(400|401|403|404|405|406|411|413|414|415|431)$' { 'rejected'; break }
        '^4\d\d$'          { 'rejected'; break }
        '^3\d\d$'          { 'open'; break }
        '^5\d\d$'          { 'open'; break }
        default            { 'open' }
    }
}
function Get-StatusMeaning([string]$Status) {
    switch -Regex ($Status) {
        '^2\d\d$'     { 'answered successfully - the attack may have worked'; break }
        '^500$'       { 'internal server error - the injected code may have been compiled and run'; break }
        '^400$'       { 'rejected as an invalid request'; break }
        '^40[13]$'    { 'blocked (authentication / access denied)'; break }
        '^404$'       { 'not found - the targeted page did not exist'; break }
        '^405$'       { 'method not allowed - rejected'; break }
        '^41[34]$'    { 'request or URL too long - rejected'; break }
        '^431$'       { 'headers too large - rejected'; break }
        '^429$'       { 'too many requests - rate limited, rejected'; break }
        '^4\d\d$'     { 'rejected by the server (client error)'; break }
        '^30[1278]$'  { 'redirected - whether the request ran somewhere else is not covered by this check, review manually'; break }
        '^304$'       { 'not modified - unusual for an attack request, review manually'; break }
        '^3\d\d$'     { 'redirect / other 3xx - not covered by this check, review manually'; break }
        '^50[234]$'   { 'gateway error / service unavailable - the application may have crashed or a component in front failed; whether the attack worked cannot be decided from the log, review manually'; break }
        '^5\d\d$'     { 'server error - not covered by this check, review manually'; break }
        '^$|^-$'      { 'no status logged - not covered by this check, review manually'; break }
        default       { "status '$Status' is not covered by this check - review manually" }
    }
}
function Write-AhoLogoFrame([int]$Sway, [int]$Phase) {
    # Pure ASCII logo: works in the classic Windows console, over RDP and in transcripts
    $anchor = @('    _    ', '   (_)   ', ' ---|--- ', '\_  |  _/', '  \_|_/  ')
    $aho    = @('', '   _   _        ', '  /_\ | |_  ___ ', ' / _ \| '' \/ _ \', '/_/ \_\_||_\___/')
    $iis    = @('', ' ___ ___ ___ ', '|_ _|_ _/ __|', ' | | | |\__ \', '|___|___|___/')
    for ($i = 0; $i -lt 5; $i++) {
        Write-Host '  ' -NoNewline
        Write-Host ((' ' * (1 + $Sway) + $anchor[$i]).PadRight(12)) -ForegroundColor Green -NoNewline
        Write-Host ($aho[$i].PadRight(16)) -ForegroundColor White -NoNewline
        Write-Host ($iis[$i].PadRight(14)) -ForegroundColor Green
    }
    $wave = if ($Phase % 2) { '^~' * 21 } else { '~^' * 21 }
    Write-Host ('  ' + $wave) -ForegroundColor DarkCyan
}
function Show-AhoLogo {
    Write-Host ''
    Write-AhoLogoFrame 0 0
    # Short animation: the anchor sways on the waves (console only, never in -NonInteractive runs)
    if ($NonInteractive -or $Host.Name -ne 'ConsoleHost' -or $env:AHOIIS_NO_ANIMATION) { return }
    try {
        $raw = $Host.UI.RawUI
        $end = $raw.CursorPosition
        $top = New-Object System.Management.Automation.Host.Coordinates 0, ($end.Y - 6)
        if ($top.Y -lt 0) { return }
        foreach ($k in 1..11) {
            $raw.CursorPosition = $top
            Write-AhoLogoFrame (@(0, 1, 2, 2, 1, 0, 0, 1, 2, 1, 0, 0)[$k]) $k
            Start-Sleep -Milliseconds 80
        }
        $raw.CursorPosition = $top
        Write-AhoLogoFrame 0 0
    } catch { }
}
function Wait-User { if (-not $NonInteractive) { [void](Read-Host '  >> Press Enter to continue') } }
function Add-Action([int]$Prio, [string]$Text, [string]$Command) {
    $Actions.Add([pscustomobject]@{ Priority = $Prio; Action = $Text; Command = $Command })
}

# =================================================================================================
# Stage 0 - system
# =================================================================================================
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host ''
Show-AhoLogo
Write-Host '  Exchange & IIS checks  -  remote and local' -ForegroundColor White
Write-Host '  NemesIIS CVE-2026-142748 - iis2bleed CVE-2026-145705 - IIS path bypass CVE-2026-105519 - plus hardening' -ForegroundColor DarkGray
Write-Host ''
Write-Host "  $ToolName $ScriptVersion" -ForegroundColor Green -NoNewline; Write-Host "  -  released $Released  -  build data as of $DataAsOf  -  " -NoNewline; Write-Host $RepoUrl -ForegroundColor DarkGray
Write-Host ''
foreach ($l in ([regex]::Matches("Disclaimer: $Disclaimer", '.{1,96}(\s|$)') | ForEach-Object { $_.Value.TrimEnd() })) { Write-Host "  $l" -ForegroundColor DarkGray }
Write-Stage "Server $env:COMPUTERNAME"
Write-Explain "It checks the patch status, looks for signs of attacks and gives you a numbered to-do list.`nIt only changes something (install updates, reboot) if you choose and confirm it."
if (-not $isAdmin) {
    Write-Host ''
    Write-Line 'WARN' 'Not started as Administrator - several checks will be incomplete.' 'Right-click PowerShell -> "Run as administrator", then start the script again.'
    if (-not (Ask 'Continue anyway?' $false)) { exit 1 }
}

$cv       = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build    = "$($cv.CurrentBuildNumber)"
$ubr      = [int]$cv.UBR
$isServer = $cv.InstallationType -ne 'Client'
$key      = if ($build -eq '26100') { if ($isServer) { '26100-Server' } else { '26100-Client' } } else { $build }
$os       = Get-CimInstance Win32_OperatingSystem
$boot     = $os.LastBootUpTime

$hasIIS   = [bool](Get-Service W3SVC -ErrorAction SilentlyContinue)
$appHost  = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
$appHostText = ''
if ($hasIIS -and (Test-Path $appHost)) { $appHostText = Get-Content -LiteralPath $appHost -Raw -ErrorAction SilentlyContinue }
$hasAspNet4 = $appHostText -match 'ManagedPipelineHandler|aspnet_isapi\.dll|managedRuntimeVersion="v4\.0"'
$sw4 = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
if (-not (Test-Path $sw4)) { $sw4 = Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\System.Web.dll' }

$exSetupKey = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -ErrorAction SilentlyContinue
$isExchange = [bool]$exSetupKey
$exInstall  = if ($exSetupKey) { $exSetupKey.MsiInstallPath } else { $null }

$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'Windows components' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
$pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($pfro) { $pending += 'file replacements' }

# Web site folders (used in stages 2 and 3)
$Sites = @()
if ($hasIIS) {
    try {
        Import-Module WebAdministration -ErrorAction Stop
        $Sites = @(Get-Website | ForEach-Object {
            [pscustomobject]@{ Name = $_.Name; Path = [Environment]::ExpandEnvironmentVariables($_.physicalPath); Bindings = (($_.bindings.Collection | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) -join ', ') }
        })
    } catch { }
}

Write-Host ''
Write-Host ('  System      : {0} {1}, build {2}.{3}' -f $cv.ProductName, $cv.DisplayVersion, $build, $ubr)
Write-Host ('  Last boot   : {0}{1}' -f $boot, $(if ($pending) { '   REBOOT PENDING (' + ($pending -join ', ') + ')' } else { '' }))
Write-Host ('  IIS         : {0}' -f $(if ($hasIIS) { "installed, $($Sites.Count) web site(s)" + $(if ($hasAspNet4) { ', classic ASP.NET 4.x configured' } else { '' }) } else { 'not installed' }))
if ($isExchange) { Write-Host  "  Exchange    : installed ($exInstall)" }
foreach ($s in $Sites) { Write-Host ('                - {0}  [{1}]' -f $s.Name, $s.Bindings) -ForegroundColor Gray }

$internet = $true
if (-not $NonInteractive) {
    Write-Host ''
    $internet = Ask 'Is this server reachable from the internet (directly or via reverse proxy / port forwarding)?' $true
}

# =================================================================================================
# Stage 1 - patch status
# =================================================================================================
Write-Stage 'Stage 1 of 4 - Patch status'
Write-Explain "For each vulnerability the script compares the running build / file version with the first fixed one.`nIt also looks for updates that are already installed but only become active after a reboot."

# Installed and pending Windows cumulative updates (Component Based Servicing)
$Rollups = @()
Show-Busy 'Reading installed Windows updates ...'
$cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
try {
    $Rollups = @(Get-ChildItem $cbs -ErrorAction Stop | Where-Object { $_.PSChildName -like 'Package_for_RollupFix~*' } | ForEach-Object {
        $n = $_.PSChildName
        $st = (Get-ItemProperty -LiteralPath $_.PSPath -Name CurrentState -ErrorAction SilentlyContinue).CurrentState
        if ($n -match '~~(\d+)\.(\d+)\.') { [pscustomobject]@{ Build = $matches[1]; Ubr = [int]$matches[2]; State = [int]$st } }
    })
} catch { }
# CurrentState: 112 = installed, 96 = install pending (reboot), 101 = partially installed, 64 = staged
$pendingRollup = $Rollups | Where-Object { $_.Build -eq $build -and $_.State -in 96, 101 } | Sort-Object Ubr -Descending | Select-Object -First 1

# Windows Update history (also covers .NET Framework updates)
$WuHistory = @()
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $total = $searcher.GetTotalHistoryCount()
    if ($total -gt 0) {
        $WuHistory = @($searcher.QueryHistory(0, [Math]::Min($total, 300)) | Where-Object { $_.Operation -eq 1 } |
            Select-Object @{ n = 'Date'; e = { $_.Date.ToLocalTime() } }, Title, @{ n = 'Result'; e = { switch ($_.ResultCode) { 2 { 'Succeeded' } 3 { 'Succeeded with errors' } 4 { 'Failed' } 5 { 'Aborted' } default { 'In progress' } } } })
    }
} catch { }
$recentWu = @($WuHistory | Where-Object { $_.Date -ge [datetime]'2026-12-08' })
Hide-Busy
$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object { $_.HotFixID })

$afterReboot = ' Then REBOOT - updates are only active after a restart.'

# --- CVE-2026-105519 -------------------------------------------------------------------------------
$id = 'CVE-2026-105519'; $nm = 'IIS path bypass (forms authentication)'
if (-not $hasIIS) {
    $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'NOT AFFECTED'; Detail = 'IIS is not installed.'; Kb = '' })
} elseif (-not $Fix105519.ContainsKey($key)) {
    $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'UNKNOWN'; Detail = "OS build $build is not listed by Microsoft for this update (out of support?)."; Kb = '' })
} else {
    $f = $Fix105519[$key]
    if ($ubr -ge $f.Full) {
        $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'PATCHED'; Detail = "Running build $build.$ubr >= $build.$($f.Full)."; Kb = $f.Kb })
    } elseif ($f.Hot -and $ubr -ge $f.Hot) {
        $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'UNKNOWN'; Detail = "Build $build.$ubr matches the hotpatch level ($build.$($f.Hot)) or an older regular build. Check whether hotpatch is used and $($f.Kb) is installed."; Kb = $f.Kb })
    } elseif ($pendingRollup -and $pendingRollup.Ubr -ge $f.Full) {
        $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'PENDING REBOOT'; Detail = "Update to $build.$($pendingRollup.Ubr) is installed but NOT active. Running build: $build.$ubr."; Kb = $f.Kb })
    } else {
        $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'MISSING'; Detail = "Running build $build.$ubr < $build.$($f.Full). Out-of-band update of 2026-12-10 missing. Actively exploited."; Kb = $f.Kb })
    }
}

# --- CVE-2026-145705 iis2bleed ---------------------------------------------------------------------
$id = 'CVE-2026-145705'; $nm = 'iis2bleed (HTTP.sys)'
$h2reg = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
$h2off = ($h2reg.EnableHttp2Tls -eq 0)
$kb145 = if ($Fix105519.ContainsKey($key)) { $Fix105519[$key].Kb } else { 'latest cumulative update' }
if (-not $Fix145705.ContainsKey($key)) {
    $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'UNKNOWN'; Detail = "OS build $build is not in the table."; Kb = '' })
} elseif ($ubr -ge $Fix145705[$key]) {
    $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'PATCHED'; Detail = "Running build $build.$ubr >= $build.$($Fix145705[$key])."; Kb = $kb145 })
} elseif ($pendingRollup -and $pendingRollup.Ubr -ge $Fix145705[$key]) {
    $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'PENDING REBOOT'; Detail = "Update to $build.$($pendingRollup.Ubr) is installed but NOT active."; Kb = $kb145 })
} else {
    $d = "Running build $build.$ubr < $build.$($Fix145705[$key])."
    if ($h2off) { $d += ' HTTP/2 over TLS is disabled in the registry (reduces the risk, does not fix it).' }
    $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'MISSING'; Detail = $d; Kb = $kb145 })
}

# --- CVE-2026-142748 NemesIIS ----------------------------------------------------------------------
$id = 'CVE-2026-142748'; $nm = 'NemesIIS (ASP.NET / .NET Framework)'
$netFv = $null
if (Test-Path $sw4) { $netFv = [version](((Get-Item $sw4).VersionInfo.FileVersion) -replace '\s.*$', '') }
if (-not $netFv) {
    $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'NOT AFFECTED'; Detail = '.NET Framework 4.x (System.Web.dll) not found.'; Kb = '' })
} else {
    $fix = Get-NetFix $netFv
    $netPending = ($pfro -join ' ') -match 'System\.Web\.dll' -or [bool]($recentWu | Where-Object { $_.Title -match '\.NET Framework' -and $_.Result -like 'Succeeded*' })
    $note = if ($hasIIS -and -not $hasAspNet4) { ' Classic ASP.NET does not seem to be configured in IIS (lower risk).' } elseif (-not $hasIIS) { ' IIS not installed (not reachable this way) - install the update anyway.' } else { '' }
    if (-not $fix) {
        $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'UNKNOWN'; Detail = "System.Web.dll $netFv - branch not in the table.$note"; Kb = '' })
    } elseif ($netFv -ge $fix) {
        $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'PATCHED'; Detail = "System.Web.dll $netFv >= $fix."; Kb = '.NET Framework update 2026-12' })
    } elseif ($netPending) {
        $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = 'PENDING REBOOT'; Detail = "A .NET Framework update was installed since 2026-12-08, but System.Web.dll is still $netFv (< $fix)."; Kb = '.NET Framework update 2026-12' })
    } else {
        $PatchResults.Add([pscustomobject]@{ Id = $id; Name = $nm; State = $(if ($hasIIS) { 'MISSING' } else { 'WARN' }); Detail = "System.Web.dll $netFv < $fix. .NET Framework update of 2026-12-08 missing. Mass exploitation.$note"; Kb = '.NET Framework update 2026-12' })
    }
}

# --- Output stage 1 --------------------------------------------------------------------------------
Write-Host ''
foreach ($p in $PatchResults) { Write-Line $p.State ("{0} {1}" -f $p.Id, $p.Name) ($p.Detail + "`nDetails: $CveUrl$($p.Id)") }

# Worker processes that still run old code after a .NET update without reboot / iisreset
if ($hasIIS -and $netFv) {
    $swTime = (Get-Item $sw4).LastWriteTime
    $oldW3 = @(Get-Process w3wp -ErrorAction SilentlyContinue | Where-Object { $_.StartTime -and $_.StartTime -lt $swTime })
    if ($oldW3.Count) {
        Write-Line 'WARN' "$($oldW3.Count) IIS worker process(es) started before System.Web.dll was updated - they still run the old code." 'Run "iisreset" (or reboot).'
        Add-Action 2 'IIS worker processes still run the old .NET code: restart IIS.' 'iisreset'
    }
}
if ($recentWu.Count) {
    Write-Host ''
    Write-Host '  Updates installed since 2026-12-08 (Windows Update history):' -ForegroundColor Cyan
    $recentWu | Select-Object -First 10 | ForEach-Object { Write-Host ('    {0:yyyy-MM-dd HH:mm}  {1,-22} {2}' -f $_.Date, $_.Result, $_.Title) -ForegroundColor Gray }
}

$missing = @($PatchResults | Where-Object State -eq 'MISSING')
$pendingP = @($PatchResults | Where-Object State -eq 'PENDING REBOOT')
Write-Host ''
if ($missing.Count) {
    Write-Explain "RESULT: $($missing.Count) vulnerability/ies NOT patched. What to install:"
    $kbs = @($missing | ForEach-Object Kb | Where-Object { $_ } | Select-Object -Unique)
    foreach ($k in $kbs) {
        $q = ($k -replace '\s.*$', '')
        Write-Host "     - $k" -ForegroundColor Red
        if ($q -like 'KB*') { Write-Host "       Microsoft Update Catalog: $CatalogUrl$q" -ForegroundColor Gray }
    }
    Write-Explain "   The .NET Framework update is a SEPARATE package from the Windows update - install both.`n   Windows Update / WSUS: search for updates, install, reboot. Then run this script again."
} elseif ($pendingP.Count) {
    Write-Explain 'RESULT: updates are installed but not active yet. The server is still vulnerable until it is rebooted.'
} elseif (@($PatchResults | Where-Object State -eq 'UNKNOWN').Count) {
    Write-Explain 'RESULT: patch status could not be determined for every vulnerability - see the notes above.'
    Add-Action 2 'Patch status unclear: check build / installed updates manually in the Microsoft Security Update Guide.' 'https://msrc.microsoft.com/update-guide'
} else {
    Write-Explain 'RESULT: all three vulnerabilities are patched and active.'
}
if ($pending -and -not $pendingP.Count) {
    Write-Line 'INFO' "A reboot is pending ($($pending -join ', ')) - unrelated to these three fixes, but reboot soon."
}

# =================================================================================================
# Decision: what first?
# =================================================================================================
$RebootNeeded = [bool]$pendingP.Count
$Installed = $false
function Select-Option([string]$Title, [string[]]$Options, [int]$Default) {
    if ($NonInteractive) { return $Default }
    Write-Host ''
    Write-Host "  $Title" -ForegroundColor Cyan
    for ($n = 1; $n -le $Options.Count; $n++) { Write-Host ("   [{0}] {1}" -f $n, $Options[$n - 1]) }
    while ($true) {
        $a = Read-Host "  >> Your choice [$Default]"
        if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
        $num = 0
        if ([int]::TryParse($a, [ref]$num) -and $num -ge 1 -and $num -le $Options.Count) { return $num }
    }
}

function Find-WuUpdates([int]$ServerSelection) {
    # Runs the Windows Update search in a background job so the console can show progress
    $job = Start-Job -ArgumentList $ServerSelection -ScriptBlock {
        param($sel)
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'AhoIIS-Local'
        $searcher = $session.CreateUpdateSearcher()
        $searcher.ServerSelection = $sel          # 0 = default (WSUS if configured), 2 = Microsoft Update online
        $res = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
        foreach ($u in $res.Updates) {
            [pscustomobject]@{ Id = $u.Identity.UpdateID; Title = $u.Title; Kbs = @($u.KBArticleIDs); Date = $u.LastDeploymentChangeTime }
        }
    }
    $label = if ($ServerSelection -eq 2) { 'Searching Microsoft Update (online)' } else { 'Searching Windows Update / WSUS' }
    if (-not (Wait-Spinner { $job.State -in 'Completed', 'Failed', 'Stopped', 'Blocked' } $label { 'this can take several minutes' } 900)) {
        Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue
        throw 'Windows Update search did not finish within 15 minutes.'
    }
    $err = $job.ChildJobs[0].Error | Select-Object -First 1
    $out = @(Receive-Job $job -ErrorAction SilentlyContinue)
    Remove-Job $job -Force -ErrorAction SilentlyContinue
    if ($err -and -not $out.Count) { throw $err.Exception }
    return $out
}

function Install-WuUpdates([string[]]$Ids, [int]$ServerSelection) {
    $job = Start-Job -ArgumentList $Ids, $ServerSelection -ScriptBlock {
        param($ids, $sel)
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'AhoIIS-Local'
        $searcher = $session.CreateUpdateSearcher(); $searcher.ServerSelection = $sel
        $coll = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($id in $ids) {
            foreach ($u in $searcher.Search("UpdateID='$id'").Updates) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
        }
        $dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll; [void]$dl.Download()
        $inst = $session.CreateUpdateInstaller(); $inst.Updates = $coll
        $res = $inst.Install()
        for ($n = 0; $n -lt $coll.Count; $n++) { [pscustomobject]@{ Title = $coll.Item($n).Title; Code = $res.GetUpdateResult($n).ResultCode; Reboot = $res.RebootRequired } }
    }
    [void](Wait-Spinner { $job.State -in 'Completed', 'Failed', 'Stopped', 'Blocked' } 'Downloading and installing updates' { 'do not close this window' } 0)
    $err = $job.ChildJobs[0].Error | Select-Object -First 1
    $out = @(Receive-Job $job -ErrorAction SilentlyContinue)
    Remove-Job $job -Force -ErrorAction SilentlyContinue
    if ($err -and -not $out.Count) { throw $err.Exception }
    return $out
}

function Install-MsuFiles([IO.FileInfo[]]$Files) {
    $ok = $true; $n = 0
    foreach ($f in $Files) {
        $n++
        Write-Host "  Installing $($f.Name) ($n/$($Files.Count)) ..." -ForegroundColor Gray
        $p = Start-Process -FilePath "$env:windir\System32\wusa.exe" -ArgumentList "`"$($f.FullName)`" /quiet /norestart" -PassThru
        [void](Wait-Spinner { $p.HasExited } "Installing $($f.Name)" { '' } 0)
        switch ($p.ExitCode) {
            0          { Write-Line 'OK' "Installed: $($f.Name)" }
            3010       { Write-Line 'OK' "Installed, reboot required: $($f.Name)"; $script:RebootNeeded = $true }
            2359302    { Write-Line 'INFO' "Already installed: $($f.Name)" }
            '-2145124329' { Write-Line 'INFO' "Not applicable to this system: $($f.Name)" }
            default    { Write-Line 'WARN' "wusa exit code $($p.ExitCode): $($f.Name)"; $ok = $false }
        }
    }
    return $ok
}

function Install-DecUpdates {
    # Installs only the updates that close the open vulnerabilities
    $needKb  = @($missing | ForEach-Object { [regex]::Matches([string]$_.Kb, 'KB(\d+)') | ForEach-Object { $_.Groups[1].Value } } | Select-Object -Unique)
    $wantNet = [bool]($missing | Where-Object Id -eq 'CVE-2026-142748')
    $wuPol   = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
    $wuAu    = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
    $wsus    = if ($wuAu.UseWUServer -eq 1 -and $wuPol.WUServer) { $wuPol.WUServer } else { $null }
    $msuDir  = Join-Path $PSScriptRoot 'updates'

    Write-Stage 'Installing the missing updates'
    Write-Host ("  Update source : {0}" -f $(if ($wsus) { "WSUS $wsus" } else { 'Windows Update / Microsoft Update' }))
    Write-Host ("  Needed        : {0}{1}" -f (($needKb | ForEach-Object { "KB$_" }) -join ', '), $(if ($wantNet) { $(if ($needKb.Count) { ', ' } else { '' }) + '.NET Framework security update' } else { '' }))
    if ($pending.Count) {
        Write-Line 'WARN' "Another update is waiting for a reboot ($($pending -join ', '))." 'Windows Update usually offers a newer cumulative update only AFTER that reboot. If nothing is found below: reboot, run this script again.'
    }

    # 1) Windows Update / WSUS, then optionally Microsoft Update online
    $picked = @(); $sel = 0; $all = @()
    foreach ($try in 0, 2) {
        if ($try -eq 2) {
            if (-not $wsus) { break }
            if (-not (Ask 'Not offered by WSUS. Search Microsoft Update online instead (bypasses WSUS for this search)?' $true)) { break }
        }
        try { $all = @(Find-WuUpdates $try) } catch {
            $msg = $_.Exception.Message
            $why = switch -Regex ($msg) {
                '8024500C' { 'Blocked by group policy "Do not connect to any Windows Update Internet locations" - normal on WSUS-managed servers.'; break }
                '8024402C|80072EE2|80072EFD' { 'No connection to the update server (proxy, DNS or firewall).'; break }
                '80244022|80244017' { 'The update server answered with an error (overloaded / access denied).'; break }
                '80240438' { 'No route to the update service (proxy or policy).'; break }
                default { 'Policies may block online searches, or there is no internet access.' }
            }
            Write-Line 'WARN' "Windows Update search failed: $msg" $why
            continue
        }
        $picked = @($all | Where-Object { (@($_.Kbs | Where-Object { $needKb -contains $_ }).Count -gt 0) -or ($wantNet -and $_.Title -match '\.NET Framework' -and $_.Date -ge [datetime]'2026-12-08') })
        $sel = $try
        if ($picked.Count) { break }
        Write-Line 'INFO' ("{0} update(s) offered, none of them is a required one." -f $all.Count) $((($all | Select-Object -First 6 | ForEach-Object { "- $($_.Title)" }) -join "`n"))
    }

    if ($picked.Count) {
        Write-Host '  These updates will be installed:' -ForegroundColor Cyan
        $picked | ForEach-Object { Write-Host "    - $($_.Title)" }
        if (-not $NonInteractive -and -not (Ask "Download and install these $($picked.Count) update(s) now?" $true)) { return $false }
        try { $res = @(Install-WuUpdates ([string[]]($picked | ForEach-Object Id)) $sel) }
        catch { Write-Line 'WARN' "Installation failed: $($_.Exception.Message)" 'Install the updates manually via Windows Update / WSUS.'; return $false }
        $ok = $true
        foreach ($r in $res) {
            $txt = switch ($r.Code) { 2 { 'Succeeded' } 3 { 'Succeeded with errors' } 4 { 'Failed' } 5 { 'Aborted' } default { "Result $($r.Code)" } }
            if ($r.Code -notin 2, 3) { $ok = $false }
            Write-Line $(if ($r.Code -in 2, 3) { 'OK' } else { 'WARN' }) "$txt - $($r.Title)"
            if ($r.Reboot) { $script:RebootNeeded = $true }
        }
        return $ok
    }

    # 2) Fallback: .msu files from the Microsoft Update Catalog in the 'updates' folder next to the script
    $msu = @(Get-ChildItem -Path $msuDir -Filter *.msu -File -ErrorAction SilentlyContinue)
    if ($msu.Count) {
        Write-Host "  Found $($msu.Count) update package(s) in $msuDir :" -ForegroundColor Cyan
        $msu | ForEach-Object { Write-Host "    - $($_.Name)" }
        if ($NonInteractive -or (Ask 'Install these packages now?' $true)) { return (Install-MsuFiles $msu) }
        return $false
    }
    $links = @($needKb | ForEach-Object { "KB$_ (Windows):  $CatalogUrl" + "KB$_" })
    if ($wantNet) {
        $rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release -ErrorAction SilentlyContinue).Release
        $netName = if ($rel -ge 533320) { '4.8.1' } elseif ($rel -ge 528040) { '4.8' } else { '4.x' }
        $links += ".NET Framework $netName (December 2026 cumulative update):  " + $CatalogUrl + [uri]::EscapeDataString('2026-12 Cumulative Update for .NET Framework')
        $links += "  -> pick the entry for .NET Framework $netName, $($cv.ProductName) $($cv.DisplayVersion), x64"
    }
    $how = @()
    if ($wsus) {
        $how += "WSUS ($wsus): approve the updates in the WSUS console (Updates -> search for the KB / '.NET Framework' -> Approve),"
        $how += "  then on this server: UsoClient StartScan   (or wait for the next scan) and run this script again."
        $how += 'Or install them manually:'
    }
    $how += 'Microsoft Update Catalog (.msu files):'
    $how += $links | ForEach-Object { "  $_" }
    $how += "Put the .msu files into: $msuDir - then run this script again, it installs them from there."
    Write-Line 'WARN' 'The required updates are not offered here.' ($how -join "`n")
    return $false
}

$huntFirst = $true; $installAfter = $false
if ($missing.Count) {
    $def = if ($NonInteractive) { if ($InstallUpdates) { 1 } else { 3 } } else { 1 }
    $choice = Select-Option 'Patches are missing. What do you want to do first?' @(
        'Check for signs of attack first, then install the updates   (recommended - takes a few minutes; updates and reboot change files and restart IIS, which makes traces harder to see)',
        'Install the updates now, then check for signs of attack',
        'Only check - I will install the updates myself') $def
    switch ($choice) {
        1 { $installAfter = $true }
        2 { $huntFirst = $false }
        3 { }
    }
    if (-not $huntFirst) { $script:Installed = Install-DecUpdates }
} elseif ($pendingP.Count) {
    Write-Explain 'The fixes are installed but only become active after a reboot. The check for signs of attack runs first;'
    Write-Explain 'you will be asked about the reboot at the end.'
    Wait-User
} else {
    Wait-User
}

# =================================================================================================
# Stage 2 - signs of attack
# =================================================================================================
Write-Stage 'Stage 2 of 4 - Signs of attack'
$exposed = ($missing.Count + $pendingP.Count) -gt 0
$runHunt = $true
if ($exposed) {
    Write-Explain "Because at least one vulnerability is open, the script now checks whether it has already been exploited.`nNemesIIS has been exploited on a large scale since 2026-12-06, CVE-2026-105519 since about 2026-12-10."
} else {
    Write-Explain "All fixes are active. The attacks started BEFORE the patches were available, so a server that was`nreachable before patching can still have been compromised. Checking is strongly recommended."
    $runHunt = Ask "Search logs and files since $($Since.ToString('yyyy-MM-dd')) for signs of attack?" $true
}
if (-not $exposed -and -not $internet) { Write-Explain 'Server is not reachable from the internet - attack risk is lower (internal attackers remain possible).' }

$huntCsv = $null
$Attacks = @()
if ($runHunt -and $hasIIS) {
    # ---------- 2a IIS logs -----------------------------------------------------------------------
    $src = @'
using System; using System.Collections.Generic; using System.IO; using System.Text;
public static class IisDec26Hunter {
    public static long Lines, BytesTotal, BytesDone; public static int FileIndex, FileCount, Hits;
    public static System.Threading.Tasks.Task<List<string[]>> StartScan(string[] files, string minDate, string[] tokens) {
        return System.Threading.Tasks.Task.Run(() => Scan(files, minDate, tokens));
    }
    public static List<string[]> Scan(string[] files, string minDate, string[] tokens) {
        var res = new List<string[]>(); Lines = 0; BytesDone = 0; BytesTotal = 0; FileIndex = 0; FileCount = files.Length; Hits = 0;
        foreach (var f in files) { try { BytesTotal += new FileInfo(f).Length; } catch { } }
        long before = 0;
        foreach (var f in files) {
            FileIndex++;
            try {
                using (var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20))
                using (var sr = new StreamReader(fs, Encoding.UTF8, true, 1 << 20)) {
                    int iD=-1,iT=-1,iIp=-1,iM=-1,iS=-1,iQ=-1,iSt=-1,iU=-1,iX=-1,iUa=-1,n=0; string line;
                    while ((line = sr.ReadLine()) != null) {
                        if (line.Length == 0) continue;
                        if (line[0] == '#') {
                            if (line.StartsWith("#Fields:")) {
                                var h = line.Substring(8).Trim().Split(' '); n = h.Length; iD=iT=iIp=iM=iS=iQ=iSt=iU=iX=iUa=-1;
                                for (int i = 0; i < h.Length; i++) {
                                    string x = h[i].ToLowerInvariant();
                                    if (x == "date") iD = i; else if (x == "time") iT = i; else if (x == "c-ip") iIp = i;
                                    else if (x == "cs-method") iM = i; else if (x == "cs-uri-stem") iS = i; else if (x == "cs-uri-query") iQ = i;
                                    else if (x == "sc-status") iSt = i; else if (x == "cs-username") iU = i; else if (x == "cs(user-agent)") iUa = i;
                                    else if (x.Contains("x-forwarded-for")) iX = i;
                                }
                            }
                            continue;
                        }
                        if (n == 0 || iS < 0) continue;
                        if ((Lines & 0x3FFF) == 0) BytesDone = before + fs.Position;
                        if (line.Length >= 10 && string.CompareOrdinal(line, 0, minDate, 0, 10) < 0) { Lines++; continue; }
                        Lines++;
                        var v = line.Split(' '); if (v.Length != n) continue;
                        string s = v[iS], q = G(v, iQ);
                        string cat = null, why = null;
                        string tok = Token(s + "?" + q, tokens);
                        if (tok != null) { cat = "NemesIIS"; why = "token " + tok; }
                        else { why = Odd(s); if (why != null) cat = "PathBypass"; }
                        if (cat == null) continue;
                        res.Add(new string[] { G(v,iD)+" "+G(v,iT), G(v,iIp), G(v,iX), G(v,iM), s, q.Length > 300 ? q.Substring(0, 300) : q, G(v,iSt), G(v,iU), cat, why, G(v,iUa), Path.GetFileName(f) });
                        Hits++;
                    }
                }
            } catch (Exception ex) { res.Add(new string[] { "", "", "", "", "", "", "", "", "Error", "read error: " + ex.Message, "", Path.GetFileName(f) }); }
            try { before += new FileInfo(f).Length; } catch { }
            BytesDone = before;
        }
        BytesDone = BytesTotal;
        return res;
    }
    static string G(string[] v, int i) { return (i >= 0 && i < v.Length) ? v[i] : ""; }
    static string Token(string s, string[] tokens) {
        foreach (var t in tokens) if (s.IndexOf(t, StringComparison.OrdinalIgnoreCase) >= 0) return t;
        if (s.IndexOf('\u201C') >= 0 || s.IndexOf('\u201D') >= 0 || s.IndexOf('\u2028') >= 0 || s.IndexOf('\u2029') >= 0) return "unicode quote/separator";
        return null;
    }
    // Unusual path forms (IIS logs decoded paths; a space appears as '+')
    static string Odd(string s) {
        var w = new List<string>(); string l = s.ToLowerInvariant();
        if (l.Contains("::$")) w.Add("alternate data stream (::$)");
        if (s.IndexOf('\\') >= 0 || l.Contains("%5c")) w.Add("backslash");
        if (s.IndexOf(';') >= 0) w.Add("semicolon");
        if (s.Length > 1 && s.IndexOf("//", 1) >= 0) w.Add("double slash");
        if (s.Contains("./") || s.EndsWith(".") || s.Contains("+/") || s.EndsWith("+")) w.Add("dot/space at segment end");
        for (int i = 0; i + 1 < s.Length; i++) if (s[i] == '~' && char.IsDigit(s[i + 1])) { w.Add("8.3 short name"); break; }
        return w.Count == 0 ? null : string.Join(", ", w.ToArray());
    }
}
'@
    try {
        if (-not ('IisDec26Hunter' -as [type])) { Add-Type -TypeDefinition $src -Language CSharp -ErrorAction Stop }
        $logRoot = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
        try { $d = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/sites/siteDefaults/logFile' -Name directory).Value; if ($d) { $logRoot = [Environment]::ExpandEnvironmentVariables($d) } } catch { }
        Show-Busy "Looking for IIS log files in $logRoot ..."
        $files = @(Get-ChildItem $logRoot -Recurse -Filter *.log -File -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $Since)
        Hide-Busy
        $mb = [Math]::Round((($files | Measure-Object Length -Sum).Sum / 1MB), 0)
        Write-Host ''
        Write-Host ("  Scanning {0} IIS log file(s), {1} MB, since {2:yyyy-MM-dd} ..." -f $files.Count, $mb, $Since)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $raw = @()
        if ($files.Count) {
            $task = [IisDec26Hunter]::StartScan([string[]]($files | ForEach-Object FullName), $Since.ToUniversalTime().ToString('yyyy-MM-dd'), [string[]]$NemesTokens)
            [void](Wait-Spinner { $task.IsCompleted } 'Scanning IIS logs' {
                $t = [IisDec26Hunter]::BytesTotal; $pct = if ($t) { [int](100 * [IisDec26Hunter]::BytesDone / $t) } else { 0 }
                '{0,3}%  {1:N0} / {2:N0} MB  file {3}/{4}  {5:N0} requests  {6} hits' -f $pct, ([IisDec26Hunter]::BytesDone / 1MB), ($t / 1MB), [IisDec26Hunter]::FileIndex, [IisDec26Hunter]::FileCount, [IisDec26Hunter]::Lines, [IisDec26Hunter]::Hits })
            if ($task.IsFaulted) { throw $task.Exception.InnerException }
            $raw = $task.Result
        }
        $rows = @(foreach ($r in $raw) {
            [pscustomobject]@{ TimeUTC = $r[0]; ClientIP = $r[1]; XForwardedFor = $r[2]; Method = $r[3]; Path = $r[4]; Query = $r[5]; Status = $r[6]; User = $r[7]; Category = $r[8]; Reason = $r[9]; UserAgent = $r[10]; File = $r[11] }
        })
        Write-Host ("  {0:N0} requests checked in {1:N0} s." -f [IisDec26Hunter]::Lines, $sw.Elapsed.TotalSeconds) -ForegroundColor Gray
        if ($rows.Count) {
            $huntCsv = Join-Path $OutDir ("AhoIIS-Local-LogHits_{0}_{1}.csv" -f $env:COMPUTERNAME, $Stamp)
            $rows | Export-Csv -Path $huntCsv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
        }
        $nem = @($rows | Where-Object Category -eq 'NemesIIS')
        $Attacks = @(foreach ($n in $nem) {
            $utc = [datetime]::MinValue
            [void][datetime]::TryParseExact($n.TimeUTC, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$utc)
            $xff = if ($n.XForwardedFor -and $n.XForwardedFor -ne '-') { ($n.XForwardedFor -split ',')[0].Trim() } else { '' }
            $q = if ($n.Query -and $n.Query -ne '-') { '?' + $n.Query } else { '' }
            [pscustomobject]@{
                TimeLocal = $utc.ToLocalTime(); TimeUtc = $utc; Source = $n.ClientIP; SourceType = (Get-IpType $n.ClientIP)
                RealClient = $xff; XffLogged = [bool]$n.XForwardedFor; Method = $n.Method; Status = $n.Status; Meaning = (Get-StatusMeaning $n.Status)
                Pattern = ($n.Reason -replace '^token ', ''); Request = "$($n.Path)$q"; UserAgent = ($n.UserAgent -replace '\+', ' '); AspNetEvent = ''; LogFile = $n.File
            }
        })
        $readErr = @($rows | Where-Object Category -eq 'Error')
        if ($readErr.Count) { $HuntResults.Add([pscustomobject]@{ Severity = 'MEDIUM'; Area = 'IIS logs'; Detail = "$($readErr.Count) log file(s) could not be read - these were NOT checked (locked, damaged or access denied):`n" + (($readErr | Select-Object -First 5 | ForEach-Object { "$($_.File): $($_.Reason)" }) -join "`n") }) }
        $odd = @($rows | Where-Object Category -eq 'PathBypass')
        $oddOk = @($odd | Where-Object { $_.Status -match '^2' })
        $oddOpen = @($odd | Where-Object { (Get-StatusClass $_.Status) -eq 'open' })
        if ($oddOk.Count) {
            $top = ($oddOk | Group-Object Path | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Name) ($($_.Count)x)" }) -join '; '
            $HuntResults.Add([pscustomobject]@{ Severity = 'MEDIUM'; Area = 'IIS logs - path bypass'; Detail = "$($oddOk.Count) successful request(s) (2xx) with unusual path forms. Check whether protected areas were reached. Top: $top" })
        } elseif ($oddOpen.Count) {
            $HuntResults.Add([pscustomobject]@{ Severity = 'MEDIUM'; Area = 'IIS logs - path bypass'; Detail = "$($odd.Count) request(s) with unusual path forms; $($oddOpen.Count) got a status this check cannot interpret ($((($oddOpen | Group-Object Status | ForEach-Object { "HTTP $($_.Name) x$($_.Count)" }) -join ', '))) - review them in the CSV." })
        } elseif ($odd.Count) {
            $HuntResults.Add([pscustomobject]@{ Severity = 'INFO'; Area = 'IIS logs - path bypass'; Detail = "$($odd.Count) request(s) with unusual path forms, none successful (2xx)." })
        } else {
            $HuntResults.Add([pscustomobject]@{ Severity = 'NONE'; Area = 'IIS logs - path bypass'; Detail = 'No unusual path forms found.' })
        }
        if (-not $files.Count) { $HuntResults.Add([pscustomobject]@{ Severity = 'MEDIUM'; Area = 'IIS logs'; Detail = "No IIS log files since $($Since.ToString('yyyy-MM-dd')) in $logRoot - logging disabled or logs deleted?" }) }
        $oldest = Get-ChildItem $logRoot -Recurse -Filter *.log -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -First 1
        if ($oldest -and $oldest.LastWriteTime -gt $Since) { $HuntResults.Add([pscustomobject]@{ Severity = 'INFO'; Area = 'IIS logs'; Detail = "Oldest log file is from $($oldest.LastWriteTime.ToString('yyyy-MM-dd')) - the search window is shorter than requested." }) }
    } catch {
        $HuntResults.Add([pscustomobject]@{ Severity = 'INFO'; Area = 'IIS logs'; Detail = "Log search not possible: $($_.Exception.Message)" })
    }

    # ---------- 2b ASP.NET events ------------------------------------------------------------------
    try {
        Write-Host '  Reading ASP.NET events (1309) ...' -ForegroundColor Gray
        Show-Busy 'Reading ASP.NET events (1309) ...'
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1309; StartTime = $Since } -ErrorAction Stop)
        Hide-Busy
        $evHit = @($ev | Where-Object { $msg = $_.Message; $null -ne ($NemesTokens | Where-Object { $msg.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 } | Select-Object -First 1) })
    } catch { $ev = @(); $evHit = @() }
    Hide-Busy
    # Exception type / message (English or German event text)
    $evInfo = @(foreach ($e in $evHit) {
        $m = $e.Message
        $t = ''; $x = ''
        # ASP.NET 1309 insertion strings: 17 = exception type, 18 = exception message (independent of the event text language)
        $vals = @($e.Properties | ForEach-Object { [string]$_.Value })
        for ($k = 0; $k -lt $vals.Count; $k++) {
            if ($vals[$k] -match '^[A-Za-z_][\w\.]*Exception$') { $t = $vals[$k]; if ($k + 1 -lt $vals.Count) { $x = $vals[$k + 1] }; break }
        }
        if (-not $t) { $t = [regex]::Match($m, '(?m)^\s*(Exception type|Ausnahmetyp):\s*(.+?)\s*$').Groups[2].Value }
        if (-not $x) { $x = [regex]::Match($m, '(?m)^\s*(Exception message|Ausnahmemeldung):\s*(.+?)\s*$').Groups[2].Value }
        [pscustomobject]@{ Time = $e.TimeCreated; Text = (("$t $(if ($x) { '- ' + $x })").Trim()); Used = $false }
    })
    foreach ($at in $Attacks) {
        $hit = $evInfo | Where-Object { -not $_.Used -and [Math]::Abs(($_.Time - $at.TimeLocal).TotalSeconds) -le 5 } | Select-Object -First 1
        if ($hit) { $hit.Used = $true; $at.AspNetEvent = $(if ($hit.Text) { ConvertTo-SafeText $hit.Text 200 } else { 'event 1309 (details not readable - see the Application event log)' }) }
    }
    $loose = @($evInfo | Where-Object { -not $_.Used })

    # ---------- NemesIIS result: one readable block per server ----------
    if ($Attacks.Count) {
        $ok   = @($Attacks | Where-Object { (Get-StatusClass $_.Status) -in 'success', 'exec' })
        $open = @($Attacks | Where-Object { (Get-StatusClass $_.Status) -eq 'open' })
        $sev  = if ($ok.Count) { 'HIGH' } else { 'ATTACK' }
        $sorted = @($Attacks | Sort-Object TimeLocal)
        $span = if ($sorted.Count -gt 1) { "between $($sorted[0].TimeLocal.ToString('yyyy-MM-dd HH:mm')) and $($sorted[-1].TimeLocal.ToString('yyyy-MM-dd HH:mm'))" } else { "on $($sorted[0].TimeLocal.ToString('yyyy-MM-dd HH:mm'))" }
        $stat = ($Attacks | Group-Object Status | ForEach-Object { "HTTP $($_.Name) x$($_.Count)" }) -join ', '
        $head = if ($ok.Count) { "$($ok.Count) of $($Attacks.Count) attack request(s) were ANSWERED (2xx/500) $span - the injected code may have run. Treat this server as compromised." }
                elseif ($open.Count) { "$($Attacks.Count) attack attempt(s) against this server $span ($stat). $($open.Count) of them got a status this check cannot interpret - whether they worked is NOT decided. Review them manually or run a deep analysis." }
                else { "$($Attacks.Count) attack attempt(s) against this server $span - all rejected ($stat), no sign of success." }
        foreach ($at in $Attacks) { $at | Add-Member -NotePropertyName Payload -NotePropertyValue (Get-PayloadInfo $at.Request) -Force }
        $showReal = [bool]@($Attacks | Where-Object XffLogged).Count
        $d = New-Object System.Collections.Generic.List[string]
        $d.Add($head)
        $d.Add('')
        $fmtRow = if ($showReal) { '{0,-2} {1,-19} {2,-19} {3,-15} {4,-6} {5}' } else { '{0,-2} {1,-19} {2,-19} {4,-6} {5}' }
        $d.Add(($fmtRow -f '#', 'Time (local)', 'Source', 'Real client', 'Status', 'What was attempted'))
        $i = 0
        foreach ($at in $sorted) {
            $i++
            $src  = "$($at.Source)$(if ($at.SourceType -eq 'internal') { ' (int)' })"
            $real = if ($at.RealClient) { $at.RealClient } else { '-' }
            $d.Add(($fmtRow -f $i, $at.TimeLocal.ToString('yyyy-MM-dd HH:mm:ss'), $src, $real, $at.Status, $at.Payload.Purpose))
        }
        $d.Add('')
        $d.Add('What the attacker tried:')
        $j = 0
        foreach ($g in ($sorted | Group-Object { $_.Payload.Effect })) {
            $nums = @(foreach ($x in $g.Group) { [array]::IndexOf($sorted, $x) + 1 }) -join ', '
            $p0 = $g.Group[0].Payload
            $d.Add("  #$nums  $($p0.Purpose): $($p0.Effect)")
            if (-not $p0.Known) { $d.Add("      Decoded: $(ConvertTo-SafeText $p0.Decoded 200)") }
            $j++
        }
        $iocs = @($sorted | ForEach-Object { $_.Payload.Indicators } | Where-Object { $_ } | Select-Object -Unique)
        if ($iocs.Count) { $d.Add("  Addresses inside the payload (search your proxy, firewall and DNS logs for them): $($iocs -join ', ')") }
        $tech = @($sorted | ForEach-Object { $_.Payload.Techniques } | Select-Object -Unique)
        if ($tech.Count) {
            $d.Add('  How (NemesIIS technique):')
            foreach ($t in $tech) { $d.Add("    - $t") }
        }
        $d.Add('')
        $d.Add('Result:')
        foreach ($g in ($Attacks | Group-Object Status)) { $d.Add("  HTTP $($g.Name) x$($g.Count): $(Get-StatusMeaning $g.Name)") }
        $withEv = @($Attacks | Where-Object AspNetEvent)
        if ($withEv.Count) {
            $d.Add("  $($withEv.Count) of $($Attacks.Count) also appear as ASP.NET event 1309 (the request reached ASP.NET and was rejected with an error):")
            foreach ($t in ($withEv | Group-Object AspNetEvent)) { $d.Add("    $($t.Count)x $($t.Name)") }
            if (($withEv | ForEach-Object AspNetEvent) -match '(?i)potentially dangerous|m.glicherweise gef.hrlich') {
                $d.Add('    -> ASP.NET request validation blocked these requests before any page was compiled.')
            }
        }
        $d.Add('')
        $int = @($Attacks | Where-Object { $_.SourceType -eq 'internal' -and -not $_.RealClient } | ForEach-Object Source | Select-Object -Unique)
        if ($int.Count) {
            $d.Add("Source: $($int -join ', ') is an internal address (int). Two possibilities:")
            $d.Add('  - a reverse proxy or load balancer in front of this server: then the real client is only in ITS logs -')
            $d.Add('    check them at the times above (and log X-Forwarded-For on IIS, see stage 3);')
            $d.Add('  - an internal system: less likely, but possible (internal attacker or a compromised machine) - then check that system.')
        }
        $pub = @($Attacks | ForEach-Object { if ($_.RealClient) { $_.RealClient } elseif ($_.SourceType -eq 'public') { $_.Source } } | Where-Object { $_ } | Select-Object -Unique)
        if ($pub.Count) { $d.Add("Attacker address(es): $($pub -join ', ') - check whether they also tried other servers; if you use a reverse proxy or load balancer, check its logs as well.") }
        $ua = @($Attacks | ForEach-Object UserAgent | Where-Object { $_ -and $_ -ne '-' } | Select-Object -Unique)
        if ($ua.Count) { $d.Add("User agent: $(($ua | Select-Object -First 2) -join ' | ')") }
        $d.Add("Evidence: full decoded requests in the HTML report; every request in $huntCsv -")
        $d.Add('keep both together with the IIS logs and the Application event log.')
        $HuntResults.Insert(0, [pscustomobject]@{ Severity = $sev; Area = 'NemesIIS attack attempts'; Detail = ($d -join "`n") })
    } elseif ($runHunt) {
        $HuntResults.Insert(0, [pscustomobject]@{ Severity = 'NONE'; Area = 'IIS logs - NemesIIS'; Detail = 'No NemesIIS attack patterns found.' })
    }
    if ($loose.Count) {
        $HuntResults.Add([pscustomobject]@{ Severity = 'MEDIUM'; Area = 'ASP.NET events (1309)'; Detail = "$($loose.Count) ASP.NET error event(s) with attack patterns that match no IIS log line (logs rotated or deleted?). First: $($loose[-1].Time) - $($loose[-1].Text)" })
    } elseif ($evHit.Count) {
        $HuntResults.Add([pscustomobject]@{ Severity = 'INFO'; Area = 'ASP.NET events (1309)'; Detail = "$($evHit.Count) event(s) with attack patterns - all belong to the attack attempts above." })
    } else {
        $HuntResults.Add([pscustomobject]@{ Severity = 'NONE'; Area = 'ASP.NET events (1309)'; Detail = "No ASP.NET error events with attack patterns ($($ev.Count) ASP.NET warning(s) in total)." })
    }

    # ---------- 2c new / changed script files in web folders ------------------------------------
    $roots = @($Sites | ForEach-Object Path | Where-Object { $_ -and (Test-Path $_) })
    if ($exInstall) { $roots += @((Join-Path $exInstall 'FrontEnd\HttpProxy'), (Join-Path $exInstall 'ClientAccess')) | Where-Object { Test-Path $_ } }
    $roots = @($roots | Select-Object -Unique)
    $ext = @('.aspx', '.ashx', '.asmx', '.asp', '.cshtml', '.svc', '.config', '.dll')
    Write-Host "  Checking $($roots.Count) web folder(s) for new or changed script files ..." -ForegroundColor Gray
    $seenFiles = 0; $ri = 0
    $changed = @(foreach ($r in $roots) {
        $ri++
        Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $seenFiles++
            if (($seenFiles % 500) -eq 0) { Show-Busy ("Web folders: folder {0}/{1}, {2:N0} files checked - {3}" -f $ri, $roots.Count, $seenFiles, $r) ([int](100 * ($ri - 1) / [Math]::Max(1, $roots.Count))) }
            if ($ext -contains $_.Extension.ToLowerInvariant() -and ($_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since)) { $_ }
        }
    })
    Hide-Busy
    Write-Host ("  {0:N0} files checked." -f $seenFiles) -ForegroundColor Gray
    if ($changed.Count) {
        # "Changed" = the later of creation and last write (an update copies old files with their build date)
        $chg = { param($f) if ($f.CreationTime -gt $f.LastWriteTime) { $f.CreationTime } else { $f.LastWriteTime } }
        # Many files on the same day = update installation
        $bulkDays = @($changed | Group-Object { (& $chg $_).ToString('yyyy-MM-dd') } | Where-Object Count -ge 15 | ForEach-Object Name)
        # Installers copy files with their original build date: old last-write time + new creation time = update.
        # (A newly written web shell has a recent last-write time and is still reported.)
        $fromUpdate = { param($f) ($bulkDays -contains (& $chg $f).ToString('yyyy-MM-dd')) -or ($f.LastWriteTime -lt $Since -and $f.CreationTime -ge $Since) }
        $rest    = @($changed | Where-Object { $_.Extension -ne '.dll' -and -not (& $fromUpdate $_) })
        $scripts = @($rest | Where-Object { $_.Extension -ne '.config' })
        $configs = @($rest | Where-Object { $_.Extension -eq '.config' })
        $fmt = { param($list) ($list | Sort-Object { & $chg $_ } -Descending | Select-Object -First 8 | ForEach-Object { "$((& $chg $_).ToString('yyyy-MM-dd HH:mm'))  $($_.FullName)" }) -join "`n" }
        if ($bulkDays.Count) { $HuntResults.Add([pscustomobject]@{ Severity = 'INFO'; Area = 'Web folders'; Detail = "Bulk changes on $($bulkDays -join ', ') (15+ files per day) - typical for an update installation; not listed individually. Compare with the update history." }) }
        if ($scripts.Count) {
            $HuntResults.Add([pscustomobject]@{ Severity = 'MEDIUM'; Area = 'Web folders'; Detail = "$($scripts.Count) script file(s) (.aspx, .ashx, .asmx ...) created or changed outside update days - typical place for a web shell. Check whether you know them:`n$(& $fmt $scripts)" })
        }
        if ($configs.Count) {
            $HuntResults.Add([pscustomobject]@{ Severity = 'INFO'; Area = 'Web folders'; Detail = "$($configs.Count) web.config file(s) changed outside update days. Usually normal (Exchange / EEMS mitigations, IIS settings, virtual-directory changes). Review only if nobody changed configuration then:`n$(& $fmt $configs)" })
        }
        if (-not $scripts.Count -and -not $configs.Count -and -not $bulkDays.Count) { $HuntResults.Add([pscustomobject]@{ Severity = 'NONE'; Area = 'Web folders'; Detail = 'No new or changed script files outside update installations.' }) }
        elseif (-not $scripts.Count) { $HuntResults.Add([pscustomobject]@{ Severity = 'NONE'; Area = 'Web folders'; Detail = 'No new or changed script files (.aspx, .ashx, .asmx ...) outside update installations.' }) }
    } else {
        $HuntResults.Add([pscustomobject]@{ Severity = 'NONE'; Area = 'Web folders'; Detail = 'No new or changed script files.' })
    }

    # ---------- 2d processes started by IIS worker processes -----------------------------------
    $children = @(); $sources = @()
    $utc = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $w3 = Join-Path $env:windir 'System32\inetsrv\w3wp.exe'
    Write-Host '  Looking for processes started by IIS (event 4688 / Sysmon) ...' -ForegroundColor Gray
    Show-Busy 'Looking for processes started by IIS (Security log / Sysmon) ...'
    if (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688 } -MaxEvents 1 -ErrorAction SilentlyContinue) {
        $sources += 'Security 4688'
        $xp = "*[System[EventID=4688 and TimeCreated[@SystemTime>='$utc']] and EventData[Data[@Name='ParentProcessName']='$w3']]"
        foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 5000 -ErrorAction SilentlyContinue)) {
            $children += [pscustomobject]@{ Time = $e.TimeCreated; Child = [string]$e.Properties[5].Value; CommandLine = $(if ($e.Properties.Count -ge 9) { [string]$e.Properties[8].Value } else { '' }) }
        }
    }
    if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue) {
        $sources += 'Sysmon'
        $xp = "*[System[EventID=1 and TimeCreated[@SystemTime>='$utc']] and EventData[Data[@Name='ParentImage']='$w3']]"
        foreach ($e in @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath $xp -MaxEvents 5000 -ErrorAction SilentlyContinue)) {
            $x = [xml]$e.ToXml(); $dd = @{}; foreach ($n in $x.Event.EventData.Data) { $dd[$n.Name] = $n.'#text' }
            $children += [pscustomobject]@{ Time = $e.TimeCreated; Child = $dd['Image']; CommandLine = $dd['CommandLine'] }
        }
    }
    Hide-Busy
    if (-not $sources.Count) {
        $HuntResults.Add([pscustomobject]@{ Severity = 'INFO'; Area = 'Processes started by IIS'; Detail = 'Cannot be checked: neither process-creation auditing (4688) nor Sysmon data available. See stage 3.' })
    } else {
        $bad = @($children | Where-Object { $BenignChildren -notcontains ([IO.Path]::GetFileName($_.Child)).ToLowerInvariant() })
        if ($bad.Count) {
            $list = ($bad | Sort-Object Time | Select-Object -First 8 | ForEach-Object { "$($_.Time.ToString('yyyy-MM-dd HH:mm'))  $($_.Child)  $($_.CommandLine)" }) -join "`n"
            $HuntResults.Add([pscustomobject]@{ Severity = 'HIGH'; Area = 'Processes started by IIS'; Detail = "$($bad.Count) unusual process(es) started by w3wp.exe - typical after a successful attack:`n$list" })
        } else {
            $HuntResults.Add([pscustomobject]@{ Severity = 'NONE'; Area = 'Processes started by IIS'; Detail = "No unusual child processes of w3wp.exe (source: $($sources -join ', '); $($children.Count) normal compiler/helper processes)." })
        }
    }

    # ---------- 2e Defender ---------------------------------------------------------------------
    try {
        $det = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $Since })
        if ($det.Count) {
            $names = @{}; Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $names[[string]$_.ThreatID] = $_.ThreatName }
            $fmtDet = { param($x) ($x | Select-Object -First 8 | ForEach-Object { "$($_.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm'))  $($names[[string]$_.ThreatID])  $(($_.Resources | Select-Object -First 1))" }) -join "`n" }
            # Analysis scripts contain attack patterns as search terms - AMSI often flags them
            $toolRe = '(?i)(AhoIIS|Exchange-NemesIIS-Deep|IIS-Dec26-Triage|Test-IISDec2026|HealthChecker|EOMT)'
            $toolDet  = @($det | Where-Object { ($_.Resources -join ' ') -match $toolRe })
            $otherDet = @($det | Where-Object { ($_.Resources -join ' ') -notmatch $toolRe })
            if ($otherDet.Count) {
                $HuntResults.Add([pscustomobject]@{ Severity = 'HIGH'; Area = 'Microsoft Defender'; Detail = "$($otherDet.Count) detection(s) since $($Since.ToString('yyyy-MM-dd')) - check each one:`n$(& $fmtDet $otherDet)" })
            }
            if ($toolDet.Count) {
                $HuntResults.Add([pscustomobject]@{ Severity = 'INFO'; Area = 'Microsoft Defender'; Detail = "$($toolDet.Count) detection(s) of security / analysis scripts - most likely a false positive: these scripts contain attack patterns as search terms. Confirm the file is yours (path, SHA256 against the published checksums):`n$(& $fmtDet $toolDet)" })
            }
        } else {
            $HuntResults.Add([pscustomobject]@{ Severity = 'NONE'; Area = 'Microsoft Defender'; Detail = 'No detections in the period.' })
        }
    } catch {
        $HuntResults.Add([pscustomobject]@{ Severity = 'INFO'; Area = 'Microsoft Defender'; Detail = 'Defender not available - check your antivirus console manually.' })
    }
} elseif (-not $hasIIS) {
    $HuntResults.Add([pscustomobject]@{ Severity = 'NONE'; Area = 'IIS'; Detail = 'IIS is not installed - no web attack surface for these vulnerabilities.' })
}

# --- Output stage 2 --------------------------------------------------------------------------------
Write-Host ''
foreach ($h in $HuntResults) {
    $lines = $h.Detail -split "`n"
    Write-Line $(if ($h.Severity -eq 'NONE') { 'OK' } else { $h.Severity }) ("{0}: {1}" -f $h.Area, $lines[0]) (($lines | Select-Object -Skip 1) -join "`n")
}
if ($huntCsv) { Write-Host "  Details of all log hits: $huntCsv" -ForegroundColor Gray }

$huntHigh   = @($HuntResults | Where-Object Severity -eq 'HIGH').Count
$huntAttack = @($HuntResults | Where-Object Severity -eq 'ATTACK').Count
$huntMed    = @($HuntResults | Where-Object Severity -eq 'MEDIUM').Count
Write-Host ''
if ($huntHigh) {
    Write-Host '  RESULT: INDICATORS OF COMPROMISE FOUND.' -ForegroundColor Red
    Write-Explain "  1. Do not just patch and move on - an attacker may already have a foothold.`n  2. Restrict access from the internet (firewall / reverse proxy) until the analysis is done.`n  3. Secure evidence: copy IIS logs, event logs and the files listed above BEFORE cleaning up.`n  4. Run the deep analysis script (Exchange) or involve an incident response team.`n  5. Change credentials that were used on this server (service accounts, admins, machineKey)."
    Add-Action 0 'Indicators of compromise found: restrict internet access, secure evidence, run the deep analysis / involve incident response.' 'Exchange-NemesIIS-Deep.ps1'
} elseif ($huntAttack) {
    $openAtt = @($Attacks | Where-Object { (Get-StatusClass $_.Status) -eq 'open' }).Count
    Write-Host $(if ($openAtt) { '  RESULT: THIS SERVER WAS ATTACKED - SUCCESS COULD NOT BE RULED OUT FOR ALL ATTEMPTS.' } else { '  RESULT: THIS SERVER WAS ATTACKED - NO SIGN OF SUCCESS FOUND.' }) -ForegroundColor Red
    $patchedNow = -not ($missing.Count -or $pendingP.Count)
    $steps = @()
    $steps += $(if ($openAtt) { "  1. $openAtt attempt(s) got a status this check cannot interpret - review them manually or run the deep analysis." } else { '  1. The attempts were rejected (see the status codes) and the other checks found no traces' + $(if ($huntMed) { ' - except the MEDIUM items above: review them.' } else { '.' }) })
    $steps += $(if ($patchedNow) { '  2. The fixes are active now - the same requests would fail today anyway.' } else { '  2. Install the fixes NOW - attackers already know this server.' })
    $steps += '  3. Find the real source: if a reverse proxy or load balancer is in front of this server, check its logs at the listed times; if not, check the internal system with that address.'
    $steps += '  4. Keep the evidence: the CSV, the IIS logs of those days and the Application event log.'
    $steps += '  5. Check whether the same source also tried other servers (proxy / firewall logs).'
    Write-Explain ($steps -join "`n")
    if (-not $patchedNow) { Add-Action 0 'This server is being attacked and is not fully patched: install the fixes and reboot NOW.' 'see stage 1' }
    Add-Action 1 'Attack attempts found: identify the real source (logs of a reverse proxy / load balancer, if any, or the internal system with that address) and keep the evidence (CSV, IIS logs, event log).' $huntCsv
    if (@($Attacks | Where-Object { $_.SourceType -eq 'internal' -and -not $_.RealClient }).Count) { Add-Action 2 'Log X-Forwarded-For in IIS so the real client is visible next time.' 'IIS Manager -> Logging -> Select Fields -> Add Field: Request Header "X-Forwarded-For"' }
} elseif ($huntMed) {
    Write-Host '  RESULT: UNCLEAR FINDINGS - please review the items marked MEDIUM.' -ForegroundColor Yellow
    Write-Explain '  Attempts alone do not mean the server was compromised. If a file or request cannot be explained, treat it as an incident.'
    Add-Action 1 'Review the MEDIUM findings of stage 2 (log hits CSV, listed files). Unexplained items -> deep analysis.' $huntCsv
} elseif ($runHunt -and $hasIIS) {
    Write-Host '  RESULT: no signs of attack found (this does not prove the server is clean).' -ForegroundColor Green
}
Wait-User

if ($installAfter) {
    if ($huntHigh) {
        Write-Explain "Indicators of compromise were found. Patching is still right, but secure the evidence first`n(copy IIS logs, event logs, the CSV and the listed files to another system)."
        if (-not $NonInteractive -and -not (Ask 'Evidence secured - install the updates now?' $false)) { $installAfter = $false }
    }
    if ($installAfter) { $Installed = Install-DecUpdates }
}
if ($missing.Count) {
    if ($Installed) {
        Add-Action 1 'Updates installed: REBOOT, then run this script again to confirm all three fixes are active.' 'Restart-Computer'
    } else {
        foreach ($m in $missing) { Add-Action 1 "Install $($m.Kb) ($($m.Id) $($m.Name)).$afterReboot" $(if ($m.Kb -like 'KB*') { "$CatalogUrl$($m.Kb -replace '\s.*$', '')" } else { 'Windows Update / WSUS' }) }
    }
} elseif ($pendingP.Count) {
    Add-Action 1 'Reboot the server - installed updates become active only after the restart. Then run this script again.' 'Restart-Computer'
}

# =================================================================================================
# Stage 3 - hardening
# =================================================================================================
Write-Stage 'Stage 3 of 4 - Hardening'
Write-Explain 'These settings do not replace the patches, but they reduce the damage of this and future vulnerabilities and make attacks visible.'
function Add-Hard([string]$State, [string]$Area, [string]$Detail, [string]$Fix) { $HardResults.Add([pscustomobject]@{ State = $State; Area = $Area; Detail = $Detail; Fix = $Fix }) }

if ($hasIIS) {
    # 8.3 short names on the volumes that hold web content
    $vols = @(@($env:SystemDrive) + @($Sites | ForEach-Object { if ($_.Path -match '^([A-Za-z]:)') { $matches[1].ToUpper() } }) | Select-Object -Unique)
    foreach ($v in $vols) {
        $fsu = (fsutil 8dot3name query $v 2>$null) -join ' '
        $m83 = [regex]::Matches($fsu, 'ENABLED|DISABLED')
        if ($m83.Count -and $m83[$m83.Count - 1].Value -eq 'ENABLED') {
            Add-Hard 'WARN' "8.3 short names ($v)" 'Short names are created. Attackers use them to guess file names (and with iis2bleed to read web.config).' "fsutil 8dot3name set $v 1   then remove existing ones: fsutil 8dot3name strip /s /v ${v}\inetpub  (test first with /t)"
        } elseif ($m83.Count) {
            Add-Hard 'OK' "8.3 short names ($v)" 'Disabled.' ''
        }
    }
    # HTTP/2 / HTTP/3 (attack vector of iis2bleed)
    $h3 = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -Name EnableHttp3 -ErrorAction SilentlyContinue
    $iis2open = [bool]($PatchResults | Where-Object { $_.Id -eq 'CVE-2026-145705' -and $_.State -in 'MISSING', 'PENDING REBOOT' })
    if ($iis2open -and -not $h2off) {
        Add-Hard 'WARN' 'HTTP/2 (iis2bleed)' 'iis2bleed is not patched and HTTP/2 is enabled. PATCHING IS THE FIX - install the update (stage 1) and reboot. Only if you cannot patch right now: disable HTTP/2 as a stopgap (costs performance, needs a reboot, remove it again after patching).' 'Stopgap only: reg add HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters /v EnableHttp2Tls /t REG_DWORD /d 0 /f'
    } else {
        Add-Hard 'INFO' 'HTTP/2 / HTTP/3' ("HTTP/2 over TLS: {0}, HTTP/3: {1}." -f $(if ($h2off) { 'disabled' } else { 'enabled (default)' }), $(if ($h3.EnableHttp3 -eq 1) { 'enabled' } else { 'not enabled' })) ''
    }
    # Detailed error pages
    if ($appHostText -match '<httpErrors[^>]*errorMode="Detailed"') {
        Add-Hard 'WARN' 'IIS error pages' 'errorMode="Detailed" - remote users see internal details (paths, code).' 'IIS Manager -> server or site -> Error Pages -> Edit Feature Settings -> "Detailed errors for local requests and custom error pages for remote requests"'
    } else { Add-Hard 'OK' 'IIS error pages' 'No detailed error pages for remote users configured at server level.' '' }
    $offCfg = @()
    foreach ($s in $Sites) {
        $wc = Join-Path $s.Path 'web.config'
        if (Test-Path $wc) { if ((Get-Content -LiteralPath $wc -Raw -ErrorAction SilentlyContinue) -match '<customErrors[^>]*mode\s*=\s*"Off"') { $offCfg += $wc } }
    }
    if ($offCfg.Count) { Add-Hard 'WARN' 'ASP.NET error pages' "customErrors mode=`"Off`" in: $($offCfg -join ', ') - stack traces are shown to everyone." 'Set <customErrors mode="RemoteOnly" /> in these web.config files.' }
    # Version headers
    $rootWc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\Config\web.config'
    $verHdrOff = (Test-Path $rootWc) -and ((Get-Content -LiteralPath $rootWc -Raw -ErrorAction SilentlyContinue) -match 'enableVersionHeader\s*=\s*"false"')
    if (-not $verHdrOff) { Add-Hard 'INFO' 'X-AspNet-Version header' 'The server tells everyone its exact ASP.NET version (makes targeting easier).' 'Add <httpRuntime enableVersionHeader="false" /> to the web.config of the site (Exchange: leave as is, see HealthChecker).' }
    if ($appHostText -match '<directoryBrowse[^>]*enabled="true"') { Add-Hard 'WARN' 'Directory browsing' 'Enabled somewhere - folder contents are listed.' 'IIS Manager -> Directory Browsing -> Disable' }
    $dav = Get-WindowsFeature Web-DAV-Publishing -ErrorAction SilentlyContinue
    if ($dav -and $dav.Installed) { Add-Hard 'WARN' 'WebDAV' 'WebDAV publishing is installed - only needed in rare cases, often abused.' 'Uninstall-WindowsFeature Web-DAV-Publishing' }
    # Forms authentication (precondition CVE-2026-105519)
    $formsApps = @()
    foreach ($s in $Sites) {
        Show-Busy "Hardening: reading web.config files of site $($s.Name) ..."
        Get-ChildItem -LiteralPath $s.Path -Recurse -Filter web.config -File -ErrorAction SilentlyContinue | Select-Object -First 200 | ForEach-Object {
            $t = Get-Content -LiteralPath $_.FullName -Raw -ErrorAction SilentlyContinue
            if ($t -match '<authentication[^>]*mode\s*=\s*"Forms"' -and $t -match '<authorization>|<location ') { $formsApps += $_.FullName }
        }
    }
    Hide-Busy
    if ($formsApps.Count) { Add-Hard 'INFO' 'Forms authentication (CVE-2026-105519)' "$($formsApps.Count) application(s) with forms login + access rules - exactly what CVE-2026-105519 bypasses. Patch first, check their logs. $((($formsApps | Select-Object -First 3) -join '; '))" '' }
    # Logging: X-Forwarded-For, retention
    if ($appHostText -notmatch 'X-Forwarded-For') { Add-Hard 'INFO' 'IIS logging' 'X-Forwarded-For is not logged. Behind a reverse proxy / load balancer you only see the proxy address, not the attacker.' 'IIS Manager -> Logging -> Select Fields -> Add Field: Request Header "X-Forwarded-For"' }
}

# TLS 1.0 / 1.1
foreach ($p in 'TLS 1.0', 'TLS 1.1') {
    $k = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$p\Server" -ErrorAction SilentlyContinue
    if ($k -and ($k.Enabled -eq 0 -or $k.DisabledByDefault -eq 1)) { Add-Hard 'OK' $p 'Disabled for the server side.' '' }
    elseif ([int]$build -lt 26100) { Add-Hard 'WARN' $p 'Not explicitly disabled - enabled by default on this Windows version.' "New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$p\Server' -Force | New-ItemProperty -Name Enabled -Value 0 -PropertyType DWord -Force   (check old clients first, reboot needed)" }
}
# Process creation auditing (needed to see what an attacker ran)
$ap = (auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /r 2>$null | ConvertFrom-Csv -ErrorAction SilentlyContinue)
# column 5 = inclusion setting (column names are localized, so use the position)
$apOn = $ap -and ((@($ap)[0].PSObject.Properties | Select-Object -Index 4).Value -match 'Success|Erfolg')
$cmdOn = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled -eq 1
if ($apOn -and $cmdOn) { Add-Hard 'OK' 'Process creation auditing' 'Enabled including command line (event 4688).' '' }
else { Add-Hard 'WARN' 'Process creation auditing' ("Process creation (4688): {0}, command line: {1}. Without it you cannot see what an attacker executed." -f $(if ($apOn) { 'on' } else { 'OFF' }), $(if ($cmdOn) { 'on' } else { 'OFF' })) "auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable`nreg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f`n(better: via group policy for all servers)" }
$secLog = Get-WinEvent -ListLog Security -ErrorAction SilentlyContinue
if ($secLog -and $secLog.MaximumSizeInBytes -lt 512MB) { Add-Hard 'INFO' 'Security event log size' ("{0} MB - may only cover a few days on a busy server." -f [int]($secLog.MaximumSizeInBytes / 1MB)) 'wevtutil sl Security /ms:1073741824   (1 GB)' }
$sbl = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue).EnableScriptBlockLogging -eq 1
if (-not $sbl) { Add-Hard 'INFO' 'PowerShell script block logging' 'Disabled - PowerShell activity of an attacker is not recorded.' 'Group policy: Administrative Templates -> Windows Components -> Windows PowerShell -> Turn on PowerShell Script Block Logging' }
if (-not (Get-Service Sysmon*, Sysmon64 -ErrorAction SilentlyContinue)) { Add-Hard 'INFO' 'Sysmon' 'Not installed. Sysmon records process starts, network connections and file creation - very valuable for investigations.' 'https://learn.microsoft.com/sysinternals/downloads/sysmon' }
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if (-not $mp.RealTimeProtectionEnabled) { Add-Hard 'WARN' 'Microsoft Defender' 'Real-time protection is OFF.' 'Set-MpPreference -DisableRealtimeMonitoring $false   (or check your third-party antivirus)' }
    elseif (((Get-Date) - $mp.AntivirusSignatureLastUpdated).TotalDays -gt 3) { Add-Hard 'WARN' 'Microsoft Defender' "Signatures are $([int]((Get-Date) - $mp.AntivirusSignatureLastUpdated).TotalDays) days old." 'Update-MpSignature' }
    else { Add-Hard 'OK' 'Microsoft Defender' 'Real-time protection on, signatures current.' '' }
} catch { Add-Hard 'INFO' 'Antivirus' 'Microsoft Defender status not available - check your antivirus.' '' }

# Exchange specifics
if ($isExchange) {
    $exe = Join-Path $exInstall 'Bin\ExSetup.exe'
    $exVer = $null
    if (Test-Path $exe) { try { $exVer = [version](((Get-Item $exe).VersionInfo.FileVersion) -replace '\s.*$', '') } catch { } }
    if ($exVer) {
        $known  = $ExchangeBuilds | Where-Object { [version]$_[0] -eq $exVer } | Select-Object -First 1
        $branch = @($ExchangeBuilds | Where-Object { ([version]$_[0]).Build -eq $exVer.Build })
        $label  = if ($known) { "$($known[1]) ($($known[2]), $($known[3]))" } else { 'not in the build list of this script' }
        if ($exVer.Major -eq 15 -and $exVer.Minor -eq 2 -and $exVer.Build -lt 2562) { Add-Hard 'WARN' 'Exchange version' "Exchange 2019 ($exVer) - out of support since October 2025, no more security updates without ESU." 'Migrate to Exchange Server SE.' }
        elseif ($exVer.Major -eq 15 -and $exVer.Minor -le 1) { Add-Hard 'WARN' 'Exchange version' "Exchange 2016 or older ($exVer) - out of support." 'Migrate to Exchange Server SE.' }
        elseif ($branch.Count -and $exVer -lt [version]$branch[-1][0]) {
            $n = $branch[-1]
            Add-Hard 'WARN' 'Exchange version' "Exchange SE $exVer = $label. Newest security update for this branch: $($n[0]) = $($n[1]), $($n[2]), $($n[3])." $ExchangeBuildList
        }
        else { Add-Hard 'OK' 'Exchange version' "Exchange SE $exVer = $label - the newest build known to this script (build list as of $DataAsOf). Newer updates may have been released since - check the list." $ExchangeBuildList }
        if ($exVer.Build -eq 2562) { Add-Hard 'INFO' 'Exchange SE CU1' 'Exchange SE CU1 is available (December 2026). The RTM branch still receives security updates; plan the move to CU1.' 'KB5086984' }
    }
    $mit = Get-Service MSExchangeMitigation -ErrorAction SilentlyContinue
    if (-not $mit -or $mit.Status -ne 'Running') { Add-Hard 'WARN' 'Exchange Emergency Mitigation (EEMS)' 'Service MSExchangeMitigation is not running - Microsoft cannot push emergency mitigations (e.g. for the OWA zero-day CVE-2026-145693).' 'Start-Service MSExchangeMitigation; Set-Service MSExchangeMitigation -StartupType Automatic' }
    $loadEms = (-not $SkipExchangeShell) -and (Ask 'Load the Exchange Management Shell to read the applied EEMS mitigations (up to 2 minutes)?' $true)
    if ($loadEms) {
        Write-Host '  Loading Exchange Management Shell ...' -ForegroundColor Gray
        $job = Start-Job -ScriptBlock {
            Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction Stop
            $s = Get-ExchangeServer -Identity $env:COMPUTERNAME -Status -ErrorAction Stop
            $o = Get-OrganizationConfig -ErrorAction SilentlyContinue
            [pscustomobject]@{ Applied = ($s.MitigationsApplied -join ', '); Blocked = ($s.MitigationsBlocked -join ', '); OrgEnabled = $o.MitigationsEnabled; ServerEnabled = $s.MitigationsEnabled }
        }
        if (Wait-Spinner { $job.State -in 'Completed', 'Failed', 'Stopped', 'Blocked' } 'Loading Exchange Management Shell' { '' } 180) {
            $em = Receive-Job $job -ErrorAction SilentlyContinue
            if ($em) {
                if ($em.OrgEnabled -eq $false -or $em.ServerEnabled -eq $false) { Add-Hard 'WARN' 'EEMS mitigations' 'Automatic mitigations are DISABLED (organization or server).' 'Set-OrganizationConfig -MitigationsEnabled $true; Set-ExchangeServer <server> -MitigationsEnabled $true' }
                else { Add-Hard $(if ($em.Applied) { 'OK' } else { 'INFO' }) 'EEMS mitigations' ("Applied: {0}{1}" -f $(if ($em.Applied) { $em.Applied } else { 'none' }), $(if ($em.Blocked) { " | blocked: $($em.Blocked)" } else { '' })) '' }
            } else { Add-Hard 'INFO' 'EEMS mitigations' 'Exchange Management Shell could not be loaded in the background.' 'Get-ExchangeServer -Status | fl Name,Mitigations*' }
        } else { Add-Hard 'INFO' 'EEMS mitigations' 'Exchange Management Shell did not answer within 2 minutes.' 'Get-ExchangeServer -Status | fl Name,Mitigations*' }
        Remove-Job $job -Force -ErrorAction SilentlyContinue
    }
    if ($appHostText -notmatch 'tokenChecking="Require"') { Add-Hard 'WARN' 'Exchange Extended Protection' 'Extended Protection does not seem to be enabled - protects against relay attacks on Exchange.' 'https://aka.ms/ExchangeExtendedProtectionDocs  (run the Exchange HealthChecker first: https://aka.ms/ExchangeHealthChecker)' }
    if ($internet) { Add-Hard 'INFO' 'Exchange publishing' 'Do not publish ECP (/ecp) and remote PowerShell (/powershell) to the internet. Ideally allow only the paths you really need (OWA, EWS, ActiveSync, Autodiscover, MAPI) on the reverse proxy / firewall. Check from outside with AhoIIS Remote (ahoiis_remote.py).' '' }
}

# --- Output stage 3 --------------------------------------------------------------------------------
Write-Host ''
foreach ($h in $HardResults | Sort-Object @{ e = { switch ($_.State) { 'WARN' { 0 } 'INFO' { 1 } default { 2 } } } }) {
    Write-Line $h.State ("{0}: {1}" -f $h.Area, $h.Detail) $(if ($h.Fix -and $h.State -ne 'OK') { "Fix: $($h.Fix)" } else { '' })
}
foreach ($h in @($HardResults | Where-Object State -eq 'WARN')) { Add-Action 3 "$($h.Area): $($h.Detail)" $h.Fix }
foreach ($h in @($HardResults | Where-Object { $_.State -eq 'INFO' -and $_.Fix })) { Add-Action 4 "$($h.Area): $($h.Detail)" $h.Fix }
Wait-User

# =================================================================================================
# Stage 4 - action plan and report
# =================================================================================================
Write-Stage 'Stage 4 of 4 - What to do now'
if (-not $Actions.Count) { Add-Action 9 'Nothing to do. Run this script again after the next patch day.' '' }
$prioText = @{ 0 = 'EMERGENCY'; 1 = 'NOW'; 2 = 'TODAY'; 3 = 'THIS WEEK'; 4 = 'WHEN POSSIBLE'; 9 = 'DONE' }
$i = 0
foreach ($a in ($Actions | Sort-Object Priority)) {
    $i++
    $c = switch ($a.Priority) { 0 { 'Red' } 1 { 'Red' } 2 { 'Yellow' } 3 { 'Yellow' } default { 'Gray' } }
    Write-Host ('  {0,2}. [{1,-13}] {2}' -f $i, $prioText[$a.Priority], (($a.Action -split "`n")[0])) -ForegroundColor $c
    if ($a.Command) { foreach ($l in ($a.Command -split "`n")) { Write-Host "                        $l" -ForegroundColor Gray } }
}

$overall = if ($huntHigh) { 3 } elseif ($missing.Count -or $pendingP.Count -or $huntAttack) { 2 } elseif (@($Actions | Where-Object { $_.Priority -le 3 }).Count -or $huntMed) { 1 } else { 0 }
$vulnText = if ($missing.Count -or $pendingP.Count) { 'VULNERABLE (patch missing or not active)' + $(if ($huntAttack) { ' - AND ATTACKED' } else { '' }) } else { 'PATCHED - ATTACKED, no sign of success' }
$overallText = @{ 3 = 'INDICATORS OF COMPROMISE'; 2 = $vulnText; 1 = 'PATCHED - warnings to review'; 0 = 'PATCHED - no findings' }[$overall]

# HTML report
function ConvertTo-HtmlText([string]$s) { [System.Net.WebUtility]::HtmlEncode($s) -replace "`n", '<br>' }
$css = @'
:root{--navy:#131f59;--green:#a2c851;--water-light:#f2f8f7;--text:#3e505b;--high:#d64545;--medium:#c27f27;--low:#3366c4;--info:#5f6b6d;--ok:#5e9620;--border:#c9d3d1}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 "Segoe UI",system-ui,Arial,sans-serif;color:var(--text);background:var(--water-light)}
header{background:var(--navy);color:#fff;padding:28px 40px 26px;border-bottom:6px solid var(--green)}header .brand{font-weight:700;color:var(--green)}
header h1{margin:6px 0 4px;font-size:26px;font-weight:600}header p{margin:0;color:#ccdadb;font-size:13px}
main{max-width:1100px;margin:0 auto;padding:28px 24px 40px}
.card{background:#fff;border:1px solid var(--border);border-radius:18px;padding:22px 26px;margin:0 0 22px;box-shadow:0 4px 14px #131f590f;animation:rise .45s ease both}
@keyframes rise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}@media (prefers-reduced-motion:reduce){.card{animation:none}}
h2{color:var(--navy);font-size:19px;margin:0 0 12px}.verdict{font-size:20px;font-weight:700}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{padding:8px 10px;border-bottom:1px solid #edf1f0;text-align:left;vertical-align:top}th{color:#6b7a7c;font-weight:600}
.b{display:inline-block;min-width:84px;text-align:center;color:#fff;font-weight:700;font-size:11px;letter-spacing:.05em;padding:3px 8px;border-radius:999px;white-space:nowrap}
.HIGH{background:var(--high)}.MEDIUM{background:var(--medium)}.OK{background:var(--ok)}.INFO{background:var(--info)}.EMERG{background:#7a0019}
.tHIGH{color:var(--high)}.tMEDIUM{color:var(--medium)}.tOK{color:var(--ok)}
code{font:12px ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-all;background:#f2f8f7;border-radius:6px;padding:2px 6px;display:inline-block;max-width:100%}
.card{overflow-x:auto}table.att{table-layout:fixed}table.att td{word-wrap:break-word}.nw{white-space:nowrap}
tr.req td{border-bottom:2px solid #edf1f0;padding-top:0}details summary{cursor:pointer;color:var(--navy);font-size:13px}
pre{font:12px ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-all;background:#f2f8f7;border-radius:8px;padding:10px 12px;margin:6px 0}
.meta{color:#6b7a7c;font-size:13px}footer{max-width:1100px;margin:0 auto;padding:0 24px 40px;color:#6b7a7c;font-size:12px}footer a{color:var(--navy)}
'@
function Get-SevClass([string]$s) { switch ($s) { { $_ -in 'MISSING', 'HIGH', 'ATTACK' } { 'HIGH' } { $_ -in 'PENDING REBOOT', 'WARN', 'MEDIUM', 'UNKNOWN' } { 'MEDIUM' } { $_ -in 'PATCHED', 'OK', 'NONE', 'NOT AFFECTED' } { 'OK' } default { 'INFO' } } }
function Badge([string]$s) { $t = if ($s -eq 'NONE') { 'OK' } else { $s }; "<span class='b $(Get-SevClass $s)'>$(ConvertTo-HtmlText $t)</span>" }
$prioCls = @{ 0 = 'EMERG'; 1 = 'HIGH'; 2 = 'MEDIUM'; 3 = 'MEDIUM'; 4 = 'INFO'; 9 = 'OK' }
$vCls = if ($overall -ge 2) { 'tHIGH' } elseif ($overall -eq 1) { 'tMEDIUM' } else { 'tOK' }
$sb = New-Object System.Text.StringBuilder
[void]$sb.Append("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>$(ConvertTo-HtmlText $env:COMPUTERNAME) - AhoIIS Local</title><style>$css</style></head><body>")
[void]$sb.Append("<header><div class='brand'><svg width='34' height='34' viewBox='0 0 160 160' style='vertical-align:middle;margin-right:8px'><rect x='8' y='8' width='144' height='144' rx='36' fill='#0e1745' stroke='#a2c851' stroke-width='3'/><g fill='none' stroke='#a2c851' stroke-width='10' stroke-linecap='round' stroke-linejoin='round'><circle cx='80' cy='40' r='11'/><line x1='80' y1='51' x2='80' y2='120'/><line x1='56' y1='68' x2='104' y2='68'/><path d='M38 94 C 44 118, 64 126, 80 126 C 96 126, 116 118, 122 94'/><path d='M30 102 L38 92 L48 100'/><path d='M130 102 L122 92 L112 100'/></g></svg>AhoIIS</div><h1>AhoIIS Local &middot; $(ConvertTo-HtmlText $env:COMPUTERNAME)</h1><p>NemesIIS CVE-2026-142748 &middot; iis2bleed CVE-2026-145705 &middot; IIS path bypass CVE-2026-105519 &middot; $ToolName $ScriptVersion (released $Released, build data $DataAsOf) &middot; $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p></header><main>")
[void]$sb.Append("<section class='card'><div class='verdict $vCls'>$(ConvertTo-HtmlText $overallText)</div><p class='meta'>$(ConvertTo-HtmlText $cv.ProductName) build $build.$ubr &middot; last boot $boot &middot; Exchange: $(if ($isExchange) { 'yes' } else { 'no' }) &middot; internet-facing: $(if ($internet) { 'yes' } else { 'no' })</p></section>")
[void]$sb.Append("<section class='card'><h2>What to do now</h2><table><tr><th>#</th><th>When</th><th>Action</th><th>How</th></tr>")
$i = 0; foreach ($a in ($Actions | Sort-Object Priority)) { $i++; [void]$sb.Append("<tr><td>$i</td><td><span class='b $($prioCls[$a.Priority])'>$($prioText[$a.Priority])</span></td><td>$(ConvertTo-HtmlText $a.Action)</td><td>$(if ($a.Command) { "<code>$(ConvertTo-HtmlText $a.Command)</code>" })</td></tr>") }
[void]$sb.Append("</table></section><section class='card'><h2>1 &middot; Patch status</h2><table><tr><th>Status</th><th>Vulnerability</th><th>Detail</th><th>Update</th></tr>")
foreach ($p in $PatchResults) { [void]$sb.Append("<tr><td>$(Badge $p.State)</td><td><strong>$(ConvertTo-HtmlText $p.Name)</strong><br><a class='meta' href='$CveUrl$($p.Id)'>$(ConvertTo-HtmlText $p.Id) &#8599;</a></td><td>$(ConvertTo-HtmlText $p.Detail)</td><td>$(ConvertTo-HtmlText $p.Kb)</td></tr>") }
[void]$sb.Append("</table></section><section class='card'><h2>2 &middot; Signs of attack</h2><table><tr><th>Result</th><th>Area</th><th>Detail</th></tr>")
foreach ($h in $HuntResults) { [void]$sb.Append("<tr><td>$(Badge $h.Severity)</td><td>$(ConvertTo-HtmlText $h.Area)</td><td>$(ConvertTo-HtmlText $h.Detail)</td></tr>") }
if ($huntCsv) { [void]$sb.Append("<tr><td></td><td>Log hits</td><td><code>$(ConvertTo-HtmlText $huntCsv)</code></td></tr>") }
if ($Attacks.Count) {
    [void]$sb.Append("</table><h3>Attack attempts (NemesIIS)</h3><table class='att'><colgroup><col style='width:4%'><col style='width:14%'><col style='width:15%'><col style='width:17%'><col style='width:50%'></colgroup><tr><th>#</th><th>Time</th><th>Source</th><th>Result</th><th>What was attempted</th></tr>")
    $i = 0
    foreach ($at in ($Attacks | Sort-Object TimeLocal)) {
        $i++
        $p = $at.Payload; if (-not $p) { $p = Get-PayloadInfo $at.Request }
        $src = "$(ConvertTo-HtmlText $at.Source)" + $(if ($at.SourceType -eq 'internal') { "<br><span class='meta'>internal address - reverse proxy / load balancer or internal system</span>" } else { '' })
        if ($at.XffLogged) { $src += "<br><span class='meta'>X-Forwarded-For: $(ConvertTo-HtmlText $(if ($at.RealClient) { $at.RealClient } else { '-' }))</span>" }
        $res = "HTTP $($at.Status)<br><span class='meta'>$(ConvertTo-HtmlText $at.Meaning)</span>" + $(if ($at.AspNetEvent) { "<br><span class='meta'>ASP.NET event 1309: $(ConvertTo-HtmlText $at.AspNetEvent)</span>" } else { '' })
        $what = "<strong>$(ConvertTo-HtmlText $p.Purpose)</strong>" + $(if ($p.Effect) { "<br>$(ConvertTo-HtmlText $p.Effect)" } else { '' }) + $(if ($p.Indicators) { "<br><span class='meta'>Addresses in the payload: $(ConvertTo-HtmlText ($p.Indicators -join ', '))</span>" } else { '' })
        [void]$sb.Append("<tr><td>$i</td><td class='nw'>$($at.TimeLocal.ToString('yyyy-MM-dd'))<br>$($at.TimeLocal.ToString('HH:mm:ss')) local<br><span class='meta'>$($at.TimeUtc.ToString('HH:mm:ss')) UTC</span></td><td>$src</td><td>$res</td><td>$what</td></tr>")
        [void]$sb.Append("<tr class='req'><td></td><td colspan='4'><details><summary>Decoded request</summary><pre>$(ConvertTo-HtmlText ($at.Method + ' ' + $p.Decoded))</pre>" + $(if ($at.UserAgent -and $at.UserAgent -ne '-') { "<div class='meta'>User agent: $(ConvertTo-HtmlText $at.UserAgent)</div>" } else { '' }) + "</details></td></tr>")
    }
    $tech = @($Attacks | ForEach-Object { if ($_.Payload) { $_.Payload.Techniques } } | Select-Object -Unique)
    if ($tech.Count) { [void]$sb.Append("<tr><td></td><td colspan='4'><strong>How (NemesIIS technique):</strong><ul>" + (($tech | ForEach-Object { "<li>$(ConvertTo-HtmlText $_)</li>" }) -join '') + "</ul></td></tr>") }
}
[void]$sb.Append("</table></section><section class='card'><h2>3 &middot; Hardening</h2><table><tr><th>Status</th><th>Area</th><th>Detail</th><th>Fix</th></tr>")
foreach ($h in $HardResults) { [void]$sb.Append("<tr><td>$(Badge $h.State)</td><td>$(ConvertTo-HtmlText $h.Area)</td><td>$(ConvertTo-HtmlText $h.Detail)</td><td>$(if ($h.Fix -and $h.State -ne 'OK') { "<code>$(ConvertTo-HtmlText $h.Fix)</code>" })</td></tr>") }
[void]$sb.Append("</table></section></main><footer><p>Patch status from build numbers / file versions (tables as of 2026-12-11). Absence of findings does not prove that the server is clean. Outside view: AhoIIS Remote (ahoiis_remote.py).</p><p><strong>Disclaimer.</strong> $(ConvertTo-HtmlText $Disclaimer)</p><p>Developed by secuvera GmbH with AI assistance (Claude, Anthropic); reviewed and tested by secuvera. Full notice: DISCLAIMER.md in the repository.</p><p>secuvera GmbH &middot; <a href='https://www.secuvera.de'>www.secuvera.de</a> &middot; <a href='$ToolkitUrl'>$ToolkitUrl</a></p></footer></body></html>")
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$html = Join-Path $OutDir ("AhoIIS-Local-Report_{0}_{1}.html" -f $env:COMPUTERNAME, $Stamp)
[IO.File]::WriteAllText($html, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
$jsonPath = [IO.Path]::ChangeExtension($html, '.json')
[pscustomobject]@{ Computer = $env:COMPUTERNAME; Tool = $ToolName; ScriptVersion = $ScriptVersion; Time = (Get-Date).ToString('s'); Build = "$build.$ubr"; IIS = $hasIIS; Exchange = $isExchange
    Overall = $overallText; ExitCode = $overall; Patch = $PatchResults; Hunt = $HuntResults; Attacks = $Attacks; Hardening = $HardResults; Actions = ($Actions | Sort-Object Priority) } |
    ConvertTo-Json -Depth 4 | Set-Content -Path $jsonPath -Encoding UTF8

Write-Host ''
Write-Host ("  OVERALL: {0}" -f $overallText) -ForegroundColor $(if ($overall -ge 2) { 'Red' } elseif ($overall -eq 1) { 'Yellow' } else { 'Green' })
Write-Host "  Report : $html"
Write-Host "  JSON   : $jsonPath"
if ($huntCsv) { Write-Host "  Log hits: $huntCsv" }
if (-not $NonInteractive -and (Ask 'Open the report in the browser now?' $true)) { Start-Process $html }
Write-Host ''
Write-Host '  |' -ForegroundColor Green -NoNewline; Write-Host ' Check the outside view as well: AhoIIS Remote (ahoiis_remote.py, Python, from any Linux / Mac / Windows host)'
Write-Host '  |' -ForegroundColor Green -NoNewline; Write-Host " secuvera GmbH - https://www.secuvera.de - $ToolkitUrl" -ForegroundColor DarkGray
Write-Host ''
if ($RebootNeeded) {
    Write-Host '  A REBOOT is needed to activate the updates. Until then the server remains vulnerable.' -ForegroundColor Yellow
    $doReboot = if ($NonInteractive) { [bool]$Reboot } else { Ask 'Reboot this server now? (run the script again afterwards)' $false }
    if ($doReboot) {
        Write-Host '  Rebooting in 30 seconds - press Ctrl+C to cancel.' -ForegroundColor Yellow
        Start-Sleep -Seconds 30
        Restart-Computer -Force
    } else {
        Write-Host '  Please reboot as soon as possible, then run this script again.' -ForegroundColor Yellow
    }
}
exit $overall

# SIG # Begin signature block
# MIIpaQYJKoZIhvcNAQcCoIIpWjCCKVYCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCk52qVIM4c3psc
# Z5Wo9X3a5/D0+QSD1ZR0PLnLyQrz7aCCDh8wggawMIIEmKADAgECAhAIrUCyYNKc
# TJ9ezam9k67ZMA0GCSqGSIb3DQEBDAUAMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQK
# EwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNV
# BAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAeFw0yMTA0MjkwMDAwMDBaFw0z
# NjA0MjgyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwg
# SW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBDb2RlIFNpZ25pbmcg
# UlNBNDA5NiBTSEEzODQgMjAyMSBDQTEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAw
# ggIKAoICAQDVtC9C0CiteLdd1TlZG7GIQvUzjOs9gZdwxbvEhSYwn6SOaNhc9es0
# JAfhS0/TeEP0F9ce2vnS1WcaUk8OoVf8iJnBkcyBAz5NcCRks43iCH00fUyAVxJr
# Q5qZ8sU7H/Lvy0daE6ZMswEgJfMQ04uy+wjwiuCdCcBlp/qYgEk1hz1RGeiQIXhF
# LqGfLOEYwhrMxe6TSXBCMo/7xuoc82VokaJNTIIRSFJo3hC9FFdd6BgTZcV/sk+F
# LEikVoQ11vkunKoAFdE3/hoGlMJ8yOobMubKwvSnowMOdKWvObarYBLj6Na59zHh
# 3K3kGKDYwSNHR7OhD26jq22YBoMbt2pnLdK9RBqSEIGPsDsJ18ebMlrC/2pgVItJ
# wZPt4bRc4G/rJvmM1bL5OBDm6s6R9b7T+2+TYTRcvJNFKIM2KmYoX7BzzosmJQay
# g9Rc9hUZTO1i4F4z8ujo7AqnsAMrkbI2eb73rQgedaZlzLvjSFDzd5Ea/ttQokbI
# YViY9XwCFjyDKK05huzUtw1T0PhH5nUwjewwk3YUpltLXXRhTT8SkXbev1jLchAp
# QfDVxW0mdmgRQRNYmtwmKwH0iU1Z23jPgUo+QEdfyYFQc4UQIyFZYIpkVMHMIRro
# OBl8ZhzNeDhFMJlP/2NPTLuqDQhTQXxYPUez+rbsjDIJAsxsPAxWEQIDAQABo4IB
# WTCCAVUwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQUaDfg67Y7+F8Rhvv+
# YXsIiGX0TkIwHwYDVR0jBBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4cD08wDgYDVR0P
# AQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMDMHcGCCsGAQUFBwEBBGswaTAk
# BggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEEGCCsGAQUFBzAC
# hjVodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9v
# dEc0LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8vY3JsMy5kaWdpY2VydC5j
# b20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAcBgNVHSAEFTATMAcGBWeBDAED
# MAgGBmeBDAEEATANBgkqhkiG9w0BAQwFAAOCAgEAOiNEPY0Idu6PvDqZ01bgAhql
# +Eg08yy25nRm95RysQDKr2wwJxMSnpBEn0v9nqN8JtU3vDpdSG2V1T9J9Ce7FoFF
# UP2cvbaF4HZ+N3HLIvdaqpDP9ZNq4+sg0dVQeYiaiorBtr2hSBh+3NiAGhEZGM1h
# mYFW9snjdufE5BtfQ/g+lP92OT2e1JnPSt0o618moZVYSNUa/tcnP/2Q0XaG3Ryw
# YFzzDaju4ImhvTnhOE7abrs2nfvlIVNaw8rpavGiPttDuDPITzgUkpn13c5Ubdld
# AhQfQDN8A+KVssIhdXNSy0bYxDQcoqVLjc1vdjcshT8azibpGL6QB7BDf5WIIIJw
# 8MzK7/0pNVwfiThV9zeKiwmhywvpMRr/LhlcOXHhvpynCgbWJme3kuZOX956rEnP
# LqR0kq3bPKSchh/jwVYbKyP/j7XqiHtwa+aguv06P0WmxOgWkVKLQcBIhEuWTatE
# QOON8BUozu3xGFYHKi8QxAwIZDwzj64ojDzLj4gLDb879M4ee47vtevLt/B3E+bn
# KD+sEq6lLyJsQfmCXBVmzGwOysWGw/YmMwwHS6DTBwJqakAwSEs0qFEgu60bhQji
# WQ1tygVQK+pKHJ6l/aCnHwZ05/LWUpD9r4VIIflXO7ScA+2GRfS0YW6/aOImYIbq
# yK+p/pQd52MbOoZWeE4wggdnMIIFT6ADAgECAhAM3Wa/mkEt16TG2ySwMC1KMA0G
# CSqGSIb3DQEBCwUAMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwg
# SW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBDb2RlIFNpZ25pbmcg
# UlNBNDA5NiBTSEEzODQgMjAyMSBDQTEwHhcNMjYwMzAyMDAwMDAwWhcNMjcwNjAz
# MjM1OTU5WjBvMQswCQYDVQQGEwJERTEbMBkGA1UECAwSQmFkZW4tV8O8cnR0ZW1i
# ZXJnMRMwEQYDVQQHDApHw6R1ZmVsZGVuMRYwFAYDVQQKEw1zZWN1dmVyYSBHbWJI
# MRYwFAYDVQQDEw1zZWN1dmVyYSBHbWJIMIICIjANBgkqhkiG9w0BAQEFAAOCAg8A
# MIICCgKCAgEA0bHkQEkRq+fu9aF9DnIHBABu0joWFOx9B9veJ6/cENCQqALtzdAo
# BwnDiM9q8JZRx7J6TUEryM2nTSlwOjQlwf+yavv3u04e6SaN3Y1W63XnGmHHxA3r
# GooRHL3Hej9nSF9mQp+fUF0L+Z/Oof2SdVxGZ/mFZhoTmF00hoZqor700T1FCsS9
# ABMlVcma3ir46I17X0sX4yNr8soTGdACpqked2t6KarGKTc+KoV5UiM17z0wmQjG
# LqAJZOCCIdXigv9ITZdk+7Kt9Ru9AXXO4t4o7u/6ppc0fGmCXTiOdGQQs1sk5/3+
# 21woOa+nEtlZN0ZE98qN9W6R5f3XbdlaOI5gxZqYbD8JeWZjENNnp0SgWnN1VHBX
# 34HHQWSYY3SzTRieHZej/DeYn1jiNHH6zrcAhh9iaC/BN4NWrBlquoT2xhkooUC+
# 4cRBUCG5mGEX4IDi4YOcWUXVCASOhbtw5VL60iqO1iMfP7eiSiCLiNyrF5EvN9n0
# 9a6du6HgHGn8al840Hj4v/LRHpuVawr3FVRVjgQRCCvd2d4RaR6hIQwoZ+m9xaXg
# Df/kAa4jbTnswXGm2tyQW+UR+jACHHPETNkd7/mvhHWY+jSnV+HPgaH1kxGR1mUw
# OuelyKG13BYkW6hAZSLdhj5qDiHWolFum9ZMQnmiaKT7J2mkgfX9zxkCAwEAAaOC
# AgMwggH/MB8GA1UdIwQYMBaAFGg34Ou2O/hfEYb7/mF7CIhl9E5CMB0GA1UdDgQW
# BBQuL40WrW+q8HKMdiDmLB9/U0QwjTA+BgNVHSAENzA1MDMGBmeBDAEEATApMCcG
# CCsGAQUFBwIBFhtodHRwOi8vd3d3LmRpZ2ljZXJ0LmNvbS9DUFMwDgYDVR0PAQH/
# BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMDMIG1BgNVHR8Ega0wgaowU6BRoE+G
# TWh0dHA6Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNENvZGVT
# aWduaW5nUlNBNDA5NlNIQTM4NDIwMjFDQTEuY3JsMFOgUaBPhk1odHRwOi8vY3Js
# NC5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRDb2RlU2lnbmluZ1JTQTQw
# OTZTSEEzODQyMDIxQ0ExLmNybDCBlAYIKwYBBQUHAQEEgYcwgYQwJAYIKwYBBQUH
# MAGGGGh0dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBcBggrBgEFBQcwAoZQaHR0cDov
# L2NhY2VydHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZEc0Q29kZVNpZ25p
# bmdSU0E0MDk2U0hBMzg0MjAyMUNBMS5jcnQwCQYDVR0TBAIwADANBgkqhkiG9w0B
# AQsFAAOCAgEAISCGT46VQo39K7wstZm0mQqBWyS7cr6kwrnkpC1lJPhoCa6bJvTB
# VEZueCanUPJdE1sKmEoJObsWmTOePm4Nt0mCd6hPvXOFmq5/H2HeN50gDKMym8g2
# iyTE/EQrwaHtaMJZiRdAs+1SepUYjK4C+5B50yX4fv63bmugGc3r3DWcAXYkqFVD
# hoVa5MbKLHqEL6RxlOv+9kAcnLsN0loLo7CU3Qt9ewZKPr69IW9GMHJvYh5ZRmHB
# AV55dv2vnb8R3q+gxlkda983BdBxvvwNI2CXRkwxgcikeL6Tmi6YkEznV//qliak
# SfQW55e60yLQetxrlABXhricOuRVt6vnzE6HJChHm1Tigrv8o5q52xWegvKANjI2
# TWTbBpgAWgKqEVT+6gY7BTaBJmXx0SKDpbh3bQt8WDqNzn58dqkKb2x/qBdlddDT
# UzQtIz8qv6F+BAxP6lkppzTLDx7nb1co1Sm1WqVkj6dd8i68nx9w+HPBIaez4T3M
# 2duaS3yRPwthoWr2IiRfWL/fLH/+4yWak/Lwn5jEcTZvlQLqo8faVySl9THkzdii
# ncbWkI0Ht230wTntOgBFrOXJnO5KnZ9CGTHFqEx6R7O+qYk/GyXla2IxOp86jUGJ
# Z6XgJ1nBIEiGOCM7EfK4jBRgQmDrkUhMXq6jCkgJmkvT+yRoJwFowdMxghqgMIIa
# nAIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFB
# MD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBDb2RlIFNpZ25pbmcgUlNBNDA5
# NiBTSEEzODQgMjAyMSBDQTECEAzdZr+aQS3XpMbbJLAwLUowDQYJYIZIAWUDBAIB
# BQCgfDAQBgorBgEEAYI3AgEMMQIwADAZBgkqhkiG9w0BCQMxDAYKKwYBBAGCNwIB
# BDAcBgorBgEEAYI3AgELMQ4wDAYKKwYBBAGCNwIBFTAvBgkqhkiG9w0BCQQxIgQg
# mFzjNyiU+r6Xz5WOMUK7P7eWJE5rR4yyu8MZk93bO6UwDQYJKoZIhvcNAQEBBQAE
# ggIAclSyMP07nGf0/MTKp4fwUljiDEnqrRE/1GBEdpYSeFRXVPtu/bB7u/5m5uJC
# Qihq8K6za//svQGaoIWsPp2PXu1FZ/QXeAIhAsj8QuSvVwUOx5skv9nckMLkDbOe
# r8s54pb8+l/LHZWlnOHQ8Cm25y7Oy4ur5i7sB3VOOvEY+0Ec7/a4ibYCVUF+gPD1
# LvTWEVnF0gAhQ3o162ubxeqth0LzKJikYl/89D4ec9g2Hh6GjmG5P9FO6bmfPmlq
# 9M8Zc7vTSMNUkiBuvOjZV9BQcX/Z+c31Ii36N9uC03AAJ30FdCQmBTiwoldcEVBD
# WlTZZ7UaAMhBiwQwZydt7qrEmsWgRmDE3pDaCr0/t1Y2S/igu5IQyRrMLq6jngAW
# AoSWXrYbK+aRIe4XV815aEcZutMiELqE7sQVeLiZAAab7m3RDtUiwLazc5X5lRhQ
# Bsh8iYFZUfYCFYHB8HG8tAcAJGOeifvnfP+oUP4BC/3koAk0cxr1MNwdpUuDp4IM
# wFUrCI62I2qhmAxERXK5fM66Fp0zOep5dnwt/JI57osKn9FqCaMqF0VH+lLj0Bog
# LYLhKAqFg6vClsCHIC68v50XST/b9kkDOMPTWtw7/vLkhEi9DSoGqYqM5UB8bmad
# TkvGBqR5EBtBI+68herskt/TrWl8F9g6TpGMH8Ld5+Rd32ehghd2MIIXcgYKKwYB
# BAGCNwMDATGCF2IwghdeBgkqhkiG9w0BBwKgghdPMIIXSwIBAzEPMA0GCWCGSAFl
# AwQCAQUAMHcGCyqGSIb3DQEJEAEEoGgEZjBkAgEBBglghkgBhv1sBwEwMTANBglg
# hkgBZQMEAgEFAAQg+g6eHAAvM6EjNrTw/F2mAbgU6qMI6rq2a6L+gbZDPoACEG/q
# CWH5XGHfXfLXja2W1JsYDzIwMjYxMjExMTE1ODI0WqCCEzowggbtMIIE1aADAgEC
# AhAIT9wzT35FTtvDD4/5khg1MA0GCSqGSIb3DQEBCwUAMGkxCzAJBgNVBAYTAlVT
# MRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1
# c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTEwHhcN
# MjYwODA1MDAwMDAwWhcNMzcxMTA0MjM1OTU5WjBjMQswCQYDVQQGEwJVUzEXMBUG
# A1UEChMORGlnaUNlcnQsIEluYy4xOzA5BgNVBAMTMkRpZ2lDZXJ0IFNIQTI1NiBS
# U0E0MDk2IFRpbWVzdGFtcCBSZXNwb25kZXIgMjAyNiAxMIICIjANBgkqhkiG9w0B
# AQEFAAOCAg8AMIICCgKCAgEAtnum8sn+zUr41JtMZbP9OMYw+HwJDpG5xkIu/lqc
# fNYmMX81YmsUiHLbh9ykpeWBGKTLhYBrAN9Tdg/QEzG32XcObmgIblnr0CoQ3WSA
# eDZ6nH6X6VkFyYkJw3QBJREwvm4UhLzSxmwPA7cFKRTEOMsmEEj6qJk/dqLEAL+o
# QYuOwE2UuiX1Vnul8YReIyWd4kgLn9gq6LNXM0UplkR6jL/QHxmb6fMoGBJYbnaU
# I7XD6cKDpekK2SVMld4iDbzeHDtOaaxldH5IxuNusQ69nd8/ZXEiB5Hbxj3RlK13
# cX1W4DlFXKdv/CEhM8Cj1vvlmvhNroyPdRGbbpBlgyf8Wdu5N6ByhFwURn0U6ozl
# PoxN22v+fviUhP+6DR547OZnpBMWDfei1f5sVGwiiW/KQTWOK97g+4RJpPzPNV4V
# YMAwO2jM2Aty2QYPVmOQTJm0msuXnJrSbl2gf9JylpkJlWXqk1Q4LJsxz+TELoQC
# ZIljbgvTJgoPU2R12ydv8i1UqL/adelA0y7U9Pmmtbze9Xx3rtajC5SzQd1jgfwA
# wsa90v9YcSPdmeoyoBBA/27cCL237l5DTYYPDLQ4ON3OLTGWnvRb6jDrf/T75gMR
# fUzSLCBQfBusm9+mSWRlC/Df6S/e9Q8i13CuhzOT2Jx+V/nlbXM4QoBwlUAhelww
# JT0CAwEAAaOCAZUwggGRMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFBTJY4owLtRK
# +26U8+bjQH717M3iMB8GA1UdIwQYMBaAFO9vU0rp5AZ8esrikFb2L9RJ7MtOMA4G
# A1UdDwEB/wQEAwIHgDAWBgNVHSUBAf8EDDAKBggrBgEFBQcDCDCBlQYIKwYBBQUH
# AQEEgYgwgYUwJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBd
# BggrBgEFBQcwAoZRaHR0cDovL2NhY2VydHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0
# VHJ1c3RlZEc0VGltZVN0YW1waW5nUlNBNDA5NlNIQTI1NjIwMjVDQTEuY3J0MF8G
# A1UdHwRYMFYwVKBSoFCGTmh0dHA6Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2Vy
# dFRydXN0ZWRHNFRpbWVTdGFtcGluZ1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNybDAg
# BgNVHSAEGTAXMAgGBmeBDAEEAjALBglghkgBhv1sBwEwDQYJKoZIhvcNAQELBQAD
# ggIBAI3FOmEenVIK35msCYB+fShAsWvSYvLBItoNdAgQ2jIqrGsVsluXMJU/+mRe
# bBc52s6lbKAvOVPXaizmKkMLLflEEKDZQx4CkS2t8aHPjkXha3hYZ010htFa3dhN
# gmalH5vuWvh3tTCf4frTS7gPtGc4Z/xaPhQ2AB1mR8eEe/WbH0RWHvVIl6VwQ3+g
# 5FKNfN2N/DWJkf13w2H+2GfqEfbd35Ww8CvoYBjLNIDTadcPWdgsjsiOaK/7EsKJ
# gLjUNIVgvcaFOLLQ/GlrA+0ZHJoFUbOr5SJN8zykPspXIXlpDJY/gqFUZRROeab9
# GVgmhbdOJcD/63RhxPahFUGbckRONqMe6DYAv6/mOG0pWd3cPStsdcS7buj5Dyni
# wRY8yooMH6ptx5vpP/pZzBPBeZD2U4IsthyxB5Jaa8qrOkB5z160TXiM5ADMspZ0
# TfD9MJoq0tFpFPssKRFhWeEDYPvcUuN7U7lvcdHl4ezQ3NT/7Ffs1sR1yh/LRbdZ
# 3B3Vc6q2WmD8mDC0p9kzl2o73iVtS946IkEj7FkRsZGww1teYxERROC745xrtjvc
# w9ZyyUjHZWGRIpJeMNsPquCDf0fkyHtB+J4AiNZqCQk23rxh+KbpyMTNVKItJ5l9
# 2Svl20U9NbqMBOVYl1h54NEYLJq1/xHWFKPNK903zJZA9P2DMIIGtDCCBJygAwIB
# AgIQDcesVwX/IZkuQEMiDDpJhjANBgkqhkiG9w0BAQsFADBiMQswCQYDVQQGEwJV
# UzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQu
# Y29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQwHhcNMjUwNTA3
# MDAwMDAwWhcNMzgwMTE0MjM1OTU5WjBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMO
# RGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGlt
# ZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMIICIjANBgkqhkiG9w0B
# AQEFAAOCAg8AMIICCgKCAgEAtHgx0wqYQXK+PEbAHKx126NGaHS0URedTa2NDZS1
# mZaDLFTtQ2oRjzUXMmxCqvkbsDpz4aH+qbxeLho8I6jY3xL1IusLopuW2qftJYJa
# DNs1+JH7Z+QdSKWM06qchUP+AbdJgMQB3h2DZ0Mal5kYp77jYMVQXSZH++0trj6A
# o+xh/AS7sQRuQL37QXbDhAktVJMQbzIBHYJBYgzWIjk8eDrYhXDEpKk7RdoX0M98
# 0EpLtlrNyHw0Xm+nt5pnYJU3Gmq6bNMI1I7Gb5IBZK4ivbVCiZv7PNBYqHEpNVWC
# 2ZQ8BbfnFRQVESYOszFI2Wv82wnJRfN20VRS3hpLgIR4hjzL0hpoYGk81coWJ+Kd
# PvMvaB0WkE/2qHxJ0ucS638ZxqU14lDnki7CcoKCz6eum5A19WZQHkqUJfdkDjHk
# ccpL6uoG8pbF0LJAQQZxst7VvwDDjAmSFTUms+wV/FbWBqi7fTJnjq3hj0XbQcd8
# hjj/q8d6ylgxCZSKi17yVp2NL+cnT6Toy+rN+nM8M7LnLqCrO2JP3oW//1sfuZDK
# iDEb1AQ8es9Xr/u6bDTnYCTKIsDq1BtmXUqEG1NqzJKS4kOmxkYp2WyODi7vQTCB
# ZtVFJfVZ3j7OgWmnhFr4yUozZtqgPrHRVHhGNKlYzyjlroPxul+bgIspzOwbtmsg
# Y1MCAwEAAaOCAV0wggFZMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFO9v
# U0rp5AZ8esrikFb2L9RJ7MtOMB8GA1UdIwQYMBaAFOzX44LScV1kTN8uZz/nupiu
# HA9PMA4GA1UdDwEB/wQEAwIBhjATBgNVHSUEDDAKBggrBgEFBQcDCDB3BggrBgEF
# BQcBAQRrMGkwJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBB
# BggrBgEFBQcwAoY1aHR0cDovL2NhY2VydHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0
# VHJ1c3RlZFJvb3RHNC5jcnQwQwYDVR0fBDwwOjA4oDagNIYyaHR0cDovL2NybDMu
# ZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZFJvb3RHNC5jcmwwIAYDVR0gBBkw
# FzAIBgZngQwBBAIwCwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQAXzvsW
# gBz+Bz0RdnEwvb4LyLU0pn/N0IfFiBowf0/Dm1wGc/Do7oVMY2mhXZXjDNJQa8j0
# 0DNqhCT3t+s8G0iP5kvN2n7Jd2E4/iEIUBO41P5F448rSYJ59Ib61eoalhnd6ywF
# LerycvZTAz40y8S4F3/a+Z1jEMK/DMm/axFSgoR8n6c3nuZB9BfBwAQYK9FHaoq2
# e26MHvVY9gCDA/JYsq7pGdogP8HRtrYfctSLANEBfHU16r3J05qX3kId+ZOczgj5
# kjatVB+NdADVZKON/gnZruMvNYY2o1f4MXRJDMdTSlOLh0HCn2cQLwQCqjFbqrXu
# vTPSegOOzr4EWj7PtspIHBldNE2K9i697cvaiIo2p61Ed2p8xMJb82Yosn0z4y25
# xUbI7GIN/TpVfHIqQ6Ku/qjTY6hc3hsXMrS+U0yy+GWqAXam4ToWd2UQ1KYT70kZ
# jE4YtL8Pbzg0c1ugMZyZZd/BdHLiRu7hAWE6bTEm4XYRkA6Tl4KSFLFk43esaUeq
# GkH/wyW4N7OigizwJWeukcyIPbAvjSabnf7+Pu0VrFgoiovRDiyx3zEdmcif/sYQ
# sfch28bZeUz2rtY/9TCA6TD8dC3JE3rYkrhLULy7Dc90G6e8BlqmyIjlgp2+VqsS
# 9/wQD7yFylIz0scmbKvFoW2jNrbM1pD2T7m3XDCCBY0wggR1oAMCAQICEA6bGI75
# 0C3n79tQ4ghAGFowDQYJKoZIhvcNAQEMBQAwZTELMAkGA1UEBhMCVVMxFTATBgNV
# BAoTDERpZ2lDZXJ0IEluYzEZMBcGA1UECxMQd3d3LmRpZ2ljZXJ0LmNvbTEkMCIG
# A1UEAxMbRGlnaUNlcnQgQXNzdXJlZCBJRCBSb290IENBMB4XDTIyMDgwMTAwMDAw
# MFoXDTMxMTEwOTIzNTk1OVowYjELMAkGA1UEBhMCVVMxFTATBgNVBAoTDERpZ2lD
# ZXJ0IEluYzEZMBcGA1UECxMQd3d3LmRpZ2ljZXJ0LmNvbTEhMB8GA1UEAxMYRGln
# aUNlcnQgVHJ1c3RlZCBSb290IEc0MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIIC
# CgKCAgEAv+aQc2jeu+RdSjwwIjBpM+zCpyUuySE98orYWcLhKac9WKt2ms2uexuE
# DcQwH/MbpDgW61bGl20dq7J58soR0uRf1gU8Ug9SH8aeFaV+vp+pVxZZVXKvaJNw
# wrK6dZlqczKU0RBEEC7fgvMHhOZ0O21x4i0MG+4g1ckgHWMpLc7sXk7Ik/ghYZs0
# 6wXGXuxbGrzryc/NrDRAX7F6Zu53yEioZldXn1RYjgwrt0+nMNlW7sp7XeOtyU9e
# 5TXnMcvak17cjo+A2raRmECQecN4x7axxLVqGDgDEI3Y1DekLgV9iPWCPhCRcKtV
# gkEy19sEcypukQF8IUzUvK4bA3VdeGbZOjFEmjNAvwjXWkmkwuapoGfdpCe8oU85
# tRFYF/ckXEaPZPfBaYh2mHY9WV1CdoeJl2l6SPDgohIbZpp0yt5LHucOY67m1O+S
# kjqePdwA5EUlibaaRBkrfsCUtNJhbesz2cXfSwQAzH0clcOP9yGyshG3u3/y1Yxw
# LEFgqrFjGESVGnZifvaAsPvoZKYz0YkH4b235kOkGLimdwHhD5QMIR2yVCkliWzl
# DlJRR3S+Jqy2QXXeeqxfjT/JvNNBERJb5RBQ6zHFynIWIgnffEx1P2PsIV/EIFFr
# b7GrhotPwtZFX50g/KEexcCPorF+CiaZ9eRpL5gdLfXZqbId5RsCAwEAAaOCATow
# ggE2MA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFOzX44LScV1kTN8uZz/nupiu
# HA9PMB8GA1UdIwQYMBaAFEXroq/0ksuCMS1Ri6enIZ3zbcgPMA4GA1UdDwEB/wQE
# AwIBhjB5BggrBgEFBQcBAQRtMGswJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmRp
# Z2ljZXJ0LmNvbTBDBggrBgEFBQcwAoY3aHR0cDovL2NhY2VydHMuZGlnaWNlcnQu
# Y29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENBLmNydDBFBgNVHR8EPjA8MDqgOKA2
# hjRodHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRBc3N1cmVkSURSb290
# Q0EuY3JsMBEGA1UdIAQKMAgwBgYEVR0gADANBgkqhkiG9w0BAQwFAAOCAQEAcKC/
# Q1xV5zhfoKN0Gz22Ftf3v1cHvZqsoYcs7IVeqRq7IviHGmlUIu2kiHdtvRoU9BNK
# ei8ttzjv9P+Aufih9/Jy3iS8UgPITtAq3votVs/59PesMHqai7Je1M/RQ0SbQyHr
# lnKhSLSZy51PpwYDE3cnRNTnf+hZqPC/Lwum6fI0POz3A8eHqNJMQBk1RmppVLC4
# oVaO7KTVPeix3P0c2PR3WlxUjG/voVA9/HYJaISfb8rbII01YBwCA8sgsKxYoA5A
# Y8WYIsGyWfVVa88nq2x2zm8jLfR+cWojayL/ErhULSd+2DrZ8LaHlv1b0VysGMNN
# n3O3AamfV6peKOK5lDGCA3wwggN4AgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNV
# BAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0
# IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7b
# ww+P+ZIYNTANBglghkgBZQMEAgEFAKCB0TAaBgkqhkiG9w0BCQMxDQYLKoZIhvcN
# AQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI2MTIxMTExNTgyNFowKwYLKoZIhvcNAQkQ
# AgwxHDAaMBgwFgQUUdmr2gNJc9hPQmaspIJI5rNpxDkwLwYJKoZIhvcNAQkEMSIE
# ILfpP2uIfw2Q8BONknWnWb9/wmZyDWooXnwQlQtGq6BEMDcGCyqGSIb3DQEJEAIv
# MSgwJjAkMCIEIC2gnaf0Ex+f5y22xebpyWVnVa8EPx6nQswNISDhQev8MA0GCSqG
# SIb3DQEBAQUABIICAEbGzhdImxFQVzGDIa+s2pIsDN9Qe3mLrSe7na00DdT5leV/
# PmeMx0uVRKYENkovxWz/FdZV7/svAHKxcxvEUCF+wJamKX+IoDEHAR6dR6nqZZeu
# /fCW7wTheU9gG0tDr1dqxNRej15BMxrMhpEFGvU1v7uFNcwmPz3OW6kxS83iWzMA
# 1SQb1GPh6nLueqLv5AivQ4vRS+xVQH1zOfsGFhxzO8HHztJztiewRqeHSI3lK3w4
# 6ZJH1ql4Q28KX+qlRTT/zjqme10zzR3za/BbHtUD8hW1lSMzUIiKqGMHN3J1x6ma
# 9v32mGsQVOJz/UNTrtSh5ngKBBIp5cmEqsXGyZc8LPrjw4bZJNOq18RjK9flt+zv
# 5a/OD7gXw0mzohXnUFIF6vd66E1a8ezobFG4COQVpLKXjuDj/23sYrs0fygSkvpU
# UG7jqrpzZOCaT5yvmRH1mXl5cwYtcviBCSrepwk6+YeiVkA8fjw9lE27/HFwoJ4w
# j+QkO4r7WJI76hVb8oHynICL/ZUBxiZV7Dsqcm1/JuSAhJsZ8UEoaS5jEp/BP3z8
# R5vd2i9WY2E0JGoLgS5mCekt+KelBYwEim2UIIJOjqp2LbQULOcvHHjkAQpWPg8K
# DFuYxBigH7qLnO96JR8JCKzNQA37oKNdeWF7pqFqhqzK3146Pzgsk8GXyA9f
# SIG # End signature block
