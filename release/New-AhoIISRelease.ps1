# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 secuvera GmbH
<#
.SYNOPSIS
    Prepares an AhoIIS release: signs Start-AhoIISLocal.ps1 (Authenticode) and writes ahoiis/SHA256SUMS.

.DESCRIPTION
    For maintainers at secuvera only. Run it on a Windows machine that has access to the code-signing certificate,
    after the last change and right before committing / tagging the release.

      1. Checks that the version numbers in both tools match.
      2. Signs Start-AhoIISLocal.ps1 (SHA256, with timestamp, so the signature stays valid after the certificate expires).
      3. Verifies the signature.
      4. Writes ahoiis/SHA256SUMS (format of 'sha256sum', so it can be checked with 'sha256sum -c' on Linux).

    IMPORTANT: Every change to Start-AhoIISLocal.ps1 after signing breaks the signature. Then run this script again.
    .gitattributes makes sure Git does not change the line endings of the signed file.

.PARAMETER Thumbprint
    Thumbprint of the code-signing certificate in Cert:\CurrentUser\My or Cert:\LocalMachine\My
    (also works for certificates on a hardware token / HSM, as long as Windows shows them in the store).
.PARAMETER PfxPath
    Alternatively: path to a PFX file (asks for the password).
.PARAMETER TimestampServer
    RFC 3161 timestamp server of your certificate authority. Default: DigiCert.

.EXAMPLE
    .\release\New-AhoIISRelease.ps1 -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567
#>
[CmdletBinding(DefaultParameterSetName = 'Store')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Store')][string]$Thumbprint,
    [Parameter(Mandatory, ParameterSetName = 'Pfx')][string]$PfxPath,
    [string]$TimestampServer = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'
$root  = Split-Path -Parent $PSScriptRoot
$dir   = Join-Path $root 'ahoiis'
$ps1   = Join-Path $dir 'Start-AhoIISLocal.ps1'
$py    = Join-Path $dir 'ahoiis_remote.py'
$sums  = Join-Path $dir 'SHA256SUMS'

function Step([string]$t) { Write-Host "`n== $t" -ForegroundColor Cyan }

# 1) Versions
Step 'Checking versions'
$pyText  = Get-Content -LiteralPath $py -Raw
$psText  = Get-Content -LiteralPath $ps1 -Raw
$pyVer   = [regex]::Match($pyText, '(?m)^VERSION = "([^"]+)"').Groups[1].Value
$pyRel   = [regex]::Match($pyText, '(?m)^RELEASED = "([^"]+)"').Groups[1].Value
$psVer   = [regex]::Match($psText, "(?m)^\`$ScriptVersion = '([^']+)'").Groups[1].Value
$psRel   = [regex]::Match($psText, "(?m)^\`$Released\s*=\s*'([^']+)'").Groups[1].Value
Write-Host "  AhoIIS Remote $pyVer (released $pyRel)"
Write-Host "  AhoIIS Local  $psVer (released $psRel)"
if (-not $pyVer -or $pyVer -ne $psVer -or $pyRel -ne $psRel) { throw 'Version or release date differ between the two tools - fix that first.' }

# 2) Certificate
Step 'Loading code-signing certificate'
if ($PSCmdlet.ParameterSetName -eq 'Pfx') {
    $pw   = Read-Host 'PFX password' -AsSecureString
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path $PfxPath).Path, $pw)
} else {
    $tp   = $Thumbprint -replace '\s', ''
    $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert | Where-Object Thumbprint -eq $tp | Select-Object -First 1
}
if (-not $cert) { throw 'Code-signing certificate not found (or it has no code-signing usage).' }
if (-not $cert.HasPrivateKey) { throw 'The certificate has no private key on this machine.' }
if ($cert.NotAfter -lt (Get-Date)) { throw "The certificate expired on $($cert.NotAfter)." }
Write-Host "  $($cert.Subject)"
Write-Host "  valid until $($cert.NotAfter.ToString('yyyy-MM-dd')), thumbprint $($cert.Thumbprint)"

# 3) Sign + verify
Step 'Signing Start-AhoIISLocal.ps1'
$sig = Set-AuthenticodeSignature -FilePath $ps1 -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampServer -IncludeChain NotRoot
if ($sig.Status -ne 'Valid') { throw "Signing failed: $($sig.Status) - $($sig.StatusMessage)" }
$check = Get-AuthenticodeSignature -FilePath $ps1
Write-Host "  Status     : $($check.Status)" -ForegroundColor Green
Write-Host "  Signer     : $($check.SignerCertificate.Subject)"
Write-Host "  Timestamp  : $(if ($check.TimeStamperCertificate) { $check.TimeStamperCertificate.Subject } else { 'MISSING' })"
if (-not $check.TimeStamperCertificate) { Write-Warning 'No timestamp - the signature becomes invalid when the certificate expires. Check -TimestampServer.' }

# 4) Checksums (after signing!)
Step 'Writing SHA256SUMS'
$lines = foreach ($f in $py, $ps1) {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant(), (Split-Path $f -Leaf)
}
[IO.File]::WriteAllText($sums, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
$lines | ForEach-Object { Write-Host "  $_" }

Step 'Done'
Write-Host '  Commit Start-AhoIISLocal.ps1 and SHA256SUMS unchanged, then tag the release, e.g.:'
Write-Host "    git add ahoiis/Start-AhoIISLocal.ps1 ahoiis/SHA256SUMS"
Write-Host "    git commit -m `"AhoIIS $pyVer`""
Write-Host "    git tag -a ahoiis-v$pyVer -m `"AhoIIS $pyVer`""
Write-Host '    git push --follow-tags'
Write-Host '  Optionally attach both tools and SHA256SUMS to a GitHub release with the same tag.'
