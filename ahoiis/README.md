<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ahoiis-logo-dark.svg">
  <img src="docs/ahoiis-logo.svg" alt="AhoIIS - Exchange and IIS checks, remote and local" width="640">
</picture>

# AhoIIS

**Check your IIS, ASP.NET and Exchange servers for NemesIIS, iis2bleed and the IIS path bypass, from outside and on the server itself.**

by [secuvera](https://www.secuvera.de) · [Apache 2.0](../LICENSE) · version 1.0 · released 2026-12-11

| | **AhoIIS Remote** | **AhoIIS Local** |
|---|---|---|
| File | `ahoiis_remote.py` | `Start-AhoIISLocal.ps1` |
| Runs on | any machine with Python 3.8+ (Linux, macOS, Windows) | the IIS / Exchange server, Windows PowerShell 5.1 as Administrator |
| Looks at | what an attacker sees from the network | what only the server itself knows |
| Answers | Is ASP.NET reachable? Is HTTP/2 served by HTTP.sys? Is there a forms login? What else is exposed? | Is the server patched? Is a fix waiting for a reboot? Was it already attacked? What should be hardened? |
| Changes something? | no, it only sends ordinary requests | only if you choose and confirm it (install updates, reboot) |
| Dependencies | none, Python standard library only | none, built into Windows |
| Signed | SHA256 checksum | Authenticode signature of secuvera GmbH + SHA256 checksum |

![AhoIIS Remote in the terminal](docs/ahoiis-remote-terminal.png)

---

## The vulnerabilities

| Name | CVE | What it is | Fixed by |
|---|---|---|---|
| **NemesIIS** | [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) | Code execution in ASP.NET / .NET Framework without login | .NET Framework security update, December 2026 |
| **iis2bleed** | [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) | HTTP.sys leaks memory contents (HTTP/2, HTTP/3) | Windows cumulative update, December 2026 |
| **IIS path bypass** | [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) | Access rules of ASP.NET forms authentication can be bypassed. Exploited in the wild. | Windows out-of-band update of 2026-12-10 (contains the iis2bleed fix) |

The .NET update and the Windows update are **separate packages**. You need both, and a **reboot**.

---

## Which tool first?

1. **Run AhoIIS Local on every IIS / Exchange server.** It is the only way to see whether a server is patched and whether it was attacked.
2. **Run AhoIIS Remote from outside** against every published name. It shows what is exposed and catches things you cannot see on the server, such as reverse-proxy settings, published admin interfaces and the certificate.

---

## Verify your download

Both tools are single files without dependencies. Before you run them on a server, check that they are unchanged.

**Signature of AhoIIS Local** (Windows PowerShell):

```powershell
Get-AuthenticodeSignature .\Start-AhoIISLocal.ps1 | Format-List Status, SignerCertificate, TimeStamperCertificate
```

`Status` must be **Valid**, and the signer must be **secuvera GmbH**. If the status is `HashMismatch`, the file was changed after signing, so do not run it.

**Checksums** (`SHA256SUMS` in this folder):

```bash
# Linux / macOS
sha256sum -c SHA256SUMS
```

```powershell
# Windows: compare with the line in SHA256SUMS
Get-FileHash .\Start-AhoIISLocal.ps1, .\ahoiis_remote.py -Algorithm SHA256
```

Download the files from this repository or from a tagged release (`ahoiis-v1.0`), never from a third-party copy.

---

## AhoIIS Local

### Start

1. Copy `Start-AhoIISLocal.ps1` to the server, e.g. `C:\Scripts\`.
2. Open PowerShell **as Administrator** (right-click → *Run as administrator*).
3. Check the signature (see [Verify your download](#verify-your-download)), then run:

```powershell
cd C:\Scripts
Unblock-File .\Start-AhoIISLocal.ps1          # removes the "downloaded from the internet" mark
powershell.exe -ExecutionPolicy Bypass -File .\Start-AhoIISLocal.ps1
```

Because the script is signed, it also runs under the execution policy `AllSigned` once you have trusted the publisher secuvera GmbH.

Run it directly on the server (console or RDP). Windows does not allow installing updates from a remote PowerShell session.

### What happens

The script guides you through four stages. The results of one stage decide what happens in the next.

| Stage | What it does |
|---|---|
| **1 · Patch status** | Shows each vulnerability as **PATCHED**, **PENDING REBOOT** (installed but not active yet) or **MISSING**, with the KB number. If patches are missing, you choose: **[1]** check for signs of attack first, then install (recommended), **[2]** install first, then check, or **[3]** only check. |
| **2 · Signs of attack** | Scans the IIS logs for NemesIIS attack patterns and unusual path forms. Every attack attempt is listed with time, source, real client (X-Forwarded-For), status and what it means, the matching ASP.NET event and the user agent. Internal source addresses are marked: usually that is your reverse proxy, not the attacker. Also checks ASP.NET events (1309), new script files in the web folders (typical for web shells), processes started by IIS worker processes (event 4688 / Sysmon) and Microsoft Defender detections. Runs automatically when a patch is missing. |
| **Updates** *(if chosen)* | Searches Windows Update / WSUS for exactly the missing updates and installs them after you confirm the list. If they are not offered, it explains why (WSUS approval, pending reboot, policy) and can install `.msu` files from an `updates` folder next to the script. |
| **3 · Hardening** | 8.3 short names, HTTP/2 stopgap, error pages, version headers, directory browsing, WebDAV, TLS 1.0/1.1, process-creation auditing, log sizes, PowerShell logging, Sysmon, Defender, X-Forwarded-For logging. For Exchange also: version, EEMS mitigations and Extended Protection. Each item comes with the command to fix it. |
| **4 · What to do now** | A numbered to-do list from EMERGENCY to WHEN POSSIBLE, plus an HTML report to hand over. At the end the script asks whether to reboot (default: no). |

Long steps show a progress bar and a status line, so you can see that the script is still working.

### Parameters

| Parameter | Meaning |
|---|---|
| `-NonInteractive` | No questions, no pauses (RMM / scheduled runs). Never installs or reboots unless the two switches below are set. |
| `-InstallUpdates` | With `-NonInteractive`: check first, then install the missing updates. |
| `-Reboot` | With `-NonInteractive`: reboot at the end if an update needs it. |
| `-Since <date>` | Start of the log and file search (default: 2026-12-01). |
| `-OutDir <folder>` | Where reports are written (default: current folder). |
| `-SkipExchangeShell` | Do not load the Exchange Management Shell (skips the EEMS check). |

### Output files

| File | Content |
|---|---|
| `AhoIIS-Local-Report_<server>_<time>.html` | Report with results and to-do list |
| `AhoIIS-Local-Report_<server>_<time>.json` | Same content for monitoring / RMM tools |
| `AhoIIS-Local-LogHits_<server>_<time>.csv` | All suspicious log lines (only if there are any) |

### Exit codes

`0` patched, no findings · `1` patched, warnings to review · `2` vulnerable (patch missing or not active) **or attacked** (attempts found, no sign of success) · `3` indicators of compromise found

---

## AhoIIS Remote

### Start

```bash
python3 ahoiis_remote.py mail.example.com
```

Before anything is sent, AhoIIS Remote lists the targets and asks you to type **YES** to confirm that you are authorized to test them. Without that confirmation it sends nothing. In scripts, confirm with `--i-am-authorized`.

### What it checks

About 65 ordinary requests per target, or about 25 if a reverse proxy blocks unknown paths:

- **TLS:** protocol, HTTP/2 via ALPN, HTTP/3 advertisement, TLS 1.0 / 1.1, certificate
- **IIS / ASP.NET:** does ASP.NET answer, even on arbitrary `.aspx` paths (the path NemesIIS attacks use)?
- **Forms logins:** 46 typical login paths, including RD Web Access, SharePoint, Sitecore, Kentico, Optimizely, Sitefinity, Umbraco and the login-free Exchange pages
- **Exchange:** OWA, EWS, ActiveSync, Autodiscover, ECP, MAPI, RPC, OAB and remote PowerShell. It also reads the Exchange build and compares it with a list of known builds.
- **NTLM challenge:** internal host and domain names and the Windows build. No credentials are sent.
- **Exposure:** Exchange back-end port 444, plain HTTP on port 80, information leaks, detailed error pages, Basic authentication, HSTS
- **Optional:** 8.3 short-name difference test (`--shortname`)

To see every path and port that is checked, without sending anything:

```bash
python3 ahoiis_remote.py --list-paths
```

### Reading the result

Results look the same from outside whether a server is patched or not. AhoIIS Remote shows **attack surface and preconditions, not the patch level.** That is what AhoIIS Local is for.

| Verdict | Meaning |
|---|---|
| **REACHABLE** | ASP.NET answers. Normal for IIS / Exchange, so check the patch level locally. |
| **PRECONDITION** | The precondition is met, e.g. HTTP/2 served by HTTP.sys or a forms login found. |
| **CHECK LOCALLY** | Cannot be decided from outside. |
| **NOT VISIBLE** | Not visible from outside, e.g. a reverse proxy only speaks HTTP/1.1. |
| **NOT FOUND** | No IIS / ASP.NET found. |

Findings are rated **HIGH**, **CHECK**, **MEDIUM**, **LOW** or **INFO**. **What looks good** lists what is already done right. **Recommended actions** only contains what AhoIIS Local cannot see. The **next step** at the end names the servers behind the tested names, where AhoIIS Local should run.

### Options

| Option | Meaning |
|---|---|
| `-l FILE` | Targets from a file (one per line) |
| `--host NAME` | Host header and SNI when testing an IP address |
| `--login-paths FILE` | Additional login paths (one per line, optional label after a space) |
| `--shortname` | 8.3 short-name difference test (4 extra requests) |
| `--no-exchange` · `--no-apps` · `--no-login` · `--no-ntlm` · `--no-tls` · `--no-extra-ports` | Skip a group of checks |
| `-t SEC` · `-d SEC` · `-w N` | Timeout (8) · pause between requests (0.2) · targets in parallel (4) |
| `-v` | Also show the evidence behind each result |
| `--html FILE` · `--json FILE` · `--csv FILE` | Write a report |
| `--plain` | No colours, no animation (for logs and tickets) |
| `--i-am-authorized` | Confirm authorization without the prompt (scripts) |
| `--list-paths` | Show all checks and exit |

### Exit codes

`0` no MEDIUM/HIGH findings · `1` MEDIUM · `2` HIGH · `3` authorization not confirmed (nothing was sent)

![AhoIIS Remote HTML report](docs/ahoiis-remote-report.png)

---

## FAQ

**My server is fully patched, but AhoIIS Remote still shows a red CHECK.**
That is expected. Reachable ASP.NET looks the same from outside whether a server is patched or not. Run AhoIIS Local on the server to confirm the patch level.

**AhoIIS Local says the update is not offered.**
Typical reasons: the update is not approved in WSUS yet, or another update waits for a reboot. The script shows the update source and the reason. You can also download the `.msu` files from the Microsoft Update Catalog, put them into a folder `updates` next to the script and run it again.

**AhoIIS Local reports changed `web.config` files.**
Exchange, its emergency mitigations (EEMS) and IIS settings change these files regularly, so they are shown as INFO only. New `.aspx` / `.ashx` / `.asmx` files outside update days are what deserves a closer look.

**Does AhoIIS send any data to secuvera?**
No. Both tools run entirely on your systems. See the [disclaimer](DISCLAIMER.md).

---

## Limits

- Patch status is derived from build numbers and file versions as of the release date shown by each tool. Newer updates may exist.
- Finding no signs of attack does not prove that a server is clean. If in doubt, get incident-response support.
- AhoIIS Remote sees only what is reachable from where you run it. Run it from the internet and from internal networks.

---

## Legal

Use only on systems you own or are authorized to test. Provided as is, without warranty. Developed by secuvera GmbH with AI assistance (Claude by Anthropic) and reviewed and tested by secuvera. Details: [DISCLAIMER.md](DISCLAIMER.md) · License: [Apache 2.0](../LICENSE) · [NOTICE](../NOTICE)
