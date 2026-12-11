# secuvera security-tools

**Free tools by [secuvera](https://www.secuvera.de) for admins who have to react fast when a vulnerability hits.**

We are a German cybersecurity company (penetration testing, security consulting, incident support). When a critical vulnerability is exploited in the wild, we build the tools we need ourselves: to check our own and our customers' systems, to find traces of attacks and to fix things in the right order. The tools that are useful to everyone end up here.

Every tool in this repository is designed to be:

- **non-invasive**: no exploits, no logins, no bypass attempts
- **guided**: made for admins who do not work with a product every day
- **transparent**: every check is documented and readable in the source
- **self-contained**: no third-party dependencies, nothing is downloaded or installed
- **verifiable**: PowerShell scripts are Authenticode-signed by secuvera GmbH, and every release comes with SHA256 checksums

---

## Tools

| Tool | What it does | Runs on |
|---|---|---|
| <img src="ahoiis/docs/ahoiis-logo.svg" alt="AhoIIS" width="220"><br>**[AhoIIS](ahoiis/)** | Checks IIS, ASP.NET and Exchange servers for NemesIIS ([CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)), iis2bleed ([CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)) and the IIS path bypass ([CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)). **AhoIIS Remote** looks at the attack surface from outside. **AhoIIS Local** checks patch status and signs of attack, guides you through the updates and reviews the hardening. | Remote: Python 3.8+ on Linux / macOS / Windows<br>Local: Windows PowerShell 5.1 on the server |

---

## Quick start: AhoIIS

```bash
# From outside (any machine with Python 3.8+)
python3 ahoiis/ahoiis_remote.py mail.example.com
```

```powershell
# On the IIS / Exchange server (PowerShell as Administrator)
powershell.exe -ExecutionPolicy Bypass -File .\Start-AhoIISLocal.ps1
```

All details are in the [AhoIIS documentation](ahoiis/README.md).

---

## Verify what you run

Each tool folder contains a `SHA256SUMS` file. PowerShell scripts carry an Authenticode signature of **secuvera GmbH**. How to check both: [AhoIIS → Verify your download](ahoiis/README.md#verify-your-download).

## Important

- **Use only on systems you own or are authorized to test.** See the [disclaimer](ahoiis/DISCLAIMER.md).
- The tools are provided **as is, without warranty**. Results are indications, not a guarantee of security.
- Parts of the code and documentation were created with AI assistance (Claude by Anthropic). secuvera reviewed and tested everything and is responsible for the published content.

## Found a bug or a security issue in a tool?

- **Bugs and ideas:** open a GitHub issue.
- **Security issues in the tools themselves:** please do not open a public issue. See [SECURITY.md](SECURITY.md).

## Need help with an incident?

If you think one of your servers has been compromised, contact us via [www.secuvera.de](https://www.secuvera.de).

## License

[Apache License 2.0](LICENSE). Copyright 2026 secuvera GmbH. See [NOTICE](NOTICE).
