# Disclaimer – AhoIIS (AhoIIS Remote, AhoIIS Local)

AhoIIS is published by **secuvera GmbH** (https://www.secuvera.de) to help administrators check their IIS / ASP.NET / Exchange servers for the vulnerabilities CVE-2026-142748 (NemesIIS), CVE-2026-145705 (iis2bleed) and CVE-2026-105519 (IIS path bypass).

## Authorized use only

Use AhoIIS Remote only against systems you own or are explicitly authorized to test. Depending on the laws that apply to you, testing systems without authorization may be illegal. AhoIIS Remote starts only after you actively confirm that you are authorized.

AhoIIS Remote is designed to be non-invasive. It sends only ordinary HTTP requests and TLS handshakes. It sends no exploits, makes no login attempts and tries no bypasses. Even so, any network test can trigger alerts, logging or rate limiting on the target or on systems in between.

## Changes made by AhoIIS Local

AhoIIS Local only reads, except where you explicitly choose and confirm an action. Those actions are installing Windows / .NET updates and rebooting the server. You are responsible for deciding whether and when to run them. Make sure you have a current backup and a maintenance window, and test in a non-production environment first wherever possible.

## No warranty, limitation of liability

AhoIIS is provided "as is", without warranty of any kind, express or implied. That includes any warranty of correctness, completeness or fitness for a particular purpose. Results are indications, not a guarantee of security. A clean result does not prove that a system is patched or uncompromised. Patch levels are determined from build numbers and file versions as of the release date stated in each tool, and newer updates may exist.

To the extent permitted by law, secuvera GmbH accepts no liability for damage or consequences arising from the use of AhoIIS. This does not limit liability where it cannot be excluded by law. Examples are intent, gross negligence, injury to life, body or health, and mandatory product liability.

## Data

AhoIIS runs entirely on your systems. It sends no data to secuvera GmbH or to third parties. AhoIIS Remote contacts only the targets you specify. AhoIIS Local may contact Windows Update / WSUS if you choose to install updates. Reports (HTML, JSON, CSV) can contain sensitive details such as host names, IP addresses, log excerpts and configuration findings, so handle them accordingly.

## Use of AI in development (transparency notice)

Parts of AhoIIS, both code and documentation, were created with the assistance of generative AI (Claude by Anthropic). secuvera GmbH reviewed and tested all content and published it under its own editorial responsibility.

AhoIIS itself does not contain or use any AI system. It does not interact with you through AI and does not generate AI content.

## Trademarks

Microsoft, Windows, Windows Server, Exchange, IIS and .NET are trademarks of the Microsoft group of companies. AhoIIS is an independent tool and is not affiliated with, endorsed by or supported by Microsoft.

## License

Apache License 2.0 - see [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
