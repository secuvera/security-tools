# Releasing (maintainers)

Checklist for publishing a new version of AhoIIS.

1. **Update the version and dates in both tools. They must match.**
   - `ahoiis/ahoiis_remote.py`: `VERSION`, `RELEASED`, `DATA_AS_OF` and, if needed, the `EXCHANGE_BUILDS` / `WINDOWS` tables
   - `ahoiis/Start-AhoIISLocal.ps1`: `$ScriptVersion`, `$Released`, `$DataAsOf` and, if needed, the `$Fix105519` / `$Fix145705` / `$ExchangeBuilds` tables
   - `ahoiis/README.md`: the version line at the top
2. **Test.**
   - AhoIIS Local on a patched and an unpatched test system
   - AhoIIS Remote against both systems
3. **Sign and write the checksums** on a Windows machine with the code-signing certificate:
   ```powershell
   .\release\New-AhoIISRelease.ps1 -Thumbprint <thumbprint>
   ```
   Do not change `Start-AhoIISLocal.ps1` afterwards. Every change breaks the signature, so the script would have to run again.
4. **Commit, tag and push.**
   ```bash
   git add -A && git commit -m "AhoIIS <version>"
   git tag -a ahoiis-v<version> -m "AhoIIS <version>"
   git push --follow-tags
   ```
5. **Optional:** create a GitHub release for the tag and attach `ahoiis_remote.py`, `Start-AhoIISLocal.ps1` and `SHA256SUMS`.

`.gitattributes` prevents Git from changing line endings. Do not remove it.
