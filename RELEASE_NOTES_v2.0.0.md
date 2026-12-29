# WLMM EventPrism v2.0.0 — Global Release

**WLMM EventPrism (Windows Logs Management & Monitoring) v2.0.0** is a free, MIT-licensed, offline-first native Windows desktop event log manager, SIEM, SOC, and DFIR monitor for **Windows 10, Windows 11, and Windows Server (2016–2025)** on **x64 and ARM64**.

Runs **100% in-process** with zero external browser, zero loose runtime scripts, zero telemetry phone-home, and **zero open TCP/localhost ports**.

*Official website & searchable Knowledge Base:* **[wlmm.org](https://wlmm.org)** *(unrelated to Microsoft Windows Live Movie Maker or event-management apps named EventPrism).*

## Downloads (Self-Contained — No .NET Install Required)

Both Complete Release packages bundle the optimized offline **`Tracking DB`** (`2.694 GiB` compressed cleanly inside the `685–690 MB` ZIPs):

| File | Architecture | Size | SHA-256 Checksum |
| --- | :---: | ---: | --- |
| `WLMM-v2.0.0-win-x64-Complete.zip` | **x64** (Intel / AMD) | `689.59 MB` | `35005f3e94a4b415caa0834cc39eebc6757a156504c8deb442f98367261695f4` |
| `WLMM-v2.0.0-win-arm64-Complete.zip` | **ARM64** (Windows on ARM) | `684.80 MB` | `af62d9f03fbbbc8835ca4c880d2e1802611f5a57ffedb354663b7ee4b473a6aa` |

Verify before extracting and running:

```powershell
Get-FileHash .\WLMM-v2.0.0-win-x64-Complete.zip -Algorithm SHA256
```

**Windows SmartScreen Notice:** These binaries are currently **unsigned** (no OV/EV Authenticode certificate attached yet). Windows SmartScreen may show *"More info → Run anyway"* on first launch. Verify the SHA-256 checksum above (or `SHA256SUMS.txt`), or build directly from source.

## Highlights in v2.0.0

- **OS-Drive-Only Deep Scanner:** Auto-detects where Windows is installed (e.g., `C:` or `D:`), skips secondary, removable, and network drives plus reparse points, supports permanent Admin deletion, and scans OS logs/artifacts with unlimited parallel depth.
- **Enterprise Telemetry Engine v5.0:** 120 targeted DFIR/Server channels + safe OS discovery, **50 (+2 optional) GUID `auditpol` subcategories** (locale-independent Win32 `AuditQuerySystemPolicy`), Event `4688` CmdLine, NTLM `8004`, DC LDAP `2889`, ACL-hardened PS transcripts, Defender + **19 ASR rules**, `32 MB` Firewall logging, opt-in `WinVerifyTrust`-verified Sysmon Schema 4.90 XML (`20 MB` byte-counting streaming cap), auto-detect existing logging state + verified turn-off, and full rollback snapshots.
- **6-Framework Compliance Matrix:** Maps live auditing posture across **CIS Windows Benchmark v3.0 (L1/L2)**, **NIST SP 800-53 Rev 5 (AU/SI)**, **PCI-DSS v4.0 (Req 10)**, **HIPAA §164.312(b)**, **ISO/IEC 27001:2022 (Annex A.8)**, and **SOC 2 Trust Criteria (CC6/CC7)**.
- **Threat Detection & Intelligence Corpus:** **159 built-in MITRE ATT&CK rules** (`WLMM-001`–`WLMM-159`), **14,012 external rules** (`SigmaHQ`, `Hayabusa`, `Elastic`, `Splunk`, `Azure Sentinel`), **278 `EVTX-ATTACK-SAMPLES` `.evtx` files**, **1,109,536 unified offline threat IOCs**, **1,870 CISA KEV CVEs**, `LOLBAS`, `LOLDrivers`, `LOLRMM`, `HijackLibs`, `signature-base`, and SIMD-accelerated `ThreatHunting-Keywords`.
- **Network Logs & Live Global GeoIP Map:** `Natural Earth 1:110m` vector world map (`177` polygons), **Full-Screen view toggle**, **249 HD `16`/`64` ISO 3166-1 country & territory flags**, animated route arcs, and **9 offline GeoIP/ASN/Proxy/VPN/Tor MMDBs**.
- **Adaptive Load Governor & Safe Exports:** `ECO` / `BALANCED` / `PROTECT` hysteresis gears, streaming SHA-256 `HashingWriteStream` backups (`manifest.jsonl`), hash-chained `wlmm-audit.jsonl`, **CWE-1236** formula-safe exports, and **1-Click Forensic Case Bundle ZIPs**.
- **Global Localization & Themes:** Auto-detect + **16 built-in languages** (`75/75` exact shell/nav/KPI/settings keys), automatic **RTL layout mirroring** (`ar`, `he`, `ur`, `fa`, `ps`, `sd`, `yi`, `ku`), live **Dark Glass / Frosted Light Glass** themes, animated alert bell, and procedural chimes.
- **Performance & Compression:** `Tracking DB` reduced from `16.065 GiB` (`531,323` files) to **`2.694 GiB` (`846` files)** — **83.2% smaller**, `Corpus.LoadAll()` **130× faster** (`108 ms`), and `AnalyzeTrackingDbStorage()` **~5,000× faster** (`18 ms`).
- **Verification:** `282 / 282` automated tests passed; `0` build warnings / `0` errors; GitHub Actions Windows CI passing.

## Transparency Notes

- `x64` was tested end-to-end on Windows 10/11 workstations (`282/282` checks passing).
- `ARM64` is cross-compiled and structurally verified (`PE_MACHINE=0xAA64`, intact manifest & SHA-256), awaiting physical ARM64 hardware testing.
- Windows Server features use Server-safe OS APIs, awaiting validation on a live Domain Controller.
- Shell/navigation/KPI/settings UI supports all 16 languages + RTL; inner technical forensic tables remain English for precision.

## Support & Links

- **Official Website:** [wlmm.org](https://wlmm.org) · **Knowledge Base (`5,269` records / `638` Event IDs):** [wlmm.org/knowledge-base.html](https://wlmm.org/knowledge-base.html) · **8 DFIR Guides:** [wlmm.org/guides.html](https://wlmm.org/guides.html)
- **Developer:** [Xpert4Cyber on GitHub](https://github.com/xpert4cyber) · `xpert4cyber@gmail.com`
- **Support ongoing development:** [Donate via PayPal](https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G)
- **License:** [MIT License](https://github.com/xpert4cyber/wlmm-windows-logs-monitor/blob/main/LICENSE)
