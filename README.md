<div align="center">

<img src="Assets/wlmm-banner.svg" alt="WLMM — Windows Logs Management &amp; Monitoring: free, MIT-licensed offline Windows event log manager, SIEM, SOC &amp; DFIR monitor for Windows 10, 11 &amp; Server (x64/ARM64) with 159 MITRE ATT&amp;CK rules, 14,012 external rules, 1.1M+ threat IOCs, live GeoIP map, Sysmon 4.90, CISA KEV and 16 languages with RTL" width="100%" />

<h1>WLMM — Windows Logs Management &amp; Monitoring</h1>

<p>
  <strong>WLMM (Windows Logs Management &amp; Monitoring)</strong> is a free, MIT-licensed, offline-first native Windows desktop event log manager, SIEM, SOC, and DFIR monitor for <strong>Windows 10, Windows 11, and Windows Server (2016–2025)</strong> on <strong>x64 and ARM64</strong>. It runs 100% in-process with zero open network ports, 159 built-in MITRE ATT&amp;CK rules, and—with the optional <code>Tracking DB\</code> included in the Complete Release ZIPs—14,012 external detection rules, 1.1M+ threat IOCs, and 9 offline GeoIP databases.
</p>

<p>
  <a href="https://github.com/xpert4cyber/wlmm-windows-logs-monitor/releases"><img src="https://img.shields.io/badge/release-v2.0.0-22D3EE?style=for-the-badge&amp;labelColor=0A1628" alt="Release v2.0.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981?style=for-the-badge&amp;labelColor=0A1628" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20%7C%20Server-3B82F6?style=for-the-badge&amp;labelColor=0A1628" alt="Windows 10, 11 and Server 2016-2025" />
  <img src="https://img.shields.io/badge/arch-x64%20%7C%20ARM64-6366F1?style=for-the-badge&amp;labelColor=0A1628" alt="x64 and ARM64" />
  <img src="https://img.shields.io/badge/.NET-10%20WPF-0EA5E9?style=for-the-badge&amp;labelColor=0A1628" alt=".NET 10 WPF" />
  <img src="https://img.shields.io/badge/languages-16%20%2B%20RTL-A78BFA?style=for-the-badge&amp;labelColor=0A1628" alt="16 languages plus RTL" />
  <img src="https://img.shields.io/badge/open%20ports-0-10B981?style=for-the-badge&amp;labelColor=0A1628" alt="Zero open ports" />
  <img src="https://img.shields.io/badge/tests-282%2F282%20passing-10B981?style=for-the-badge&amp;labelColor=0A1628" alt="282 of 282 automated tests passing" />
</p>

<p>
  <a href="#why-wlmm">Why WLMM</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#core-capabilities">Capabilities</a> ·
  <a href="#threat-intelligence--tracking-db">Threat Intel</a> ·
  <a href="#verified-benchmarks">Benchmarks</a> ·
  <a href="#download--quick-start">Download</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G">Donate</a>
</p>

<img src="Assets/wlmm-divider.svg" alt="" width="100%" />

</div>

## Why WLMM?

Windows ships with Event Viewer, which is slow to filter across hundreds of channels, lacks built-in MITRE ATT&amp;CK detection rules, and offers no threat intelligence, GeoIP mapping, or one-click enterprise logging hardening. Cloud-only SIEM agents solve detection, but require subscriptions, outbound internet access, and sending sensitive telemetry off-host.

**WLMM bridges the gap** as a self-contained, zero-cost, offline desktop console built directly in C#/WPF (`.NET 10`) with administrator elevation (`requireAdministrator`, `PerMonitorV2` DPI, `longPathAware`), live **Dark Glass / Frosted Light Glass** themes, and zero external browser, runtime script, or local TCP server dependencies.

| Capability | Windows Event Viewer | Cloud-Only SIEM Agent | WLMM v2.0.0 |
| --- | :---: | :---: | :---: |
| Offline-first, zero cloud upload | Yes | No | **Yes** |
| Zero open TCP / localhost ports | Yes | Varies | **Yes (0 ports)** |
| Built-in MITRE ATT&amp;CK rules | None | Paid / Cloud | **159 built-in** |
| External Sigma / Hayabusa / Elastic / Splunk / Sentinel corpus | None | Add-on / Manual | **14,012 rules*** |
| Offline Threat IOCs &amp; GeoIP world map | None | Cloud lookup | **1.1M+ IOCs · 9 MMDBs*** |
| 1-click Maximum Logging + Rollback Snapshots | Manual CLI | Separate tool | **Yes (v5.0 Engine)** |
| Native x64 &amp; ARM64 self-contained desktop UI | Built-in | Web / Agent | **Yes (no .NET install)** |
| License &amp; cost | OS-bundled | Subscription | **Free · MIT** |

<sub>*Loaded from the optional offline <code>Tracking DB\</code> folder included in the Complete Release ZIPs. WLMM runs cleanly in Lite Mode without <code>Tracking DB\</code>.</sub>

<p align="center">
  <img src="Assets/wlmm-divider.svg" alt="" width="100%" />
</p>

## Architecture

<p align="center">
  <img src="Assets/wlmm-architecture.svg" alt="WLMM v2.0.0 five-stage offline in-process architecture: 01 Collect Windows OS Drive logs, 02 Harden with Telemetry Engine v5.0, 03 Detect with 159 MITRE ATT&amp;CK rules, 14,012 external rules and 1.1M+ IOCs, 04 Analyze with Welford anomaly scoring, 9 GeoIP MMDBs and CISA KEV, 05 Respond with live alerts, 6-framework compliance matrix and Case Bundles" width="100%" />
</p>

- **Zero loose runtime files:** No `.ps1`, `.bat`, `.xml`, or `.wav` helper files — audio chimes, icons, and telemetry logic run in-process.
- **No attack surface listeners:** Zero HTTP servers, WebSockets, or open localhost ports.
- **Adaptive Load Governor:** Automatically switches between `ECO`, `BALANCED`, and `PROTECT` modes after scans so continuous monitoring stays responsive without lagging or hanging the host.
- **Tamper-evident auditing:** Operations append to a SHA-256 hash-chained `wlmm-audit.jsonl` ledger with pre-change rollback snapshots.

<p align="center">
  <img src="Assets/wlmm-divider.svg" alt="" width="100%" />
</p>

## Core Capabilities

| Module | What It Delivers |
| --- | --- |
| **Live Dashboard** | Single-ring glassy Start/Stop monitoring orb, live EPS telemetry chart, severity donut, unified event stream, animated alert bell, Windows OS drive footprint, and compact Intelligence Strip. |
| **Configure &amp; Telemetry Engine v5.0** | Auto-detects and deep-scans **only the Windows OS drive** (skipping secondary, removable, network drives, and reparse points); per-log toggles; async archive-before-clean (`.evtx`/`.gz` + SHA-256 + free-space guard); **120 targeted DFIR/Server channels** + safe OS discovery; **50 (+2 optional) GUID `auditpol` subcategories**; Event `4688` CmdLine; NTLM `8004`; DC LDAP `2889`; ACL-hardened PS transcripts; SMB1 audit; Defender + **all 19 official ASR rules**; 32 MB Firewall logging; opt-in `WinVerifyTrust`-verified **Sysmon Schema 4.90 XML**; full rollback snapshots. |
| **Live Events Explorer &amp; 3rd-Party Artifacts** | Uncapped virtualized filtering, double-click XML/JSON/OSSEM/LOLBAS/Atomic inspector, custom watch paths, and SHA-256-verified exports: **JSON**, formula-safe **CSV (CWE-1236)**, **NDJSON/SIEM**, and **HTML SOC report**. |
| **Network Logs &amp; Live Global GeoIP Map*** | Interactive `Natural Earth 1:110m` vector world map (`177` polygons) with Full-Screen mode, HD `16`/`64` country flags, animated route arcs, live socket enrichment, and **9 binary GeoIP/ASN/Proxy/VPN/Tor MMDBs** (`MaxMind GeoLite2`, `DB-IP`, `IPinfo Lite`, `IP2Location DB11/ASN/PX10`). |
| **Threat &amp; Anomaly Detection** | **159 built-in MITRE ATT&amp;CK rules** (`WLMM-001`–`WLMM-159`) with tactic/severity/search filters, bulk Arm/Disarm, real-time **IoC Watchlist**, custom **Sigma-YAML** evaluation, and automatic **CISA KEV** alert enrichment (upgrading actively exploited ransomware CVEs to Critical). |
| **Intelligence Hub** | Local `O(1)` analytics engine featuring Welford Z-score anomaly baselining, safe PowerShell Base64 UTF-16LE decoding + Shannon entropy scoring, 15-minute MITRE kill-chain correlation, noise clustering, and a composite `0–100` risk score. |
| **DFIR &amp; Hunt** | Persistence hunter, live Processes (SHA-256/SHA-1 + `WinVerifyTrust` + `signature-base`/`LOLDrivers`/`LOLBAS`) &amp; sockets, OS artifacts (`Prefetch`, `Amcache`, `SRUM`, `Minidump`, `Hosts`), offline `.evtx` + Sigma/IoC hunter, **Rule Corpus &amp; Samples** browser (`278` `.evtx` attack samples), 6-framework Compliance Matrix, and SHA-256 File Integrity Monitoring (FIM). |
| **Forensics, Audit &amp; Exports** | Compliance posture scoring, rollback snapshot manager, hash-chained `wlmm-audit.jsonl`, **1-Click Forensic Case Bundle (`.zip`)**, parallel storage analyzer, lossless `.gz` compressor, sound/theme/language settings, and tuning controls. |

## Threat Intelligence &amp; Tracking DB

When the optional `Tracking DB\` folder sits next to `WLMM.exe` (or inside `%ProgramData%\WLMM\Tracking DB`), WLMM loads a **Brotli-compressed, SHA-256-verified offline intelligence bundle** (`wlmm-compiled\*.br`) plus lossless ZIP rule archives:

| Intelligence Category | Included Open-Source Data | Scale |
| --- | --- | ---: |
| **Built-in Detection Engine** | Native MITRE ATT&amp;CK rules (`WLMM-001`–`WLMM-159`) | **159** rules |
| **External Rule Corpus** | `SigmaHQ`, `Hayabusa`, `Elastic`, `Splunk`, `Azure Sentinel` (streamed straight from ZIPs) | **14,012** rules |
| **Offline Attack Samples** | `EVTX-ATTACK-SAMPLES` real-world `.evtx` captures | **278** files |
| **Unified Threat IOC Feeds** | `Spamhaus DROP v4/v6 & ASN-DROP`, `IPsum`, `Tor`, `C2IntelFeeds (30d)`, `FireHOL L1`, `Hagezi TIF`, `Maltrail`, `Abuse.ch Feodo C2`, `URLhaus` mirror, `SSLBL JA3`, `CINS Army`, `ET Compromised`, `DShield`, `GreenSnow`, `Blocklist.de`, `OpenPhish` | **1,109,536** IOCs |
| **GeoIP, ASN &amp; Anonymizer** | `MaxMind GeoLite2`, `DB-IP`, `IPinfo Lite`, `IP2Location` + `Natural Earth 1:110m` | **9** MMDBs / **177** shapes |
| **Vulnerability &amp; Abuse Intel** | `CISA KEV` CVEs (**1,870**), `LOLDrivers` (**2,025** hashes), `LOLBAS` (**259**), `LOLRMM` (**263** tools / **670** processes), `HijackLibs` (**623** DLLs), `MITRE ATT&amp;CK` (**706** techniques), `Atomic Red Team` (**353**), `signature-base` (**2,163** hashes), `ThreatHunting-Keywords` (**4,000** SIMD-matched via `.NET 10 SearchValues<string>`) | **12,000+** entries |

## Global Languages &amp; Non-English Windows Safety

- **Auto-Detect + 16 Built-in Languages** (instant zero-restart switching from the top-bar globe selector or **Settings &amp; Health**, `75/75` exact resource key parity across every shell/navigation/KPI/settings pack):
  English · हिन्दी · Español · Français · Deutsch · Português · العربية (**RTL**) · 简体中文 · 繁體中文 · 日本語 · 한국어 · Русский · Bahasa Indonesia · Türkçe · Italiano · Nederlands — plus automatic **RTL layout mirroring** for `ar`, `he`, `ur`, `fa`, `ps`, `sd`, `yi`, and `ku` via `TextInfo.IsRightToLeft`.
- **Locale-Independent OS APIs:** `auditpol` checks call **Win32 `AuditQuerySystemPolicy` (`advapi32.dll`)** by canonical GUID; PowerShell transcript ACLs use `WellKnownSidType` SIDs; Firewall logging reads Registry policy directly; service health checks numeric `STATE : 4` (`SERVICE_RUNNING`).
- **Forensic Integrity:** Event IDs, IPs, file paths, hashes, tables, and SIEM exports (`ISO-8601 UTC` / `InvariantCulture`) remain strictly **LTR** regardless of UI language.

<p align="center">
  <img src="Assets/wlmm-divider.svg" alt="" width="100%" />
</p>

## Verified Benchmarks

<p align="center">
  <img src="Assets/wlmm-benchmarks.svg" alt="WLMM v2.0.0 verified benchmarks: Tracking DB reduced 83.2% from 16.065 GiB to 2.694 GiB, Corpus.LoadAll sped up 130x from 14,049 ms to 108 ms, AnalyzeTrackingDbStorage sped up ~5,000x from ~90,000 ms to 18 ms, TrackingDb.LoadAll improved 929 ms to 544 ms, and 282 of 282 automated verification checks passed with 0 warnings and 0 errors" width="100%" />
</p>

| Metric | Before | After | Gain |
| --- | ---: | ---: | ---: |
| `Tracking DB\` footprint | `16.065 GiB` (`531,323` files) | **`2.694 GiB` (`846` files)** | **83.2% smaller** |
| `Corpus.LoadAll()` startup | `14,049 ms` | **`108 ms`** | **130× faster** |
| `AnalyzeTrackingDbStorage()` | `~90,000 ms` | **`18 ms`** | **~5,000× faster** |
| `TrackingDb.LoadAll()` | `929 ms` | **`544 ms`** | **1.7× faster** |
| Automated verification suites | — | **`282 / 282` passed** | **0 failures** |

<p align="center">
  <img src="Assets/wlmm-divider.svg" alt="" width="100%" />
</p>

## Download &amp; Quick Start

### Pre-Built Complete Releases (No .NET Install Required)

Download from [GitHub Releases](https://github.com/xpert4cyber/wlmm-windows-logs-monitor/releases), extract the ZIP to a local folder, and run `WLMM.exe` (UAC prompts automatically).

| Package | Architecture | Size | SHA-256 Checksum |
| --- | :---: | ---: | --- |
| `WLMM-v2.0.0-win-x64-Complete.zip` | **x64** (Intel / AMD) | `689.59 MB` | `35005f3e94a4b415caa0834cc39eebc6757a156504c8deb442f98367261695f4` |
| `WLMM-v2.0.0-win-arm64-Complete.zip` | **ARM64** (Windows on ARM) | `684.80 MB` | `af62d9f03fbbbc8835ca4c880d2e1802611f5a57ffedb354663b7ee4b473a6aa` |

Verify your download integrity in PowerShell before launching:

```powershell
Get-FileHash .\WLMM-v2.0.0-win-x64-Complete.zip -Algorithm SHA256
```

> **Windows SmartScreen Notice:** Release binaries are currently unsigned (no paid OV/EV Authenticode certificate attached yet). Windows SmartScreen may display *"More info → Run anyway"* on first launch. Verify the SHA-256 checksum above, or build directly from source.

### Build From Source

Requirements: Windows 10/11 or Server 2016–2025 + **.NET 10 SDK**.

```powershell
# Framework-dependent build + self-test
dotnet build WLMM.csproj -c Release
dotnet bin\Release\net10.0-windows\WLMM.dll --self-test

# Self-contained publish (x64 & ARM64)
dotnet publish WLMM.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=false -o publish\WLMM-win-x64
dotnet publish WLMM.csproj -c Release -r win-arm64 --self-contained true -p:PublishSingleFile=false -o publish\WLMM-win-arm64
```

Place an optional `Tracking DB\` folder beside `WLMM.exe` (or at `%ProgramData%\WLMM\Tracking DB`) for full offline GeoIP maps, threat IOCs, and external rule corpora.

### Code Signing (Maintainers / Enterprise Distribution)

Sign `WLMM.exe` and `WLMM.dll` with a trusted OV/EV Code Signing Certificate (Azure Trusted Signing, DigiCert, Sectigo, or SSL.com) using SHA-256 + RFC 3161 timestamping:

```powershell
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /sha1 <CERT_THUMBPRINT> WLMM.exe WLMM.dll
signtool verify /pa /v WLMM.exe
```

<sub>Never commit <code>.pfx</code> certificates or signing passwords to Git. A self-signed certificate will not suppress SmartScreen warnings for external users.</sub>

### Transparency &amp; Current Limitations

- **Authenticode signing:** Not yet signed with a public CA certificate.
- **Hardware coverage:** `x64` was tested end-to-end on Windows 10/11 workstations (`282/282` automated checks passing); `ARM64` is cross-compiled and structurally verified (`PE_MACHINE=0xAA64`, intact manifest/SHA-256) and awaits physical ARM64 runtime testing. Windows Server features use Server-safe OS APIs and await testing on a live Domain Controller.
- **Localization scope:** All `16` languages translate `75/75` shell, navigation, top bar, orb, KPI, settings, and window-control keys (with RTL mirroring); inner technical forensic tables remain in English for precision.

<p align="center">
  <img src="Assets/wlmm-divider.svg" alt="" width="100%" />
</p>

## FAQ

### What is WLMM and how is it different from Windows Event Viewer?
WLMM (Windows Logs Management &amp; Monitoring) is a free, open-source native Windows desktop app that replaces manual Event Viewer triage with deep OS-drive scanning, 159 built-in MITRE ATT&amp;CK rules, 14,012 external Sigma/Hayabusa/Elastic/Splunk/Sentinel rules, 1.1M+ offline threat IOCs, live GeoIP mapping, Welford anomaly scoring, compliance posture checks, and one-click forensic exports.

### Does WLMM require internet access or open any network ports?
No. WLMM runs 100% locally and in-process with **zero open TCP/localhost ports** and zero telemetry phone-home. Optional internet access is only used if you explicitly trigger the opt-in Microsoft-signed Sysmon auto-download (TLS 1.2+/1.3 + `WinVerifyTrust` + SHA-256 + 20 MB streaming cap).

### Which Windows versions and CPU architectures are supported?
WLMM supports **Windows 10, Windows 11, and Windows Server 2016, 2019, 2022, and 2025** on both **x64** and **ARM64** using self-contained builds that do not require pre-installing the `.NET` runtime.

### Where do the 14,012 external rules and 1.1M+ threat IOCs come from?
They are compiled offline from open-source security repositories (`SigmaHQ`, `Hayabusa`, `Elastic`, `Splunk`, `Azure Sentinel`, `Spamhaus`, `Abuse.ch`, `FireHOL`, `Hagezi`, `C2IntelFeeds`, `CISA KEV`, `LOLBAS`, `LOLDrivers`, `LOLRMM`, `HijackLibs`, and others) inside the optional `Tracking DB\` folder included in the Complete Release ZIPs.

### Does WLMM scan all attached drives?
No. By design, WLMM auto-detects **only the Windows OS drive** (e.g., `C:\` or whichever volume hosts Windows), skips secondary, removable, and network drives as well as reparse-point junctions/symlinks, and performs an unlimited-depth parallel scan of OS logs and artifacts on that volume.

### Can WLMM safely roll back Maximum Logging changes?
Yes. Before enabling Maximum Enterprise Telemetry (channels, `auditpol` GUID subcategories, Event `4688`, PS transcripts, Defender ASR rules, Firewall logging, and optional Sysmon), WLMM captures a rollback snapshot so you can verify status and cleanly revert changes.

### Why does Windows SmartScreen warn when launching `WLMM.exe`?
Public release binaries are currently unsigned because they do not yet carry a paid OV/EV Authenticode certificate. Always verify the SHA-256 hash listed above (or compile from source) before choosing *"More info → Run anyway"*.

### Is WLMM free for personal and commercial use?
Yes. WLMM is released as free, open-source software under the **[MIT License](LICENSE)**, permitting personal, educational, SOC/DFIR, and commercial use.

<p align="center">
  <img src="Assets/wlmm-divider.svg" alt="" width="100%" />
</p>

## Open Source, Security &amp; Support

Released under the **[MIT License](LICENSE)**. Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security vulnerabilities responsibly via [SECURITY.md](SECURITY.md).

<p align="center">
  <a href="https://github.com/xpert4cyber">
    <img src="Assets/wlmm-developer.svg" alt="Developed by xpert4cyber — Free &amp; Open Source, MIT License, Community Supported" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://github.com/xpert4cyber"><img src="https://img.shields.io/badge/GitHub-xpert4cyber-181717?style=for-the-badge&amp;logo=github" alt="Follow xpert4cyber on GitHub" /></a>
  &nbsp;&nbsp;
  <a href="https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G"><img src="https://img.shields.io/badge/Support%20%26%20Updates-Donate%20via%20PayPal-0070BA?style=for-the-badge&amp;logo=paypal&amp;logoColor=white" alt="Donate via PayPal to support WLMM" /></a>
</p>
