<div align="center">

<a href="https://wlmm.org"><img src="Assets/wlmm-banner.svg" alt="WLMM EventPrism — Windows Logs Management &amp; Monitoring: free, MIT-licensed offline Windows event log manager, SIEM, SOC &amp; DFIR monitor (wlmm.org) for Windows 10, 11 &amp; Server (x64/ARM64) with 159 built-in MITRE ATT&amp;CK rules, 14,012 external Sigma, Hayabusa, Elastic, Splunk &amp; Sentinel rules, 1.1M+ threat IOCs, 638 Windows Event IDs, 5,269 KB records, 278 EVTX attack samples, live GeoIP map with 249 flags, Sysmon 4.90, CISA KEV, 6-framework compliance, 16 languages with RTL and zero open ports" width="100%" /></a>

<h1>WLMM EventPrism — Windows Logs Management &amp; Monitoring</h1>

<p>
  <strong>WLMM EventPrism</strong> (<em>Windows Logs Management &amp; Monitoring</em>) is a free, MIT-licensed, offline-first native Windows desktop event log manager, SIEM, SOC, and DFIR monitor for <strong>Windows 10, Windows 11, and Windows Server (2016–2025)</strong> on <strong>x64 and ARM64</strong>. It runs 100% in-process with <strong>zero open network ports</strong>, <strong>159 built-in MITRE ATT&amp;CK rules</strong>, and—with the bundled offline <code>Tracking DB</code> inside Complete Release ZIPs—<strong>14,012 external detection rules</strong>, <strong>1.1M+ threat IOCs</strong>, <strong>278 EVTX attack samples</strong>, and <strong>9 offline GeoIP databases</strong>.
</p>

<p>
  <sub><em>Disambiguation: WLMM EventPrism (<a href="https://wlmm.org">wlmm.org</a>) is an independent cybersecurity tool developed by <a href="https://github.com/xpert4cyber">Xpert4Cyber</a>—unrelated to Microsoft Windows Live Movie Maker and unrelated to event-management companies or mobile apps named EventPrism.</em></sub>
</p>

<p>
  <a href="https://wlmm.org"><img src="https://img.shields.io/badge/website-wlmm.org-078399?style=for-the-badge&amp;labelColor=0A1628" alt="Official website wlmm.org" /></a>
  <a href="https://github.com/xpert4cyber/wlmm-windows-logs-monitor/releases"><img src="https://img.shields.io/badge/release-v2.0.0-22D3EE?style=for-the-badge&amp;labelColor=0A1628" alt="Release v2.0.0" /></a>
  <a href="https://wlmm.org/knowledge-base.html"><img src="https://img.shields.io/badge/knowledge%20base-5%2C269%20records-30D0B0?style=for-the-badge&amp;labelColor=0A1628" alt="5,269 searchable records on wlmm.org" /></a>
  <a href="https://wlmm.org/knowledge-base.html?tab=eids"><img src="https://img.shields.io/badge/windows%20event%20ids-638-20D0E0?style=for-the-badge&amp;labelColor=0A1628" alt="638 Windows Event IDs reference" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981?style=for-the-badge&amp;labelColor=0A1628" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20%7C%20Server-3B82F6?style=for-the-badge&amp;labelColor=0A1628" alt="Windows 10, 11 and Server 2016-2025" />
  <img src="https://img.shields.io/badge/arch-x64%20%7C%20ARM64-6366F1?style=for-the-badge&amp;labelColor=0A1628" alt="x64 and ARM64" />
  <img src="https://img.shields.io/badge/.NET-10%20WPF-0EA5E9?style=for-the-badge&amp;labelColor=0A1628" alt=".NET 10 WPF" />
  <img src="https://img.shields.io/badge/languages-16%20%2B%20RTL-A78BFA?style=for-the-badge&amp;labelColor=0A1628" alt="16 languages plus RTL" />
  <img src="https://img.shields.io/badge/open%20ports-0-10B981?style=for-the-badge&amp;labelColor=0A1628" alt="Zero open ports" />
  <img src="https://img.shields.io/badge/tests-282%2F282%20passing-10B981?style=for-the-badge&amp;labelColor=0A1628" alt="282 of 282 automated tests passing" />
</p>

<p>
  <a href="https://wlmm.org">Website</a> ·
  <a href="#why-wlmm-eventprism">Why WLMM</a> ·
  <a href="#wlmm-vs-global-alternatives">Compare</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#all-12-modules--capabilities">12 Modules</a> ·
  <a href="#threat-intelligence--tracking-db">Tracking DB</a> ·
  <a href="#companion-knowledge-base--dfir-guides">Knowledge Base</a> ·
  <a href="#verified-benchmarks">Benchmarks</a> ·
  <a href="#download--quick-start">Download</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G">Donate</a>
</p>

</div>

## Why WLMM EventPrism?

Windows ships with Event Viewer, which is slow to filter across hundreds of channels, has no MITRE ATT&CK detection engine, and lacks offline GeoIP mapping, IOC matching, or one-click logging hardening. Enterprise SIEM platforms solve detection, but require Linux servers, agents, open listener ports, and ongoing maintenance. CLI DFIR hunters like Hayabusa and Chainsaw excel at static `.evtx` folders, but do not provide a live GUI, telemetry hardening with rollback, or interactive GeoIP tracking.

**WLMM EventPrism fills that exact gap** as a single self-contained, zero-cost, offline desktop console built directly in C#/WPF (`.NET 10`) with Administrator elevation (`requireAdministrator`, `PerMonitorV2` DPI, `longPathAware`), live **Dark Glass / Frosted Light Glass** themes, and zero external browser, helper scripts, or local TCP listeners.

## WLMM vs Global Alternatives

| Dimension | **WLMM v2.0.0** | Event Viewer | Hayabusa | Chainsaw | EventHawk | Velociraptor | Wazuh |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Primary role** | Live SIEM, SOC & DFIR GUI | Basic viewer | CLI EVTX hunter | CLI EVTX hunter | Desktop EVTX GUI | Fleet DFIR / VQL | Server SIEM / XDR |
| **Setup footprint** | **Extract & run** | OS built-in | CLI binary | CLI binary | Standalone app | Server + agents | Dedicated stack |
| **Interface** | **Native WPF (.NET 10)** | Legacy MMC | CLI / CSV / HTML | CLI / JSON / CSV | Desktop GUI | Web UI | Web Dashboard |
| **Open network ports** | **0 ports** | 0 ports | 0 ports | 0 ports | 0 ports | Server port(s) | Multiple ports |
| **1-click hardening + rollback** | **Telemetry v5.0** | No | No | No | No | VQL artifacts | Policy / manual |
| **Offline GeoIP & flags** | **9 MMDBs · 249 flags*** | No | No | No | No | Custom VQL | Plugin |
| **Fleet centralization** | Single-host focus | Single-host | Offline dirs | Offline dirs | Offline dirs | Yes (thousands) | Yes (enterprise) |
| **License** | **MIT** | Windows OS | RPL-1.5 / DRL 1.1† | GPL-3.0 | Apache-2.0 | AGPLv3 | GPLv2 / Apache-2.0 |

*\*Loaded from the optional offline `Tracking DB` folder bundled in Complete Release ZIPs. WLMM also runs cleanly in Lite Mode without `Tracking DB`.*
*†Upstream licenses verified from official GitHub repositories: `Yamato-Security/hayabusa` (`RPL-1.5` tool, `DRL 1.1` rules), `WithSecureLabs/chainsaw` (`GPL-3.0`), `Mihir-Choudhary/EventHawk` (`Apache-2.0`), `Velocidex/velociraptor` (`AGPLv3`), and `wazuh/wazuh` (`GPLv2` core, `Apache-2.0` UI/indexer). Full breakdown: [wlmm.org/compare.html](https://wlmm.org/compare.html).*

## Architecture

<p align="center">
  <img src="Assets/wlmm-architecture.svg" alt="WLMM v2.0.0 five-stage offline in-process architecture: 01 Collect Windows OS Drive logs, 02 Harden with Telemetry Engine v5.0, 03 Detect with 159 MITRE ATT&amp;CK rules, 14,012 external rules and 1.1M+ IOCs, 04 Analyze with Welford anomaly scoring, 9 GeoIP MMDBs and CISA KEV, 05 Respond with live alerts, 6-framework compliance matrix and Forensic Case Bundles. Runs in-process with zero open ports." width="100%" />
</p>

- **Zero loose runtime files:** No `.ps1`, `.bat`, `.xml`, or `.wav` helper files — icons, procedural chimes, and telemetry scripts run in-process.
- **Zero network attack surface:** No HTTP servers, WebSockets, localhost APIs, or telemetry uploads.
- **Adaptive Load Governor:** Smoothly transitions between `ECO`, `BALANCED`, and `PROTECT` gears with hysteresis (skipping slow RPC `FormatDescription` calls when XML exists and widening UI ticks during event storms) so Windows never freezes.
- **Tamper-evident auditing:** Every policy or destructive action logs to a SHA-256 hash-chained `wlmm-audit.jsonl` ledger with pre-change rollback snapshots.

## All 12 Modules & Capabilities

Every module below maps 1:1 to WLMM's **12 sidebar tabs** (**13 documented capability modules** on [wlmm.org/features.html](https://wlmm.org/features.html), with Telemetry Engine v5.0 broken out separately):

| # | Module | What It Delivers |
| :---: | --- | --- |
| 1 | **Live Dashboard** | `196px` glassy Start/Stop monitoring orb, 6 live KPI tiles, auto-refresh EPS sparkline, severity donut, **animated alert bell with procedural chime**, OS-drive footprint, and compact Intelligence Strip. |
| 2 | **Configure & Telemetry v5.0** | **OS-drive-only deep scanner** (skips secondary, removable, network drives & reparse points); per-log toggles, Select/Deselect All, async archive-before-clean (`.evtx`/`.gz` + SHA-256), and permanent Admin log deletion. **Enterprise Telemetry Engine v5.0:** auto-detects existing state + verified turn-off; **120 targeted DFIR/Server channels**, **50 (+2 optional) canonical GUID `auditpol` subcategories**, Event `4688` CmdLine, NTLM `8004`, DC LDAP `2889`, ACL-hardened PS transcripts, **19 Defender ASR rules**, `32 MB` Firewall logging, opt-in `WinVerifyTrust`-verified **Sysmon Schema 4.90** (`20 MB` streaming cap), and rollback snapshots. |
| 3 | **Live Events** | Uncapped virtualized filtering, real-time **Live Tail**, **double-click full-detail inspector** (unwrapped complete paths + XML/JSON/OSSEM/LOLBAS/Atomic), custom watch paths, and multi-format parsing (`EVTX`, `XML`, `JSON`, `NDJSON`, `CSV`, text). |
| 4 | **Network Logs & GeoIP Map*** | Interactive `Natural Earth 1:110m` vector world map (`177` polygons) with **Full-Screen view toggle**, animated arcs, live monitoring sync, **9 offline GeoIP/ASN/Proxy/VPN/Tor MMDBs**, and **all 249 HD `16`/`64`px ISO 3166-1 country & territory flags**. |
| 5 | **Third-Party Artifacts** | OS-drive discovery of browser/app/security logs plus Windows execution artifacts: `Prefetch`, `Amcache`, `SRUM`, `CrashDump/Minidump`, `PowerShell Transcripts`, `RecycleBin`, and `Hosts`. |
| 6 | **Threat Detection** | **159 built-in MITRE ATT&CK rules** (`WLMM-001`–`WLMM-159`) with Open/Investigating/Closed triage, bulk Arm/Disarm, **custom Sigma-YAML** & **IoC Watchlist**, **14,012 external rules***, and automatic **CISA KEV** ransomware escalation. |
| 7 | **Intelligence Hub** | Local `O(1)` analytics engine: **Welford Z-score** anomaly baselining, safe PowerShell Base64 UTF-16LE decoder, **Shannon entropy** scoring, 15-minute MITRE kill-chain correlation, noise clustering, and a `0–100` composite risk score. |
| 8 | **DFIR & Hunt** | Persistence hunter (*Run Keys, Winlogon, IFEO, Services, Startup Folders, AppInit*), live **Processes** (`WinVerifyTrust` + `SHA-256`/`SHA-1` + memory), offline `.evtx` hunting, and **`278` `EVTX-ATTACK-SAMPLES`**. |
| 9 | **Audit & Posture** | Locale-independent Win32 `AuditQuerySystemPolicy` baseline check, **6-framework Compliance Matrix** (**CIS Windows Benchmark v3.0 L1/L2**, **NIST SP 800-53 Rev 5**, **PCI-DSS v4.0 Req 10**, **HIPAA §164.312(b)**, **ISO/IEC 27001:2022 Annex A.8**, **SOC 2 CC6/CC7**), SHA-256 FIM, and hash-chained `wlmm-audit.jsonl`. |
| 10 | **Analytics & Forensics** | Source, Event ID, MITRE tactic, and severity distribution charts alongside the 3-gear **Adaptive Load Governor** (`ECO` / `BALANCED` / `PROTECT`). |
| 11 | **Retention & Exports** | Circular / Archive retention policies, streaming SHA-256 `HashingWriteStream` backups (`manifest.jsonl`), **CWE-1236 formula-safe exports** (`CSV`, `JSON`, `NDJSON`, `HTML`), and **1-Click Forensic Case Bundle (`.zip`)**. |
| 12 | **Settings & Health** | Auto-detect + **16 UI languages** (`75/75` shell/nav/KPI/settings keys), automatic **RTL mirroring** (`8` locales), live **Dark Glass / Frosted Light Glass** themes, sound controls, live CPU/RAM/watcher health, and `18 ms` `Tracking DB` storage diagnostics. |

## Threat Intelligence & Tracking DB

When the optional `Tracking DB` folder sits next to `WLMM.exe` (or inside `%ProgramData%\WLMM\Tracking DB`), WLMM loads a **Brotli-compressed, SHA-256-verified offline bundle** (`wlmm-compiled`) plus lossless ZIP rule archives:

| Intelligence Category | Included Open-Source Data | Scale |
| --- | --- | ---: |
| **Built-in Detection Engine** | Native MITRE ATT&CK rules (`WLMM-001`–`WLMM-159`) | **159** rules |
| **External Rule Corpus** | `SigmaHQ`, `Hayabusa`, `Elastic`, `Splunk`, `Azure Sentinel` (streamed straight from ZIPs) | **14,012** rules |
| **Offline Attack Samples** | `EVTX-ATTACK-SAMPLES` real-world `.evtx` captures | **278** files |
| **Unified Threat IOC Feeds** | `Spamhaus DROP v4/v6 & ASN-DROP`, `IPsum`, `Tor`, `C2IntelFeeds (30d)`, `FireHOL L1`, `Hagezi TIF`, `Maltrail`, `Abuse.ch Feodo C2`, `URLhaus` mirror, `SSLBL JA3`, `CINS Army`, `ET Compromised`, `DShield`, `GreenSnow`, `Blocklist.de`, `OpenPhish` | **1,109,536** IOCs |
| **GeoIP, ASN & Anonymizer** | `MaxMind GeoLite2`, `DB-IP`, `IPinfo Lite`, `IP2Location` + `Natural Earth 1:110m` | **9** MMDBs / **177** shapes |
| **Vulnerability & Abuse Intel** | `CISA KEV` (**1,870** CVEs), `LOLDrivers` (**699** entries / **2,025** hashes), `LOLBAS` (**259**), `LOLRMM` (**263** tools / **670** processes), `HijackLibs` (**623** DLLs), `MITRE ATT&CK` (**706** techniques), `Atomic Red Team` (**353**), `signature-base` (**2,163** hashes), `ThreatHunting-Keywords` (**4,000** SIMD-matched via `.NET 10 SearchValues<string>`) | **12,000+** entries |

## Companion Knowledge Base & DFIR Guides

Explore WLMM's verified defensive intelligence directly in your browser on **[wlmm.org](https://wlmm.org)**:

- **[Security Knowledge Base (`5,269` records)](https://wlmm.org/knowledge-base.html)** — Live client-side search across **`638` Windows Event IDs** (`626` unique IDs, `59` categories, canonical `auditpol` GUIDs, `OSSEM-DD` fields — `0` gaps vs WLMM rules, C# code, and all `14,012` corpus rules!), `159` WLMM rules, `706` MITRE ATT&CK techniques, `1,870` CISA KEV CVEs, `259` LOLBAS, `263` LOLRMM, `623` HijackLibs, `699` LOLDrivers, and `52` threat-intel sources.
- **[8 Technical DFIR Guides](https://wlmm.org/guides.html):**
  [Event ID 4688 Command-Line Auditing](https://wlmm.org/guides/windows-event-id-4688-command-line.html) ·
  [Sysmon 4.90 Deployment & Event IDs](https://wlmm.org/guides/sysmon-windows-deployment-guide.html) ·
  [PowerShell Script Block Logging (4104)](https://wlmm.org/guides/powershell-script-block-logging-4104.html) ·
  [Detecting Kerberoasting (4769)](https://wlmm.org/guides/detecting-kerberoasting-event-4769.html) ·
  [GUID-Based Auditpol Baseline](https://wlmm.org/guides/windows-maximum-logging-auditpol.html) ·
  [Ransomware Early-Warning Signals](https://wlmm.org/guides/ransomware-early-warning-windows-logs.html) ·
  [Offline EVTX Triage Checklist](https://wlmm.org/guides/offline-evtx-dfir-triage-checklist.html) ·
  [LOLBAS & DLL Hijacking Detection](https://wlmm.org/guides/living-off-the-land-lolbas-detection.html)
- **Platform Pages:** [`docs.html`](https://wlmm.org/docs.html) (Documentation & Architecture) · [`features.html`](https://wlmm.org/features.html) (13 Capability Modules) · [`compare.html`](https://wlmm.org/compare.html) (7-Tool Comparison) · [`about.html`](https://wlmm.org/about.html) (About & Disambiguation)
- **AI / Discovery Files:** [`llms.txt`](https://wlmm.org/llms.txt) · [`ai-catalog.json`](https://wlmm.org/.well-known/ai-catalog.json) · [`security.txt`](https://wlmm.org/.well-known/security.txt)

## Global Languages & Non-English Windows Safety

<p align="center">
  <img src="Assets/wlmm-flags-marquee.svg" alt="Animated marquee of all 249 ISO 3166-1 country and territory flags bundled offline inside WLMM Tracking DB for live GeoIP tracking, paired with 16 built-in UI languages and automatic RTL layout mirroring" width="100%" />
</p>

- **Auto-Detect + 16 Built-in Languages** (zero-restart switching, `75/75` exact shell/nav/KPI/settings key parity):
  English (`US`) · हिन्दी (`IN`) · Español (`ES`) · Français (`FR`) · Deutsch (`DE`) · Português (`BR`) · العربية (`SA` · **RTL**) · 简体中文 (`CN`) · 繁體中文 (`TW`) · 日本語 (`JP`) · 한국어 (`KR`) · Русский (`RU`) · Bahasa Indonesia (`ID`) · Türkçe (`TR`) · Italiano (`IT`) · Nederlands (`NL`) — plus automatic **RTL mirroring** for `ar`, `he`, `ur`, `fa`, `ps`, `sd`, `yi`, and `ku` via `TextInfo.IsRightToLeft`.
- **249 Offline Country & Territory Flags:** Complete ISO 3166-1 HD PNG packs (`16px` & `64px`) bundled inside `Tracking DB` power live country identification across Network Logs, the Full-Screen GeoIP map, and reports.
- **Locale-Independent OS APIs:** `auditpol` checks call **Win32 `AuditQuerySystemPolicy` (`advapi32.dll`)** by canonical GUID; PowerShell transcript ACLs use `WellKnownSidType` SIDs; Firewall logging reads Registry policy directly; service health checks numeric `STATE : 4` (`SERVICE_RUNNING`).
- **Forensic Integrity:** Event IDs, IPs, paths, hashes, tables, and SIEM exports (`ISO-8601 UTC` / `InvariantCulture`) remain strictly **LTR** regardless of UI language.

## Verified Benchmarks

<p align="center">
  <img src="Assets/wlmm-benchmarks.svg" alt="WLMM v2.0.0 verified benchmarks: Tracking DB reduced 83.2% from 16.065 GiB to 2.694 GiB, Corpus.LoadAll sped up 130x from 14,049 ms to 108 ms, AnalyzeTrackingDbStorage sped up ~5,000x from ~90,000 ms to 18 ms, TrackingDb.LoadAll improved 929 ms to 544 ms, and 282 of 282 automated verification checks passed with 0 warnings and 0 errors" width="100%" />
</p>

| Metric | Before | After | Gain |
| --- | ---: | ---: | ---: |
| `Tracking DB` footprint | `16.065 GiB` (`531,323` files) | **`2.694 GiB` (`846` files)** | **83.2% smaller** |
| `Corpus.LoadAll()` startup | `14,049 ms` | **`108 ms`** | **130× faster** |
| `AnalyzeTrackingDbStorage()` | `~90,000 ms` | **`18 ms`** | **~5,000× faster** |
| `TrackingDb.LoadAll()` | `929 ms` | **`544 ms`** | **1.7× faster** |
| Automated verification suites | — | **`282 / 282` passed** | **0 failures** |

## Download & Quick Start

### Pre-Built Complete Releases (No .NET Install Required)

Download from [GitHub Releases](https://github.com/xpert4cyber/wlmm-windows-logs-monitor/releases) (or [wlmm.org/download.html](https://wlmm.org/download.html)), see [RELEASE_NOTES_v2.0.0.md](RELEASE_NOTES_v2.0.0.md) for the full changelog, extract to a dedicated folder (keeping `Tracking DB` beside `WLMM.exe`), and launch `WLMM.exe` (UAC prompts automatically).

| Package | Architecture | Size | SHA-256 Checksum |
| --- | :---: | ---: | --- |
| `WLMM-v2.0.0-win-x64-Complete.zip` | **x64** (Intel / AMD) | `689.59 MB` | `35005f3e94a4b415caa0834cc39eebc6757a156504c8deb442f98367261695f4` |
| `WLMM-v2.0.0-win-arm64-Complete.zip` | **ARM64** (Windows on ARM) | `684.80 MB` | `af62d9f03fbbbc8835ca4c880d2e1802611f5a57ffedb354663b7ee4b473a6aa` |

Checksums for both ZIP archives and unpacked `WLMM.exe` / `WLMM.dll` binaries are published in [SHA256SUMS.txt](SHA256SUMS.txt). Verify integrity in PowerShell before launching:

```powershell
Get-FileHash .\WLMM-v2.0.0-win-x64-Complete.zip -Algorithm SHA256
# Expected: 35005f3e94a4b415caa0834cc39eebc6757a156504c8deb442f98367261695f4

Get-FileHash .\WLMM-v2.0.0-win-arm64-Complete.zip -Algorithm SHA256
# Expected: af62d9f03fbbbc8835ca4c880d2e1802611f5a57ffedb354663b7ee4b473a6aa
```

**Windows SmartScreen Notice:** Public v2.0.0 binaries are currently unsigned (no paid OV/EV Authenticode certificate yet). Windows SmartScreen may show *"More info → Run anyway"* on first launch. Verify SHA-256 against [SHA256SUMS.txt](SHA256SUMS.txt) or build directly from source.

### Build From Source

Requirements: Windows 10/11 or Server 2016–2025 + **.NET 10 SDK**. Source builds start in **Lite Mode** (159 built-in MITRE ATT&CK rules); place the `Tracking DB` folder from a Complete Release ZIP beside `WLMM.exe` (or in `%ProgramData%\WLMM\Tracking DB`) to enable Full Offline Intelligence Mode.

```powershell
# Framework-dependent build + automated self-test (Lite Mode)
dotnet build WLMM.csproj -c Release
dotnet bin\Release\net10.0-windows\WLMM.dll --self-test

# Self-contained publish (x64 & ARM64)
dotnet publish WLMM.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=false -o publish\WLMM-win-x64
dotnet publish WLMM.csproj -c Release -r win-arm64 --self-contained true -p:PublishSingleFile=false -o publish\WLMM-win-arm64
```

### Code Signing (Maintainers / Enterprise Distribution)

Sign `WLMM.exe` and `WLMM.dll` with a trusted OV/EV Code Signing Certificate (Azure Trusted Signing, DigiCert, Sectigo, or SSL.com) using SHA-256 + RFC 3161 timestamping:

```powershell
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /sha1 <CERT_THUMBPRINT> WLMM.exe WLMM.dll
signtool verify /pa /v WLMM.exe
```

*Never commit `.pfx` certificates or signing passwords to Git.*

### Transparency & Current Limitations

- **Authenticode signing:** Not yet signed with a public CA certificate.
- **Hardware coverage:** `x64` was verified end-to-end on Windows 10/11 workstations (`282/282` automated checks passing); `ARM64` is cross-compiled and structurally verified (`PE_MACHINE=0xAA64`, intact manifest/SHA-256) and awaits physical ARM64 runtime testing. Windows Server features use Server-safe OS APIs and await testing on a live Domain Controller.
- **Localization scope:** All `16` languages translate `75/75` shell, navigation, top bar, orb, KPI, settings, and window-control keys (with RTL mirroring); inner technical forensic tables remain in English for precision.

## FAQ

<details>
<summary><strong>What is WLMM EventPrism and how is it different from Windows Event Viewer?</strong></summary>

WLMM EventPrism (*Windows Logs Management & Monitoring*) is a free, open-source native Windows desktop app that replaces slow manual Event Viewer triage with OS-drive deep scanning, 159 built-in MITRE ATT&CK rules, 14,012 external Sigma/Hayabusa/Elastic/Splunk/Sentinel rules, 1.1M+ offline IOCs, live GeoIP mapping, Welford anomaly scoring, 6-framework compliance checks, and 1-click Forensic Case Bundles.

</details>

<details>
<summary><strong>Is WLMM EventPrism related to Windows Live Movie Maker or EventPrism apps?</strong></summary>

No. WLMM EventPrism (`wlmm.org`) stands for **Windows Logs Management & Monitoring**—an independent MIT-licensed cybersecurity, SIEM, and DFIR desktop tool developed by Xpert4Cyber. It has no affiliation with Microsoft Windows Live Movie Maker or event-planning services and mobile apps named EventPrism.

</details>

<details>
<summary><strong>Does WLMM require internet access or open any network ports?</strong></summary>

No. WLMM runs 100% locally and in-process with **zero open TCP/localhost ports** and zero telemetry phone-home. Optional internet access is only used if you explicitly trigger the opt-in Microsoft-signed Sysmon auto-download (TLS 1.2+/1.3 + `WinVerifyTrust` + SHA-256 + `20 MB` byte-counting streaming cap).

</details>

<details>
<summary><strong>Which Windows versions and CPU architectures are supported?</strong></summary>

WLMM supports **Windows 10, Windows 11, and Windows Server 2016, 2019, 2022, and 2025** on both **x64** and **ARM64** using self-contained builds that do not require pre-installing the `.NET` runtime.

</details>

<details>
<summary><strong>Where do the 14,012 external rules and 1.1M+ threat IOCs come from?</strong></summary>

They are compiled offline from open-source security repositories (`SigmaHQ`, `Hayabusa`, `Elastic`, `Splunk`, `Azure Sentinel`, `Spamhaus`, `Abuse.ch`, `FireHOL`, `Hagezi`, `C2IntelFeeds`, `CISA KEV`, `LOLBAS`, `LOLDrivers`, `LOLRMM`, `HijackLibs`, and others) inside the optional `Tracking DB` folder bundled in the Complete Release ZIPs. Browse `5,269` indexed records live on [wlmm.org/knowledge-base.html](https://wlmm.org/knowledge-base.html).

</details>

<details>
<summary><strong>Does WLMM scan all attached drives?</strong></summary>

No. By design, WLMM auto-detects **only the Windows OS drive** (e.g., `C:` or whichever volume hosts Windows), skips secondary, removable, and network drives plus reparse-point junctions/symlinks, and performs an unlimited-depth parallel scan of OS logs and artifacts on that volume.

</details>

<details>
<summary><strong>Can WLMM safely roll back Maximum Logging changes?</strong></summary>

Yes. Before enabling Enterprise Telemetry Engine v5.0 (channels, `auditpol` GUID subcategories, Event `4688`, PS transcripts, Defender ASR rules, Firewall logging, and optional Sysmon), WLMM captures a rollback snapshot so you can verify status and cleanly revert changes.

</details>

<details>
<summary><strong>Why does Windows SmartScreen warn when launching <code>WLMM.exe</code>?</strong></summary>

Public release binaries are currently unsigned because they do not yet carry a paid OV/EV Authenticode certificate. Always verify the SHA-256 hash listed above (or compile from source) before choosing *"More info → Run anyway"*.

</details>

<details>
<summary><strong>Is WLMM free for personal and commercial use?</strong></summary>

Yes. WLMM is released as free, open-source software under the **[MIT License](LICENSE)**, permitting personal, educational, SOC/DFIR, and commercial use.

</details>

## Open Source, Security & Support

Released under the **[MIT License](LICENSE)**. Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security vulnerabilities privately via [SECURITY.md](SECURITY.md) or **`xpert4cyber@gmail.com`**.

<table width="100%">
  <tr>
    <td width="96" align="center" valign="middle">
      <img src="Assets/developer.png" alt="Xpert4Cyber developer avatar" width="72" height="72" />
    </td>
    <td width="62%" valign="middle">
      <strong>© 2027 WLMM EventPrism · Developed by <a href="https://github.com/xpert4cyber">Xpert4Cyber</a></strong><br/>
      Free &amp; Open Source · MIT License · Community Supported<br/>
      Building offline-first Windows event log, SIEM, SOC &amp; DFIR defense tooling for global defenders.<br/><br/>
      <a href="https://wlmm.org"><img src="https://img.shields.io/badge/Website-wlmm.org-078399?style=flat-square" alt="Visit wlmm.org" /></a>
      &nbsp;
      <a href="https://github.com/xpert4cyber"><img src="https://img.shields.io/badge/GitHub-xpert4cyber-181717?style=flat-square&amp;logo=github" alt="Follow xpert4cyber on GitHub" /></a>
      &nbsp;
      <a href="https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G"><img src="https://img.shields.io/badge/Support%20%26%20Updates-Donate%20via%20PayPal-0070BA?style=flat-square&amp;logo=paypal" alt="Donate via PayPal to support WLMM" /></a>
    </td>
    <td width="26%" valign="middle">
      <strong>Quick Links</strong><br/>
      <a href="https://wlmm.org">Official Website (wlmm.org)</a> · <a href="https://wlmm.org/docs.html">Docs</a><br/>
      <a href="https://wlmm.org/knowledge-base.html">Knowledge Base (5,269)</a><br/>
      <a href="https://wlmm.org/guides.html">DFIR Guides (8 Posts)</a><br/>
      <a href="https://github.com/xpert4cyber/wlmm-windows-logs-monitor/releases">Releases (v2.0.0)</a> · <a href="RELEASE_NOTES_v2.0.0.md">Notes</a><br/>
      <a href="SHA256SUMS.txt">SHA256SUMS</a> · <a href="https://github.com/xpert4cyber/wlmm-windows-logs-monitor/issues">Issues</a><br/>
      <a href="SECURITY.md">Security Policy</a> · <a href="CONTRIBUTING.md">Contributing</a>
    </td>
  </tr>
</table>
