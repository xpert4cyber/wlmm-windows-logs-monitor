# WLMM v2.0.0 — Global Release

**WLMM (Windows Logs Management & Monitoring) v2.0.0** is a free, MIT-licensed, offline-first native Windows desktop event log manager, SIEM, SOC, and DFIR monitor for **Windows 10, Windows 11, and Windows Server (2016–2025)** on **x64 and ARM64**.

Runs **100% in-process** with zero external browser, zero loose runtime scripts, zero telemetry phone-home, and **zero open TCP/localhost ports**.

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

- **OS-Drive-Only Deep Scanner:** Auto-detects where Windows is installed (e.g., `C:\` or `D:\`), skips secondary, removable, and network drives plus reparse points, and scans OS logs/artifacts with unlimited parallel depth.
- **Enterprise Telemetry Engine v5.0:** 120 targeted DFIR/Server channels + safe OS discovery, **50 (+2 optional) GUID `auditpol` subcategories** (locale-independent Win32 `AuditQuerySystemPolicy`), Event `4688` CmdLine, ACL-hardened PS transcripts, Defender + **19 ASR rules**, 32 MB Firewall logging, opt-in `WinVerifyTrust`-verified Sysmon Schema 4.90 XML (`20 MB` streaming cap), auto-detect existing logging state + verified turn-off, and full rollback snapshots.
- **Threat Detection & Intelligence Corpus:** **159 built-in MITRE ATT&CK rules** (`WLMM-001`–`WLMM-159`), **14,012 external rules** (`SigmaHQ`, `Hayabusa`, `Elastic`, `Splunk`, `Azure Sentinel`), **278 `EVTX-ATTACK-SAMPLES` `.evtx` files**, **1,109,536 unified offline threat IOCs**, **1,870 CISA KEV CVEs**, `LOLBAS`, `LOLDrivers`, `LOLRMM`, `HijackLibs`, `signature-base`, and SIMD-accelerated `ThreatHunting-Keywords`.
- **Network Logs & Live Global GeoIP Map:** `Natural Earth 1:110m` vector world map (`177` polygons), **Full-Screen mode**, **249 HD `16`/`64` ISO 3166-1 country & territory flags**, animated route arcs, and **9 offline GeoIP/ASN/Proxy/VPN/Tor MMDBs**.
- **Global Localization & Themes:** Auto-detect + **16 built-in languages** (`75/75` exact shell/nav/KPI/settings keys), automatic **RTL layout mirroring** (`ar`, `he`, `ur`, `fa`, `ps`, `sd`, `yi`, `ku`), live **Dark Glass / Frosted Light Glass** themes, animated alert bell, and procedural chimes.
- **Performance & Compression:** `Tracking DB` reduced from `16.065 GiB` (`531,323` files) to **`2.694 GiB` (`846` files)** — **83.2% smaller**, `Corpus.LoadAll()` **130× faster** (`108 ms`), and `AnalyzeTrackingDbStorage()` **~5,000× faster** (`18 ms`).
- **Verification:** `282 / 282` automated tests passed; `0` build warnings / `0` errors; GitHub Actions Windows CI passing.

## Transparency Notes

- `x64` was tested end-to-end on Windows 10/11 workstations (`282/282` checks passing).
- `ARM64` is cross-compiled and structurally verified (`PE_MACHINE=0xAA64`, intact manifest & SHA-256), awaiting physical ARM64 hardware testing.
- Windows Server features use Server-safe OS APIs, awaiting validation on a live Domain Controller.
- Shell/navigation/KPI/settings UI supports all 16 languages + RTL; inner technical forensic tables remain English for precision.

## Support & Links

- **Developer:** [xpert4cyber on GitHub](https://github.com/xpert4cyber)
- **Support ongoing development:** [Donate via PayPal](https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G)
- **License:** [MIT License](https://github.com/xpert4cyber/wlmm-windows-logs-monitor/blob/main/LICENSE)
