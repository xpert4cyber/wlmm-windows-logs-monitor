# Security Policy

## Supported Versions
| Version | Supported |
| --- | --- |
| `2.0.x` | Yes |

## Reporting a Vulnerability
Because **WLMM EventPrism** runs elevated with Administrator privileges (`requireAdministrator`), please report security vulnerabilities responsibly rather than opening public issues with exploit code.

- **Email:** `xpert4cyber@gmail.com`
- **security.txt:** https://wlmm.org/.well-known/security.txt
- **Maintainer:** [GitHub (@xpert4cyber)](https://github.com/xpert4cyber)

## Security Design Principles
- Zero open network listeners, WebSockets, or localhost HTTP servers.
- Embedded Microsoft-signed Sysmon auto-download is opt-in, TLS 1.2+/1.3 only, verified via Win32 `WinVerifyTrust` (`O=Microsoft Corporation`) + SHA-256, guarded by a `20 MB` byte-counting streaming cap (including chunked responses), and XML validated with `DtdProcessing.Prohibit` (XXE-safe).
- CSV exports neutralize spreadsheet formula injection (CWE-1236).
- All OS tooling passes arguments via `ProcessStartInfo.ArgumentList`.
- Internal operations, permanent Admin deletions, and backups append to SHA-256 hash-chained integrity manifests (`wlmm-audit.jsonl` / `manifest.jsonl`).
