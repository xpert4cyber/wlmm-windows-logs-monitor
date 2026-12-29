# Security Policy

## Supported Versions
| Version | Supported |
| --- | --- |
| `2.0.x` | Yes |

## Reporting a Vulnerability
Because **WLMM** runs elevated with Administrator privileges (`requireAdministrator`), please report security vulnerabilities responsibly rather than opening public issues with exploit code.

Contact the maintainer via [GitHub (@xpert4cyber)](https://github.com/xpert4cyber).

## Security Design Principles
- Zero open network listeners or localhost HTTP servers.
- Embedded Microsoft-signed Sysmon auto-download is opt-in, TLS 1.2+/1.3 only, verified via Win32 `WinVerifyTrust` (`O=Microsoft Corporation`) + SHA-256, and XML validated with `DtdProcessing.Prohibit` (XXE-safe).
- CSV exports mitigate formula injection (CWE-1236).
- All OS tooling uses `ProcessStartInfo.ArgumentList`.
- Internal operations and backups use SHA-256 hash-chained integrity manifests.
