# Contributing to WLMM EventPrism

Thank you for helping improve **WLMM EventPrism — Windows Logs Management & Monitoring** ([wlmm.org](https://wlmm.org))!

## Development Setup
- Windows 10/11 or Windows Server 2016–2025 (Desktop Experience)
- .NET 10 SDK (`Microsoft.NET.Sdk`, WPF)

## Build & Verify
```powershell
dotnet build WLMM.csproj -c Release
dotnet bin\Release\net10.0-windows\WLMM.dll --self-test
```

GitHub Actions (`.github/workflows/build.yml`) runs this Release build and `--self-test` automatically on every push and pull request targeting `main`.

## Guidelines
1. Keep **WLMM 100% self-contained** — no loose `.ps1`/`.bat`/`.cmd`/`.xml`/`.wav` runtime dependencies and zero open TCP/localhost ports.
2. Never add unvalidated shell execution; always pass OS arguments via `ProcessStartInfo.ArgumentList`.
3. Keep Dark Glass (`Themes/PaletteDark.xaml`) and Light Glass (`Themes/PaletteLight.xaml`) key sets identical (`KEY_DIFF=0`, `MISSING_KEYS=0`).
4. Ensure all new code builds cleanly with **0 warnings and 0 errors** in Release configuration.
5. Do not fabricate telemetry, ratings, or detection results — report `NOT_AVAILABLE` or `AccessDenied` honestly.

## Resources
- **Documentation & Quick Start:** https://wlmm.org/docs.html
- **All 12 Modules:** https://wlmm.org/features.html
- **Knowledge Base (5,269 records / 638 Event IDs):** https://wlmm.org/knowledge-base.html
- **Submit Issues & PRs:** [GitHub (@xpert4cyber)](https://github.com/xpert4cyber) · `xpert4cyber@gmail.com`
