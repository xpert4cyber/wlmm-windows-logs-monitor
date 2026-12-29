# Contributing to WLMM

Thank you for helping improve **WLMM — Windows Logs Management & Monitoring**!

## Development Setup
- Windows 10/11 or Windows Server 2016–2025 (Desktop Experience)
- .NET 10 SDK (`Microsoft.NET.Sdk`, WPF)

## Build & Verify
```powershell
dotnet build WLMM.csproj -c Release
dotnet bin\Release\net10.0-windows\WLMM.dll --self-test
```

## Guidelines
1. Keep **WLMM 100% self-contained** — no loose `.ps1`/`.bat`/`.cmd`/`.xml`/`.wav` runtime dependencies and zero open TCP/localhost ports.
2. Never add unvalidated shell execution; always pass OS arguments via `ProcessStartInfo.ArgumentList`.
3. Keep Dark Glass (`Themes/PaletteDark.xaml`) and Light Glass (`Themes/PaletteLight.xaml`) key sets identical (`KEY_DIFF=0`, `MISSING_KEYS=0`).
4. Ensure all new code builds cleanly with **0 warnings and 0 errors** in Release configuration.
5. Do not fabricate telemetry or detection results — report `NOT_AVAILABLE` or `AccessDenied` honestly.

Submit issues and pull requests via [GitHub (@xpert4cyber)](https://github.com/xpert4cyber).
