# Umveil

🌐 [Русский](README.md) · **English** · [Français](README.fr.md) · [Italiano](README.it.md)

**Umveil** is a desktop software analysis laboratory for Windows.

The goal is to bring safe file inspection, format identification, decompilation, static security analysis, and controlled dynamic analysis together in one application.

> **Important:** Umveil does not execute files during initial inspection. Unknown or potentially dangerous programs will only be run in an isolated environment in a future dynamic-analysis module.

## Current status

Initial project foundation:

- [x] WPF application built with C# / .NET 10.
- [x] File selection and drag-and-drop.
- [x] Signature-based identification of several common file formats.
- [x] SHA-256 hash, file size, path, and modification date.
- [x] Initial parsing of Windows PE headers.
- [x] Detection of PE architecture, subsystem, entry point, and sections.
- [x] CLR header detection as an indicator of a .NET assembly.
- [ ] Decompiler integration.
- [ ] Source-code analysis and vulnerability detection.
- [ ] Call graph and program-structure viewer.
- [ ] Isolated dynamic-analysis lab.
- [ ] Network and system-activity monitoring.
- [ ] AI assistant and reports.

## Planned application languages

- Russian
- Spanish
- American English (English — United States)
- French
- Italian

## Technologies

- C# and .NET 10.
- WPF for the Windows desktop interface.
- A separate Umveil.Core library for analysis logic.
- Modular architecture with interfaces for future analysis and decompiler engines.

## Run locally

The .NET 10 SDK and Windows with WPF support are required.

From the repository root:

```powershell
dotnet restore .\Umveil.sln
dotnet build .\Umveil.sln -c Release
dotnet run --project .\src\Umveil.App\Umveil.App.csproj
```

## Security principles

1. Initial inspection is read-only and never executes the analyzed file.
2. Parsers treat file contents as untrusted input and validate bounds before reading.
3. Decompilation is separate from program execution.
4. Dynamic analysis will only be added through an isolated virtual machine or an equivalent sandbox.
5. Scanner findings will include evidence and a confidence level. A heuristic match will not be presented as a confirmed vulnerability.

See the [architecture overview](docs/ARCHITECTURE.md).
