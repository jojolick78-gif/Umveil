# Copilot instructions for Umveil

## Project shape
- Windows desktop application: WPF on .NET 10.
- `Umveil.Core` contains file parsing and analysis logic. Keep low-level parsing out of WPF code-behind.
- `Umveil.App` displays structured results; do not duplicate parser logic in the UI.
- `Umveil.SelfTest` is a dependency-free executable test harness used by CI.

## Security and parser rules
- Treat every input file as hostile, malformed data.
- Never execute, load, or dynamically invoke the inspected EXE/DLL.
- Do not load the target assembly into the current process to inspect it.
- Validate all offsets, counts, sizes, integer conversions, and RVA-to-file mappings before reading.
- A virtual address that is not backed by bytes in the file must not be read as though it were.
- Use explicit upper bounds on loops and allocations driven by file content.
- Do not silently label heuristic observations as confirmed vulnerabilities.
- Do not add network requests or write to the analyzed file during static inspection.

## Change workflow
- Preserve the existing public model contracts unless the change updates every caller.
- Add or extend a self-test for every parser behavior and malformed-input case.
- Keep tests deterministic and independent of installed external tools.
- Run restore, Release build, and `Umveil.SelfTest` before considering parser work complete.
- Keep WPF control names synchronized between XAML and code-behind.
- Update README and docs when claiming a capability is implemented.

## Review expectations
When reviewing code, prioritize exploitable parser crashes, out-of-bounds reads, integer overflows, excessive CPU or memory use, incorrect architecture handling, stale UI state, and tests that fail to exercise malformed inputs. Report findings with file/line references, severity, impact, and a minimal reproduction where possible. Do not edit files while performing a review unless explicitly asked.
