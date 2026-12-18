# Phase 2 — reliability and trust-boundary hardening

**Status: CI-gated. The status of Phase 2 follows the latest workflow run for the current main-branch commit.**

Phase 2 hardens the already implemented static-analysis pipeline. It does not claim that every file format is fully decompiled, nor does it include dynamic execution or a VM sandbox. Those are separate roadmap capabilities.

## Scope and acceptance criteria

| Area | Accepted state | Verification |
|---|---|---|
| Stable input snapshots | Binary readers use bounded reads from opened read-only streams, reject changing lengths, and honor cancellation. Managed decompilation and native disassembly verify the SHA-256 captured during initial analysis before using the bytes. | Self-tests cover bounded size, cancellation, changing streams and mismatched decompilation hashes. |
| Managed .NET detection | PE classification requires a file-backed CLR header, a bounded metadata root, a valid BSJB signature, terminated/padded version string, bounded stream-header list, unique stream names, aligned in-range stream payloads whose sizes are multiples of four, non-overlapping payload ranges and a valid #~ or #- tables stream. | Synthetic PE regressions and a real managed self-test assembly. |
| Asynchronous operation lifecycle | WPF analysis, decompilation and disassembly propagate cancellation, discard stale results when file selection changes, and only let the active operation restore its UI state. The decompilation result is tied to the selected path, selection version and SHA-256; export rechecks the source. | Self-test coverage for cancellation and snapshot checks; review of selection-version and operation-ownership guards in MainWindow.xaml.cs. |
| Native / managed fallback | Rust scanning is optional. The same self-test suite runs with the native DLL and again without it to exercise the C# fallback. | Windows CI verifies native DLL deployment and both test passes. |
| Build and documentation | Release build, Rust tests/build, parser self-tests and the support/architecture/phase descriptions agree on implemented and partial capabilities. | GitHub Actions on the exact completion commit. |

## Deliberate boundaries

- Inspectors remain read-only; analyzed binaries are not executed.
- The Rust scanner remains optional and has a managed fallback.
- .NET decompilation remains bounded and uses an immutable in-memory snapshot.
- ELF, Mach-O, JVM and CPython support remains bounded to the capabilities listed in the support matrix. A parser, instruction preview or pseudocode view is not represented as a complete decompiler.
- Full Java/Kotlin source reconstruction, full Python source reconstruction, general native decompilation, cross-project semantic call graphs, disposable-VM execution, runtime telemetry and an evidence-grounded AI assistant are not Phase 2 acceptance items.

## Completion rule

Phase 2 is complete only when the implementation, deterministic regressions, documentation and CI result all refer to the same commit. If any CI job fails, the status must return to **in progress** until the failure is fixed and the complete workflow passes again.
