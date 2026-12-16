# Copilot review guide

Use this prompt in Copilot Chat after opening the repository:

> Review the Umveil repository as a security-sensitive binary-analysis application. Do not edit any files. Start with `PeInspector.cs`, `FileAnalyzer.cs`, `AnalysisResult.cs`, and `Umveil.SelfTest`. Look for out-of-bounds reads, integer overflow, incorrect PE32/PE32+ handling, malformed or overlapping sections, invalid RVA mapping, unterminated names, resource-exhaustion loops, and parser crashes on truncated files. Check import/export edge cases, including ordinal imports, missing thunk tables, forwarded exports, and counts larger than the configured limits. Then inspect WPF bindings for stale or misleading output. Return only actionable findings, each with severity, file and line, impact, and a reproducible test case. Distinguish confirmed defects from hardening suggestions. Do not assume a static import proves an exploit or vulnerability.

## Before accepting a finding

1. Reproduce it with a deterministic test or a small synthetic file.
2. Confirm whether it is reachable through the public file-analysis path.
3. Verify the suggested fix does not loosen file-boundary checks.
4. Add a regression test to `Umveil.SelfTest`.
5. Re-run the GitHub Actions build and self-tests.

Copilot review is an additional review pass, not a replacement for compilation, tests, or manual validation.
