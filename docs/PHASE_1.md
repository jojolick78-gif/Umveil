# Phase 1 — static-analysis foundation

**Status: IN PROGRESS — not accepted as complete.**

This document defines the first-stage acceptance boundary for Umveil. It is deliberately stricter than a feature inventory: a parser or preview is not considered a complete decompiler, and a local heuristic is not considered interprocedural analysis.

See the [format and language support matrix](SUPPORT_MATRIX.md) for the current implemented/partial/unsupported boundaries.

## Scope

Phase 1 is the read-only static-analysis foundation: bounded format inspection, useful control-flow and data-flow evidence, initial source-to-sink analysis, partial code reconstruction where the implementation can support it, reliable reports, and repeatable regression tests. Dynamic execution in a disposable VM, telemetry collection and an evidence-grounded AI assistant are later-stage work and are not prerequisites for Phase 1.

## Acceptance checklist

| Area | Current state | Acceptance still required |
|---|---|---|
| Bounded file inspection | **Partially implemented** | PE, ELF, Mach-O, JVM class, CPython pyc and archive parsers exist with explicit limits and malformed-input checks. Expand corpus and fuzz coverage; implement remaining metadata such as Mach-O export tries/chained fixups and other format gaps. |
| Native code inspection | **Partially implemented** | PE x86/x64 has bounded disassembly, partial CFG, selected x64 function discovery and experimental pseudocode. ELF and thin Mach-O have bounded x86/x64 entry-point previews with a partial basic-block CFG. ELF also previews up to 16 named, sized `STT_FUNC` symbols from dynamic `SHT_DYNSYM` and static `SHT_SYMTAB` tables when each function maps fully into a file-backed executable `PT_LOAD` range. Thin Mach-O additionally previews up to 16 named `N_SECT` symbols in `__text`; because nlist has no function-size field, each preview is bounded by the next symbol address or section end and is not a verified function boundary. Remaining work includes stronger function classification, fuller function-level CFG, ARM support and deeper format-specific metadata analysis. |
| JVM analysis | **Partially implemented** | Class structures, bytecode instruction views, per-method CFG and exception edges exist. Exact same-class edges are resolved for individual class files; JAR/ZIP inspection also resolves bounded cross-class `Methodref`/`InterfaceMethodref` edges when the target class and exact method descriptor are unique within the same archive scope. Complete verifier-aware semantics, inheritance-aware resolution, virtual dispatch and Java/Kotlin source reconstruction remain incomplete. |
| Python analysis | **Partially implemented** | PEP 552 header and bounded marshal code-object parsing cover CPython 3.11–3.13. CPython 3.11 has a semantic wordcode/CFG/exception-edge/pseudocode pass; CPython 3.12 and 3.13 now have version-matched opcode-name tables and raw operand listings, but not version-specific CFG, exception semantics or pseudocode. Full source reconstruction remains incomplete. |
| Source heuristics | **Implemented as triage** | Rule-based checks cover common patterns in supported languages. Results remain hypotheses and must retain evidence and confidence. |
| Source-to-sink data flow | **Partial: C# AST + bounded same-file argument/return flow; local passes elsewhere** | C# uses Roslyn syntax trees, conservative branch/loop joins, and bounded same-file propagation through positional arguments and returned values. Limits: 512 method declarations, call depth 8, 2,048 interprocedural call expansions per file and depth 2 for unseeded no-argument helper exploration. Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go and PowerShell use a bounded line-oriented alias pass. Semantic binding, cross-file propagation, general sanitizer modeling and wider CFG coverage remain incomplete. |
| AST and control-flow analysis | **Implemented for the selected first language (C#); not implemented for the others** | C# uses Roslyn syntax trees plus compiler-derived CFG basic blocks and conditional/fall-through edges, retained in JSON/HTML reports. Regression tests cover conditional branches. Other source languages retain only their documented bounded line-oriented passes. |
| Interprocedural analysis | **Implemented for the bounded C# same-file target; cross-file remains unsupported** | C# follows positional tainted arguments into uniquely resolved same-file methods and conservatively propagates tainted return values, including bounded no-argument helper chains. Limits: 512 methods, depth 8, 2,048 call expansions per file and unseeded helper depth 2. Ambiguous overloads and named-argument calls are skipped rather than guessed. Cross-file/module resolution, compiler semantic binding, dynamic dispatch, general sanitizer models and complete call graphs remain outside the selected Phase 1 target. |
| Decompilation | **Not complete** | .NET decompilation via ILSpy is available. Java/Kotlin and Python currently have limited inspection/pseudocode; native C/C++/Rust/Go reconstruction is experimental or absent. Implement and test full reconstruction for defined targets without claiming recovery of original source text. |
| Reports and evidence | **Implemented, with coverage gaps** | JSON and standalone HTML reports exist. Ensure new graph/flow evidence is included consistently and add report schema tests. |
| Regression/robustness | **Partially implemented** | CI builds .NET and Rust; self-tests cover malformed inputs, a deterministic 300-case mutation smoke corpus across PE/ELF/Mach-O/JVM/pyc/ZIP, including JAR class graphs, ILSpy C# output, C# local and same-file interprocedural taint paths (including switch branches, return-value flows, nested input helpers, safe constant returns and conservative overload/named-argument handling), and JSON/HTML evidence plus confidence. Continue with coverage-guided fuzzing, property tests, broader resource tests and differential tests against trusted format tools. |

## Completion gate

Phase 1 may be marked complete only when:

1. The language and binary-format support matrix is explicit, with implemented/partial/unsupported states.
2. The chosen first languages have syntax-aware AST and CFG analysis with malformed-input and edge-case tests.
3. Interprocedural call/data-flow analysis can produce reproducible source-to-sink traces and explain unresolved paths.
4. The Phase 1 decompilation target is managed .NET assemblies: ILSpy produces tested C# source output. Java/Python/native previews remain explicitly partial/experimental and do not count as full decompilation.
5. Reports preserve evidence, limitations and confidence without presenting heuristics as confirmed vulnerabilities.
6. CI, malformed-input tests, resource-limit tests and the documented local build all pass on the same commit.

## Engineering constraints

- Inspected files remain untrusted data: parsers must be bounded, read-only and must not execute samples.
- Prefer correctness and measurable performance over rewriting code into another language for its own sake.
- Rust is appropriate for bounded native scanning or CPU-heavy components when C# parity tests exist. The C#/.NET core remains the integration layer unless benchmarks justify a change.
- A check is marked complete only after implementation, regression tests, documentation and CI all agree.

## Latest implementation note

``CSharpAstFlowAnalyzer` uses Roslyn syntax trees for bounded intraprocedural C# flow and conservative branch/loop joins. `CSharpInterproceduralFlowAnalyzer` additionally follows positional tainted arguments and conservative tainted return values through uniquely resolved methods in the same source file (up to 512 method declarations, call depth 8 and 2,048 interprocedural expansions per file). It can explore no-argument helper chains that directly expose selected input sources to depth 2. It evaluates supported `if`/`switch`/loop/try branches and `lock`/`checked`/`unsafe`/`fixed` wrappers plus deconstruction loops in called methods and skips ambiguous overloads and named-argument calls. It does not resolve methods across files, bind symbols semantically, model dynamic dispatch or understand general sanitizers. Regression tests exercise chained calls, switch sinks, returned taint, nested input helpers, safe constant returns, ambiguous overloads and named-argument rejection. Archive tests also cover exact cross-class Java call resolution, duplicate-class ambiguity rejection and isolation between root and nested archive scopes. `ArchiveInspector` builds a bounded Java cross-class symbolic graph inside each archive scope (up to 64 parsed classes, 16,384 examined call sites and 2,048 displayed edges); duplicate class names, missing targets, inherited methods and dynamic dispatch are not guessed. `SourceFlowAnalyzer` remains a bounded line-oriented pass for Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go and PowerShell.
