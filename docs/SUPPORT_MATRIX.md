# Umveil support matrix

This matrix describes the actual implementation in the current repository. “Supported” means the listed bounded inspection path exists; it does not imply complete language semantics, malware detection or recovery of original source code.

## Binary formats and containers

| Format | Header / structure inspection | Code inspection | Source reconstruction | Status and limits |
|---|---|---|---|---|
| Windows PE (32/64-bit) | Headers, sections, imports, exports, CLR metadata, certificate metadata and structural security checks | Bounded x86/x64 disassembly for entry points, exports and selected x64 runtime functions; partial CFG and direct-call references | Experimental C-like pseudocode for a limited instruction subset | **Partial**. Not a general PE decompiler; linear decoding may include data or unreachable bytes. |
| .NET managed assemblies | A file-backed `IMAGE_COR20_HEADER` and bounded `BSJB` root are confirmed, including the version string, stream directory, unique stream names, alignment, in-range/non-overlapping payloads and a required `#~` / `#-` tables stream | ILSpy parses IL and metadata | C# source decompilation through ILSpy | **Implemented for managed .NET assemblies**, with a 128 MiB input limit. This is bounded stream-directory validation, not full verification of every ECMA-335 metadata table; reconstructed source is not byte-for-byte original source. |
| ELF32 / ELF64 | Both byte orders; headers, sections, program headers, dynamic dependencies/symbols, selected REL/RELA relocations and structural checks | Bounded little-endian x86/x64 entry-point disassembly from file-backed executable `PT_LOAD` segments; up to 16 additional named, sized `STT_FUNC` targets from dynamic `SHT_DYNSYM` and static `SHT_SYMTAB` tables when fully mapped inside file-backed executable `PT_LOAD` ranges; observed direct/indirect call and branch references; partial basic-block CFG with direct and fall-through edges | None | **Partial native code preview** for x86/x64 only, capped at 4 KiB / 512 instructions. Function discovery is limited to named `STT_FUNC` symbols with a nonzero size in the bounded dynamic/static symbol tables; stripped or otherwise unnamed functions are not recovered. Indirect targets remain unresolved. Other architectures and big-endian images remain structure-only. |
| Mach-O32 / Mach-O64 | Thin and fat/universal slices, load commands, segments, sections, LC_MAIN, bounded nlist symbols and code-signature range checks | Bounded little-endian x86/x64 entry-point disassembly for thin images when `LC_MAIN` maps into a file-backed executable segment; up to 16 named `N_SECT` symbol targets in `__text` with extents inferred from the next symbol or section end; observed call and branch references; partial basic-block CFG with direct and fall-through edges | None | **Partial native code preview** for thin x86/x64 only, capped at 4 KiB / 512 instructions per target. nlist does not encode function sizes, so inferred symbol extents are not proof of function boundaries. Universal images and other architectures remain structure-only; indirect targets remain unresolved. dyld export tries and chained fixups are not implemented; code signatures are not cryptographically verified. |
| JVM class files / JAR class sets | Constant pool, class/member/attribute metadata and SourceFile; archive-level class inventory | Bounded bytecode decoding, per-method basic blocks, normal and conservative exception edges, exact-match same-class graph, plus archive-scope cross-class `Methodref` / `InterfaceMethodref` edges when class, owner, method and descriptor are unique | Experimental Java-like pseudocode for selected patterns | **Partial**. Not a JVM verifier or complete Java/Kotlin decompiler; inherited calls, duplicate class names, missing archive targets, virtual dispatch and dynamic calls remain unresolved. |
| CPython `.pyc` | PEP 552 header; bounded marshal code-object metadata for CPython 3.11–3.13 | CPython 3.11 semantic wordcode, limited CFG and exception-table edges; CPython 3.12/3.13 version-matched opcode-name tables with raw operands only | Experimental Python-like pseudocode for selected CPython 3.11 patterns | **Partial**. 3.12/3.13 CFG, exception semantics, pseudocode and full Python source reconstruction are not implemented. No payload is passed to a Python runtime or executed. |
| ZIP / ZIP64 / JAR / APK containers | Bounded central-directory listing, entry-path checks, compression-ratio triage, nested archive metadata | Java class entries in archives can be sent to the bounded JVM class parser | None | **Partial container inspection**. This is not a complete APK manifest/resource analyzer. Nested content stays in bounded in-memory buffers and is not executed. |

## Source-code review

Supported file extensions currently include: C#, Java, Kotlin, Python, JavaScript, TypeScript, Go, Rust, C/C++, PowerShell, PHP, Ruby, Swift, SQL, shell scripts and Windows command scripts.

| Capability | Languages / implementation | Status and limits |
|---|---|---|
| Rule-based source review | Extension-scoped regular-expression rules over the supported source extensions | **Heuristic triage**. Rules may miss syntax and produce false positives; they are not proof of a vulnerability. |
| Local source-to-sink flow | C# via Roslyn; Python `.py` via a bounded AST-style subset frontend; Java, Kotlin, JavaScript/TypeScript, PHP, Go and PowerShell via a bounded line-oriented pass | **Partial**. Python tracks selected request/input sources through assignments, branch joins and bounded direct local-function flows into process/evaluation/SQL sinks. It is not a full Python parser, CFG, import resolver or runtime model. |
| Same-file interprocedural argument/return flow | C# only, via Roslyn syntax trees and SemanticModel | **Partial**. Roslyn binds exact source declarations within the analyzed file; selected overloads, named arguments, typed receivers, `using static` calls and conservative by-value argument/return propagation are supported. Ambiguous/dynamic/virtual/ref/out/in calls are skipped. Limits: 512 declarations, depth 8, 2,048 expansions, unseeded helper depth 2. |
| Explicit C# project call-reference and taint flow | C# via Roslyn compilation of explicitly selected source files or caller-supplied source maps | **Partial**. Direct non-virtual calls across files transfer tainted by-value positional/named arguments and tainted return values. Findings retain sink `SourceFile` and line. WPF Source Review supports multi-select `.cs` file analysis. Limits: 128 files, 8 MiB per file, 32 MiB total, 8,192 declarations, 32,768 invocation sites and 2,048 expansions. Dynamic/delegate, virtual/interface, ambiguous, unresolved and external calls remain unresolved; only explicit `this.Member` state through same-type `this.Method()` calls is modeled; different object instances, general field/property semantics, aliases, complete runtime dispatch and general sanitizer models are not implemented. The file loader does not crawl directories or evaluate `.csproj`/NuGet references. |
| Full runtime interprocedural call graph | No complete runtime graph | **Not implemented**. The explicit C# project pass is a bounded static call-reference graph, not complete runtime dispatch; inherited, virtual, interface, dynamic and unresolved targets are not resolved to final runtime implementations. |

## Shared inspection limits and safety properties

- Initial file inspection is read-only. The application does not execute inspected samples.
- Source-code scanning is capped at 8 MiB and 250,000 lines per source file.
- Managed .NET decompilation is capped at 128 MiB per input assembly.
- Binary string extraction is streamed and capped at 50 GiB per file, with a bounded result list; reaching limits is reported as an incomplete scan.
- Archive inspection applies entry-count and in-memory expansion limits. It does not extract or execute archive entries on disk.
- JSON and standalone HTML reports preserve analysis findings, evidence and confidence. Findings require manual review.

## How to read this matrix

- **Implemented**: the stated bounded operation is implemented and covered by repository tests.
- **Partial**: a restricted subset is implemented; unsupported syntax, metadata, control-flow or runtime behaviors are explicitly outside the current guarantee.
- **Structure inspection only**: metadata is parsed, but code is not disassembled or reconstructed.
- **Not implemented**: there is no supported implementation for that capability in the current repository.


## C# explicit multi-file flow

The source analyzer exposes `CSharpProjectSourceAnalyzer.Analyze` for caller-supplied path-to-source maps and `AnalyzeFilesAsync` for explicitly selected file paths. The WPF Source Review page supports multi-select `.cs` files. It builds a bounded Roslyn call-reference graph and transfers taint through compiler-resolved direct non-virtual calls, named/by-value parameters and returned values across files. Findings carry the sink's `SourceFile` and line. The single-file `SourceCodeAnalyzer.Analyze(path)` path remains file-scoped; the project API does not crawl directories or evaluate `.csproj`/NuGet references. In both the single-file C# taint pass and the explicitly selected project source-set analyzer, explicitly `this.Member` field/property state is carried through direct same-type method calls on `this` and through a bounded chain of local aliases initialized from `this` in the same callable. Alias variables are Roslyn-bound locals; an alias is rejected when reassigned or passed through ref/out/in before the call. Parameters, fields, properties, object-created receivers, arbitrary heap aliases and captured outer aliases do not transfer this-member state. Virtual runtime dispatch and general sanitizer models remain unsupported.


## C# process-launch sink semantics

The bounded C# semantic flow pass recognizes System.Diagnostics.Process.Start only when Roslyn binds the invocation to the .NET fully qualified System.Diagnostics.Process framework type and a tainted value is bound to the first string fileName parameter. A same-named user-defined type is not treated as this framework API. This does not yet cover ProcessStartInfo field/property flows, taint confined to the separate arguments parameter, or every other process-launch API. The rule is an evidence-backed, bounded sink model, not a complete process-execution model.


The Process.Start sink is additionally restricted to the runtime framework assembly identity, not merely the fully qualified type display name. This prevents a source-defined System.Diagnostics.Process type in the analyzed compilation from impersonating the framework API. The string overload tracks only the fileName argument (including named arguments); taint confined to the separate arguments parameter is not a fileName finding. The ProcessStartInfo overload tracks only a direct local's FileName assignment within the same callable. Aliases, initializers, fields/properties holding the object, Arguments taint as a separate rule and cross-method object mutation remain unsupported.


## Bounded current-instance aliases in C# source analysis

For both the file-scoped SourceCodeAnalyzer path and the explicit CSharpProjectSourceAnalyzer source-set path, a receiver local is treated as the current instance only when Roslyn binds it to an ILocalSymbol with a declaration in the same callable and an initializer chain that resolves to this. Reassignment or ref/out/in passing before the call invalidates that alias. The state transferred is limited to explicit this.Member field/property values and only crosses a direct same-containing-type method call, including calls between declarations in the same partial type across selected files. This does not generalize to arbitrary object references, parameter aliases, field/property-held references or captured outer aliases.


## Python source AST-style frontend

The regular `.py` Source Review route invokes `PythonSourceAstAnalyzer`. It handles a conservative statement/expression subset, selected request/input sources, direct local-function calls, bounded branch joins and selected process, dynamic-evaluation and SQL sinks. Resource ceilings: 8 MiB source, 100,000 logical lines, 300,000 tokens, 50,000 statements, nesting depth 64, call depth 8, 512 call expansions, 500,000 analysis operations and 200 AST findings. The scan note exposes parser scope and partial-result status. Python code is never executed; rule-based indicators remain active.


## Python AST source-analysis subset

The `.py` source path uses the dedicated `PythonSourceAstAnalyzer`; the previous line-oriented `SourceFlowAnalyzer` is not used for Python flow findings. The current subset models module-level imports, assignments, direct local function definitions/calls, parameters and returns, `if/elif/else` branch joins, bounded loop/try/with blocks, common expressions, f-string interpolations, dictionary/collection values, and a whitelist of common taint-preserving string methods.

Recognized source families include Python input/environment interfaces and common Flask-style request attributes/methods. Recognized sinks include subprocess/process-launch APIs, dynamic evaluation primitives and common SQL execution methods. Taint findings are distinct from static sink-presence findings. The AST front-end never executes Python code and returns a partial-analysis note when it has syntax diagnostics or reaches a configured bound.

This is not the full Python grammar or a complete interpreter model. Comprehensions/generators, class-method dispatch, instance/attribute state, nested import alias scope, arbitrary import aliases, dynamic imports, arbitrary object/heap aliases, complete decorators, async execution semantics, dynamic dispatch and project-wide Python call graphs are not supported. Top-level import aliases are an intentionally bounded exception and are still under extended CI validation.


## Bounded C# ProcessStartInfo sink support

The C# semantic source-to-sink pass resolves the exact .NET Process.Start(ProcessStartInfo) overload and follows tainted writes to FileName on a directly named local in the same callable. State is removed on clean overwrite, local reassignment and direct passage of the mutable local to another call. Tests cover separate instances and the unsupported mutation boundary. This does not establish object identity through aliases, constructors/object initializers, fields/properties, or method boundaries. The Arguments property has no separate taint rule yet; it must not be interpreted as covered by the FileName finding.
