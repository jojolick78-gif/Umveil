# Umveil

🌐 **English** · [Русский](README.ru.md) · [Español](README.es.md) · [Français](README.fr.md) · [Italiano](README.it.md)

[Phase 2 acceptance criteria](docs/PHASE_2.md) · [Phase 3 completion report](docs/PHASE_3.md) · [Phase 4 roadmap](docs/PHASE_4.md) · [Format and language support matrix](docs/SUPPORT_MATRIX.md)

**Umveil** is a Windows desktop environment for static software analysis. It structurally inspects PE, ELF, and Mach-O binaries, including thin and fat/universal Mach-O files, and streams printable ASCII strings and ASCII-range text stored as UTF-16LE up to 50 GiB per file, and calculates Shannon entropy and byte distribution. It reports progress, supports cooperative cancellation, and never executes analyzed files.

The goal is to bring safe file inspection, format identification, decompilation, static security analysis, and controlled dynamic analysis together in one application.

> **Important:** Umveil does not execute files during initial inspection. Unknown or potentially dangerous programs will only be run in an isolated environment in a future dynamic-analysis module.

## Current status

Implemented capabilities:

- [x] WPF application built with C# / .NET 10.
- [x] Customizable UI: Windows 7 Aero, dark and classic themes, four accent colors, workspace scale and navigation width.
- [x] Persisted language and appearance preferences in `%LOCALAPPDATA%/Umveil/settings.json` using an atomic file replacement.
- [x] File selection and drag-and-drop.
- [x] Signature-based identification of several common file formats.
- [x] SHA-256 hash, file size, path, and modification date.
- [x] Initial parsing of Windows PE headers.
- [x] Read-only ELF32/ELF64 inspection: byte order, ABI, architecture, file type, entry point, sections and program headers. Extended section counts, program-header counts and section-name-table indexes are resolved through section header zero. Full declared table ranges are validated; parsing is capped at 4,096 sections and 1,024 program headers. The section-name string table can be read even when its header is beyond the displayed-section cap.
- [x] ELF dynamic metadata: `DT_NEEDED` shared-library dependencies and bounded dynamic-symbol decoding through validated `SHT_DYNSYM` or `PT_DYNAMIC` / `DT_SYMTAB`, with symbol counts discovered through `DT_HASH` or bounded `DT_GNU_HASH` traversal.
- [x] Bounded section-based ELF `REL` / `RELA` relocation inspection: validates entry widths and file ranges, resolves linked `SYMTAB` / `DYNSYM` entries and target sections, and reports offsets, common architecture-specific types, symbol names and signed `RELA` addends. Supports common i386, x86-64, ARM, AArch64 and RISC-V relocation IDs; display is capped at 8,192 entries.
- [x] Read-only Mach-O32/64 inspection in both byte orders, including thin and fat/universal binaries, CPU architecture slices, load commands, segments, sections, `LC_MAIN` entry-point mapping and bounded `LC_SYMTAB` / nlist32 / nlist64 symbol decoding. `LC_CODE_SIGNATURE` data ranges are checked against the containing slice; this is structural validation only, not cryptographic signature verification. Up to 8,192 symbols and a 16 MiB string-table prefix are displayed for the first valid slice of a universal file. Section records are also checked against their containing segment name and virtual/file-backed ranges. dyld export tries and chained fixups are not implemented.
- [x] ELF structural signals for writable/executable load segments or sections, executable-stack requests, file-backed ranges outside the file, malformed table layouts, load-segment size inconsistencies and entry points outside executable load segments.
- [x] Streaming extraction of printable ASCII strings and ASCII-range text stored as UTF-16LE from PE/ELF/Mach-O, Java class and Python .pyc files. The optional multithreaded Rust engine has a managed C# fallback; both support progress reporting and cooperative cancellation. Scan ceiling: 50 GiB per file (8 MiB Rust windows or a fixed 128 KiB C# buffer), with up to 2,000 results. Reaching the byte or result limit marks the scan as incomplete.
- [x] Bounded PEP 552 CPython `.pyc` inspection (Python 3.7+): validates magic/flags and timestamp/size or hash cache metadata. A custom marshal reader decodes code-object metadata for CPython 3.11–3.13; CPython 3.11 also gets a bounded base-wordcode view with constants/names and nested code-object summaries; CPython 3.12/3.13 receive release-matched base opcode-name views with raw numeric arguments only (not version-specific CFG, exception or pseudocode semantics). The payload is never passed to a Python runtime or standard marshal loader and is never executed. This is not source decompilation or bytecode verification. The CPython 3.11 view also builds bounded basic blocks and branch-successor edges, parses the `co_exceptiontable` using bounded 6-bit varints, validates handler offsets against decoded instruction boundaries, exposes protected ranges / stack depth / `push_lasti` metadata, and adds exceptional CFG edges marked `EXC->offset`. For complete instruction listings, block reachability is computed from offset 0 across normal and conservative exception edges; when the instruction view is truncated, reachability remains unknown rather than reporting false dead code. It records low-confidence call-site name hints and emits experimental Python-like pseudocode for supported instruction patterns. The preview is not original source, may not compile, and is neither bytecode verification nor a complete call graph.
- [x] Streaming binary-content profile: Shannon entropy (bits per byte), printable-ASCII ratio, and zero-byte ratio. The profile is included in JSON and HTML reports; these are triage indicators, not proof of packing or maliciousness.
- [x] Live analysis phase and percentage in the status bar, separate progress for SHA-256 hashing and string extraction, and a Cancel button. Rust checks cancellation between read windows; the C# fallback checks between buffer reads.
- [x] Detection of PE architecture, subsystem, entry point, and sections.
- [x] PE import/export parsing and static API review indicators.
- [x] PE structural review: writable/executable sections, ASLR/DEP/CFG flags, entry-point placement, overlapping/out-of-file section ranges, certificate metadata, trailing overlay data and `SizeOfHeaders` bounds. The checks run in Rust when the native DLL is available, with a C# fallback.
- [x] .NET assembly detection checks that the CLR header maps to file-backed bytes and that the bounded metadata root starts with `BSJB` (rather than trusting a non-zero CLR directory alone).
- [x] Bounded native x86/x64 PE disassembly for the entry point, exports and internal x64 functions discovered from the PE exception directory (`.pdata` / `RUNTIME_FUNCTION`). Function ranges must fit both the executable section's declared `VirtualSize` and file-backed bytes. The referenced `UNWIND_INFO` header is validated (version, flags, prologue/frame fields), and the unwind-code array plus handler/chain trailer must fit the file-backed range. Scanning is capped at 16,384 records, 64 targets and 0x800 bytes / 512 instructions per target. Direct/indirect calls are listed separately from conditional/unconditional branch targets; a partial CFG is generated. For fully decoded x64 `RUNTIME_FUNCTION` ranges without indirect branches, out-of-range direct targets or unmodeled unwind handlers, reachability is computed from the function entry; unresolved paths and incomplete ranges remain `Unknown`. A bounded direct-call graph resolves call destinations that exactly match discovered function starts. Indirect or unmatched calls remain unresolved; an experimental C-like preview is also generated. Unwind opcodes are not decoded; linear sweeping may still include unreachable bytes or data, so this is not full source reconstruction or a complete decompiler. Also added: bounded little-endian x86/x64 entry-point previews for ELF32/ELF64 when the entry maps to a file-backed executable `PT_LOAD`, and thin Mach-O when `LC_MAIN` maps to an executable segment. Each preview is capped at 4 KiB / 512 instructions, lists observed call/branch references and rechecks SHA-256. A limited basic-block CFG is now generated from observed direct branches and fall-through edges inside the decoded window; indirect targets remain unresolved. This is not a full function CFG or decompiler. Universal Mach-O, big-endian ELF and non-x86/x64 targets remain structural-only. ELF previews also include up to 16 named, sized `STT_FUNC` symbols from dynamic `SHT_DYNSYM` and static `SHT_SYMTAB` tables, provided each symbol maps fully inside a file-backed executable `PT_LOAD` range; stripped or otherwise unnamed functions are not discovered. Thin Mach-O previews also include up to 16 named `N_SECT` symbols in `__text`; because nlist stores no function sizes, each preview is bounded by the next symbol address or the section end, not a verified function boundary.
- [x] Bounded Java class-file parsing and JVM bytecode flow inspection: validates the constant pool and references, reports class version/name/superclass/interfaces, fields, methods, attributes and SourceFile; decodes bounded method instructions, branch targets, basic blocks, constant-pool-backed call-site hints, a bounded same-class symbolic call graph for matching Methodref/InterfaceMethodref declarations, and JVM exception tables with instruction-boundary validation and exceptional CFG edges, then emits a best-effort Java-like pseudocode preview for supported instruction patterns. No JVM code is executed. Display lists are capped; valid `tableswitch`, `lookupswitch` and `wide` instructions are decoded, while malformed or truncated encodings are rejected. Basic-block reachability is computed from bytecode offset 0 across modeled normal and conservative exception edges; blocks outside that bounded CFG are marked unreachable.
- [x] Decompilation of managed .NET assemblies to C# using the ILSpy engine.
- [ ] Full Java/Kotlin and Python source reconstruction, bytecode verification and complete native decompilation; experimental pseudocode previews are not full decompilers.
- [x] Heuristic source review with rule IDs, line numbers, evidence excerpts and recommendations.
- [x] C# source analysis uses Roslyn ASTs, compiler-derived CFGs and bounded semantic interprocedural binding. Roslyn resolves overloads, named arguments, typed receivers, accessible `using static` calls and source methods across types within the same file. A single-candidate exact-arity positional fallback is allowed only when a host type is missing; findings from it are `Low confidence`. Ambiguous/unresolved and dynamic calls, virtual/abstract/override dispatch, reduced extension methods and `ref`/`out`/`in` arguments are skipped rather than guessed. Selected request members, `Console.ReadLine`/`Console.In.ReadLine` and `Environment.GetCommandLineArgs` are input sources only when those identifiers are not shadowed by a parameter, local, type member or using alias; request `getParameter` patterns are also recognized. Ordinary methods named `input` or `ReadLine` are not sources. A separate `CSharpProjectCallGraphAnalyzer` compiles only an explicitly supplied source set (up to 128 files, 8 MiB per file and 32 MiB total) and links compiler-selected non-virtual calls across those files. Ambiguous, unresolved, dynamic, virtual and external calls remain separately marked rather than guessed. CSharpProjectSourceAnalyzer additionally propagates taint across explicitly supplied files through direct non-virtual calls, named arguments and returned values, and carries explicit this.Member state only through a compiler-bound same-type this.Method() call (including partial classes); project-file/NuGet discovery, general object/alias/property tracking and general sanitizer modeling remain unsupported.
- [x] Explicit-source-set cross-file C# taint propagation through direct non-virtual calls, named arguments and returned values.
- [ ] Broader project semantics, source-language AST/CFG frontends, object-field flow and API-specific sanitizer models.
- [ ] Isolated disposable-VM dynamic-analysis lab.
- [ ] Network and system-activity monitoring inside the VM.
- [x] JSON and standalone HTML report export.
- [ ] Evidence-grounded AI assistant.
- [x] ZIP/JAR/APK metadata listing with path-traversal and high-compression warnings. Classic ZIP and ZIP64 entry counts are preflighted before `ZipArchive` materializes the central directory; root and nested containers are subject to the 10,000-entry budget. Nested containers are inspected in bounded memory (depth 2, 32 containers, 4 MiB per nested archive, 32 MiB total), and Java `.class` entries are parsed under 64-class / 4 MiB-per-class / 32 MiB-total limits; no entries are written to disk or executed. JAR/ZIP scans also resolve exact cross-class symbolic calls when the target class and method are unique in the same archive scope (up to 16,384 call sites and 2,048 edges); duplicate names, inheritance and runtime dispatch are not guessed.

## Supported application languages

- Russian
- Spanish
- American English (English — United States)
- French
- Italian

Java class files have bounded structural parsing, instruction listings, per-method basic blocks, exception handlers, same-class symbolic call edges and an experimental Java-like pseudocode preview. The call graph links only exact owner/name/descriptor matches to methods declared in the analyzed class; external/inherited/dynamic targets remain unresolved, and virtual dispatch may override a declared target. The preview is not original source, is not guaranteed to compile, and does not replace a Java/Kotlin decompiler or bytecode verifier. The CFG marks blocks not reached from offset 0 through its modeled normal and conservative exception edges; this is a bounded static result, not verifier-level proof. Python `.pyc` files receive bounded code-object parsing for CPython 3.11–3.13, a CPython 3.11 wordcode/CFG view and an experimental Python-like pseudocode preview. CPython 3.12/3.13 have version-matched base opcode-name listings with raw operands only; their semantic CFG, exception handling, pseudocode, bytecode verification and full source reconstruction remain future work.

## Multi-language architecture

The desktop application and shared core are currently written in C#/.NET. Umveil is not limited to C# as an implementation language: individual analyzers and decompilers can be built in C++, Rust, Python, Java, Go, or other languages and connected through external-tool adapters with structured data exchange.

The language used to implement an Umveil module is separate from the languages of the programs being analyzed. Support for each target format will be added through a dedicated engine and marked as implemented only after it has been tested.

Planned directions include Java/Kotlin source decompilation, full Python source reconstruction, fuller native C/C++/Rust/Go pseudocode recovery, and other formats.

## Technologies

- C# and .NET 10.
- Rust (cdylib) for bounded parallel string extraction and PE structural security triage; C# provides managed fallbacks for both modules.
- WPF for the Windows desktop interface.
- Umveil.Core library for analysis logic.
- ICSharpCode.Decompiler (ILSpy) for .NET decompilation.
- Iced for native x86/x64 instruction decoding and formatting.
- Modular architecture with interfaces for future analysis and decompiler engines.

## Run locally

On Windows, the easiest way to build is to double-click build.bat in the repository root. It checks for the .NET 10 SDK, restores NuGet packages, and builds the Release configuration. When Rust stable (Cargo) is installed, the script also builds the native engine; otherwise Umveil uses its C# fallback.

You can also run these commands manually in PowerShell:

```powershell
dotnet restore .\Umveil.sln
dotnet build .\Umveil.sln -c Release
dotnet run --project .\src\Umveil.App\Umveil.App.csproj
```

## Decompilation notes

The first decompiler supports managed .NET assemblies (typically EXE and DLL files with a structurally valid, file-backed CLR header and `BSJB` metadata-root prefix). Decompiled C# is a reconstructed representation of IL, not a guaranteed exact copy of the original source project. Input files are limited to 128 MiB.

## Security principles

1. Initial inspection is read-only and never executes the analyzed file.
2. Parsers treat file contents as untrusted input and validate bounds before reading.
3. Decompilation is separate from program execution.
4. Dynamic analysis will only be added through an isolated virtual machine or an equivalent sandbox.
5. Scanner findings will include evidence and a confidence level. A heuristic match will not be presented as a confirmed vulnerability.

See the [architecture overview](docs/ARCHITECTURE.md) and the [Phase 1 acceptance checklist](docs/PHASE_1.md).


## Implemented analysis workflows

- [x] Heuristic source-code review for C#, Java, Kotlin, Python, JavaScript/TypeScript, Go, Rust, C/C++, PowerShell, PHP, Ruby, Swift, SQL and shell scripts. Findings carry a rule ID, severity, line, evidence excerpt, confidence and recommendation.
- [x] ZIP/JAR/APK central-directory listing with path-traversal and extreme-compression warnings; candidate nested ZIP/JAR/APK-like archives are inspected in bounded in-memory buffers (depth 2, max 4 MiB per nested archive and 32 MiB total).
- [x] Offline JSON and standalone HTML reports covering file metadata, PE structures, imports/exports, API indicators, source findings, archive entries and notes.
- [x] English, Russian, Spanish, French and Italian UI language selection.

The source scanner reads files up to 8 MiB and 250,000 lines. C# intraprocedural/interprocedural analysis uses Roslyn symbols to bind selected overloads, named arguments, typed receivers and accessible `using static` calls; ambiguous, dynamic, virtual and by-reference calls are not guessed. For an explicitly selected set of `.cs` files, `CSharpProjectSourceAnalyzer` also propagates taint across direct non-virtual calls through by-value arguments and return values. Findings retain the sink source path and sink-relative line. The Source Review UI supports multi-select file analysis (up to 128 files, 8 MiB per file and 32 MiB combined). It does not crawl directories or evaluate `.csproj`/NuGet references; only explicit `this.Member` state through a bound same-type `this.Method()` call is propagated; general field/property semantics, object identity, aliasing and broad sanitizer models remain limited. Python `.py` files now use a bounded AST-style subset frontend for selected input-to-process/evaluation/SQL flows, direct local-function calls, branch joins, selected return-value propagation, f-strings and dictionary values; Java, Kotlin, JavaScript/TypeScript, PHP, Go and PowerShell still use bounded line-oriented flow analysis. Findings require manual review and do not prove exploitability.

## Remaining roadmap

Mach-O load-command, segment, section and symbol tables are currently detailed for the first valid slice of a universal file. `LC_SYMTAB` nlist32/nlist64 entries and string-table ranges are bounds-checked; display is capped at 8,192 symbols and 16 MiB of string data. Entry-point mapping uses `LC_MAIN`; saved CPU state in `LC_UNIXTHREAD`, dyld export tries and chained fixups are not decoded. Code-signature blobs are not cryptographically verified.

- [ ] Full parsers, control-flow/data-flow analysis and interprocedural call graphs.
- [ ] Full Java/Kotlin source decompilation and full Python source reconstruction. Bounded CPython code-object parsing for 3.11–3.13 and a 3.11 wordcode/CFG/pseudocode preview are already implemented; version-matched opcode-name listings for 3.12/3.13 are now supported; semantic CFG, exception handling, pseudocode and full source reconstruction remain future work.
- [ ] Full native C/C++ decompilation with reliable function recovery, type inference, data-flow and structured control-flow reconstruction. Current C-like output is an experimental, bounded preview.
- [x] Dynamic ELF relocation inspection through `PT_DYNAMIC` tags `DT_REL`, `DT_RELA` and `DT_JMPREL`, including bounded table mapping, REL/RELA decoding and dynamic-symbol name resolution when available. Relocations are reported, not applied; full architecture-specific semantics remain out of scope.
- [ ] A separately provisioned disposable VM lab with snapshots and isolation validation.
- [ ] Opt-in VM network telemetry and system-event collection.
- [ ] Evidence-grounded AI explanations. No cloud/API assistant is included yet.

Dynamic analysis is not performed on the Windows host. Do not manually execute unknown samples.


## Phase 4 progress — semantic C# data-flow and instance aliases

C# data-flow recognizes System.Diagnostics.Process.Start only when Roslyn resolves the fully qualified framework type and its containing assembly matches the runtime System.Diagnostics.Process assembly. Taint is checked in the string fileName parameter, including named arguments; a value tainted only in the separate arguments parameter is not reported as a fileName flow. Source-defined types that shadow either the simple name or the full System.Diagnostics.Process name are excluded.

The C# interprocedural flow pass, used by both single-file analysis and explicitly selected project source sets, carries explicitly this-qualified field/property state through same-type calls on this or a bounded local alias chain initialized from this (for example, self = this; alias = self; alias.Method()). Roslyn must bind the receiver to a local variable whose initializer chain resolves to this; the alias is rejected if it is reassigned or passed by ref/out before the call. The behavior, including a cross-file partial-class case, was validated by successful CI run #507; both native and managed-fallback self-test legs passed. Arbitrary object/heap aliases, aliases passed through parameters, object construction and general alias analysis remain unsupported. ProcessStartInfo support is limited to a direct local's FileName assignment in the same callable; it does not cover Arguments taint, object initializers, fields/properties holding the object or cross-method object mutation. Broader process-launch API coverage is still incomplete.


Python source review now uses the bounded AST-style subset frontend for `.py` files. It tracks selected input flows through assignments, branch joins, direct local-function calls/returns, safe string transformations, f-strings and dictionary values into selected process/evaluation/SQL sinks. It never executes Python; the scan note describes parser scope and partial results. This is not a full Python parser, complete CFG or source decompiler.


## Python source analysis — bounded AST frontend

Python `.py` files now use a dedicated C#-implemented, non-executing AST-style frontend instead of the previous line-oriented taint-flow pass. The validated baseline tracks request/environment input into subprocess and SQL sinks, joins branch states, follows direct local-function arguments, handles common string transformations, f-string expressions and dictionary values, and ignores command/eval examples inside comments and ordinary strings. Static process and dynamic-evaluation calls are emitted from parsed call expressions. The parser reports partial analysis when it reaches unsupported syntax or a configured resource bound.

The frontend is a deliberately bounded grammar subset, not a full CPython parser. Class-method dispatch, comprehension semantics, general import/scope resolution, arbitrary heap/object aliases, broad decorator semantics and full async semantics are not yet modeled. The additional regression set for eval propagation, reassignment kills, named local-call arguments and top-level import aliases is still undergoing CI validation.
