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
| Local source-to-sink flow | C# via Roslyn syntax trees; Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go and PowerShell via a bounded line-oriented pass | **Partial**. Selected request/interactive-input sources, simple aliases and selected process/evaluation or SQL sinks are tracked. |
| Same-file interprocedural argument/return flow | C# only, via Roslyn syntax trees and SemanticModel | **Partial**. Roslyn binds call sites to exact source declarations, so overload selection, named arguments, typed receivers, using-static calls and calls across types in the same file are supported. The analyzer skips ambiguous/unresolved and dynamic calls, virtual/abstract/override dispatch, reduced extension methods and ref/out/in arguments rather than guessing. If a missing host-framework type prevents a full bind but Roslyn leaves exactly one same-file candidate, it uses only exact-arity positional/by-value mapping to a source declaration with no optional/params parameters; that finding is marked Low confidence. Sources remain limited to selected request members, unshadowed Console.ReadLine/Console.In.ReadLine, unshadowed Environment.GetCommandLineArgs and request getParameter patterns. Parameters, locals, type members or using aliases named Console/Environment prevent those identifiers from being treated as system APIs. Limits: 512 method declarations, call depth 8, 2,048 expansions per file and unseeded no-argument helper depth 2. Cross-file/project resolution, general object-field tracking, dynamic dispatch and general sanitizer models are not implemented. |
| Source AST / CFG analysis | C# via Roslyn syntax trees and compiler-derived CFG; other source languages use bounded line-oriented passes | **Implemented for C# only**. Basic blocks, conditional/fall-through successors and source-line spans are included in reports. This is not cross-language or project-wide CFG analysis. JVM/CPython/native CFGs are separate bounded bytecode/native views. |
| Full interprocedural call graph | No complete project-wide graph | **Not implemented**. Existing call references are bounded and format-specific. |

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
