# Архитектура Umveil

## Цель

Создать модульную Windows-платформу для исследования файлов и программ. Каждый анализатор должен быть независимым, иметь ограниченный контракт и возвращать структурированные результаты.

Актуальные границы форматов и анализаторов сведены в [матрицу поддержки](SUPPORT_MATRIX.md). Критерии и дорожная карта: [Phase 2](PHASE_2.md), [закрытие Phase 3](PHASE_3.md) и [план Phase 4](PHASE_4.md).

## Слои

### Umveil.App

WPF-интерфейс. Отвечает за выбор файлов, drag-and-drop, отображение результатов и управление сценариями пользователя. Не содержит низкоуровневых парсеров.

### Saved UI preferences

The Settings page persists the selected language, theme (`aero`, `dark`, `classic`), accent color, workspace scale and sidebar width in `%LOCALAPPDATA%/Umveil/settings.json`. Each setting change is saved through a temporary file followed by an atomic replacement. Older settings files containing only the language remain supported. Invalid or unsupported values fall back to safe defaults. The code editor and diagnostic terminal intentionally retain dark surfaces in every theme.

### Umveil.Core

Общие модели и сервисы:

- сведения о файле;
- распознанный формат и уровень уверенности;
- метаданные PE;
- результаты анализа и находки;
- сервисы декомпиляции и контракты для будущих анализаторов.

## Реализованные модули

### File Analyzer

- Читает файл в режиме только чтения.
- Рассчитывает SHA-256.
- Определяет несколько форматов по сигнатурам.
- Для Windows PE извлекает архитектуру, подсистему, точку входа, таблицу секций, импорты и экспорты.
- Для ELF32/ELF64 извлекает ABI, архитектуру, тип файла, точку входа, секции, program headers, DT_NEEDED-зависимости и динамические символы, поддерживает little-endian и big-endian.
- Для Mach-O32/64 разбирает thin и fat/universal-контейнеры, CPU-архитектуры срезов, load commands, сегменты, секции и точку входа `LC_MAIN`.
- По именам импортов формирует объясняемые API-сигналы: запуск процессов, работа с памятью других процессов, сеть, реестр, службы и anti-debug.
- Считает PE управляемой .NET-сборкой только после проверки файлового отображения CLR header и полного ограниченного metadata root: сигнатуры `BSJB`, завершённой и выровненной version string, списка потоков с уникальными именами, корректными выровненными диапазонами без пересечений и обязательного потока таблиц `#~` или `#-`.

### ELF inspection

`ElfInspector` parses ELF32 and ELF64 headers in both little-endian and big-endian byte order. It reports the OS ABI, file type, machine architecture, entry point, section headers and program headers. The parser applies table-size and file-range bounds, limits displayed records, and never loads or executes the inspected image.

ELF structural review reports writable/executable load segments or sections, executable-stack requests, segment file-size inconsistencies, out-of-file ranges, malformed header tables and entry points outside parsed executable load segments. These are triage findings, not a malware verdict or proof of exploitability. Extended ELF section counts, program-header counts and section-name-table indexes are resolved through section header zero; parsing remains bounded to 4,096 sections and 1,024 program headers.

The ELF dynamic inspector reads DT_NEEDED dependencies and dynamic symbols. It maps virtual addresses only through file-backed PT_LOAD ranges, validates dynamic string-table bounds, prefers a validated SHT_DYNSYM section when available, and can fall back to DT_SYMTAB with symbol counts derived from DT_HASH or bounded DT_GNU_HASH traversal. Dynamic entries, strings, hash traversal and displayed symbols all have explicit limits.

A section-based pass decodes SHT_REL / SHT_RELA entries when section headers are complete. It validates file ranges and entry widths, follows sh_link to the linked symbol and string tables, and follows sh_info to the target section. A second pass also reads dynamic relocation tables exposed by PT_DYNAMIC: DT_REL, DT_RELA and DT_JMPREL. Dynamic virtual ranges are mapped only through file-backed PT_LOAD segments, entry sizes are checked, and symbol names are resolved through DT_SYMTAB / DT_STRTAB when available. Both passes share an 8,192-row display cap. RELA signed addends are displayed; REL addends remain marked in-place. Relocations are inspected but never applied to the image. Common i386, x86-64, ARM, AArch64 and RISC-V relocation IDs are named; other IDs remain numeric.
### Mach-O inspection

`MachOInspector` reads thin Mach-O32/Mach-O64 images in little-endian and big-endian byte order and fat32/fat64 universal containers. It validates the complete fat architecture table, slice ranges and overlap, then inspects up to 32 listed slices. The summary includes CPU type/subtype, architecture, class, endianness, file type, file offset/size and load-command, segment and section counts.

For the first valid slice, the parser reads bounded load commands, `LC_SEGMENT` / `LC_SEGMENT_64` and their section records, `LC_LOAD_DYLIB` family names, `LC_RPATH`, `LC_UUID`, build-version commands, code-signature data location metadata and `LC_SYMTAB`. nlist32/nlist64 entries are decoded in the slice byte order; the full declared symbol and string-table ranges are validated, while display is capped at 8,192 symbols and a 16 MiB string-table prefix. Symbol names are read only when their offset falls inside the bounded prefix and a NUL terminator is found within 4 KiB. `LC_MAIN` file offsets are mapped to virtual addresses through file-backed segments. For universal binaries, the detailed command/segment/section/symbol grids currently describe the first valid slice; the slice table lists all successfully parsed slices.

The parser validates the declared command area before applying limits (8,192 commands, 16 MiB command area, 1 MiB per command, 1,024 displayed segments and 8,192 displayed sections). Segment and section file ranges are checked against their slice, and virtual-address overflow is reported in notes. Each section is also checked against its parent segment: the section segment-name field must match the enclosing load command, and non-empty virtual and file-backed section ranges must fit inside that segment's corresponding ranges. `LC_CODE_SIGNATURE` data offsets and sizes are also checked against the containing slice; empty or out-of-slice blobs are reported as malformed metadata. This does not parse the signature superblob or cryptographically verify a signature. This is structural inspection only: `LC_UNIXTHREAD` register state, dyld export tries, chained fixups and Objective-C/Swift metadata are not decoded, and code-signature blobs are not cryptographically verified. The `LC_SYMTAB` view is bounded and does not parse indirect-symbol tables from `LC_DYSYMTAB`. The `CAFEBABE` overlap with Java class files is disambiguated by validating the fat-architecture table and known CPU types.

### Java class-file inspection

`JavaClassInspector` parses JVM class files as untrusted byte streams without defining or executing a class. It validates the magic, version fields, all supported constant-pool tags (including two-slot Long/Double entries), constant-pool references, class/superclass/interface indexes, member names and descriptors, and attribute bounds. Modified UTF-8 strings are decoded according to the class-file encoding rather than treated as ordinary UTF-8.

The parser reports class access flags, superclass, interfaces, bounded field and method lists, constant-pool tag counts and a bounded constant-pool view. It reads method `Code` attributes, validates code and exception-table ranges, and decodes instruction boundaries (including `tableswitch`, `lookupswitch` and `wide`). For methods within the 16 KiB flow-analysis limit, it emits bounded instruction listings, branch targets, basic blocks and successor edges. Invoke instructions are linked to validated constant-pool method references as call-site hints; `invokedynamic` remains a bootstrap-linked hint, not a resolved runtime target. A separate bounded same-class symbolic call graph links `Methodref` / `InterfaceMethodref` entries only when the owner equals the analyzed class and both method name and descriptor match a declared method. When these class files are inspected as a JAR/ZIP set, `ArchiveInspector` additionally resolves cross-class symbolic edges only when the target class is unique within the same archive scope and declares the exact owner/name/descriptor. Static/special calls are marked as same-class symbolic targets; virtual/interface edges explicitly note that runtime dispatch may override the declared target. External and inherited targets remain unresolved; `invokedynamic` stays a bootstrap hint, and virtual/interface edges are symbolic only because runtime dispatch may override the target. Archive graph limits are 64 parsed class entries, 16,384 examined call sites and 2,048 displayed edges; duplicate class names within a scope are treated as ambiguous, and classes in a nested archive cannot satisfy references from its parent archive. Class attributes such as `SourceFile` and `BootstrapMethods` are summarized. Display lists are capped; the parser still validates the complete constant pool and declared member structures. Class files larger than 128 MiB are not parsed.

A bounded pseudocode preview is also generated for supported instruction patterns using a conservative operand-stack approximation. It can render common constants, local variables, arithmetic, fields, calls, branches and returns. `Fieldref` operands are resolved to owner/name/descriptor for supported field access instructions; `CONSTANT_Class` references are resolved for supported `new`, cast, type-test and `multianewarray` instructions. Unsupported stack effects reset the expression model and are shown as comments; the output is explicitly Java-like pseudocode, not compilable or original source.

This is structural inspection and partial per-method control-flow recovery, not a full Java decompiler, verifier or complete call graph. It does not reconstruct Java/Kotlin source, resolve `invokedynamic` bootstrap semantics, verify stack-map frames, resolve virtual dispatch or prove bytecode validity. Legacy `jsr/ret` subroutine edges are not fully reconstructed. Exception table entries are exposed as per-method handler records in the WPF panel and HTML reports. Protected ranges and handler offsets must land on instruction boundaries (the exclusive range end may equal the code length), and catch types are resolved through the constant pool. The per-method CFG also emits exceptional edges from protected basic blocks to handler blocks, marked as `EXC->blockIndex` in successor lists. A bounded reachability pass starts at bytecode offset 0 and follows modeled normal and conservative exceptional edges; blocks outside this graph are marked unreachable in the WPF view and HTML report. Since exception edges conservatively connect protected blocks to handlers and legacy `jsr/ret` subroutines remain incomplete, this is a static CFG estimate rather than verifier-level proof. Malformed or truncated structures are reported as a damaged class-file candidate. JSON/HTML reports and the WPF structure panel expose the parsed metadata, pseudocode preview, instruction listing, blocks, call-site hints, exception handlers and the bounded same-class symbolic call graph.

### CPython .pyc header and code-object inspection

`PythonBytecodeInspector` implements a bounded, read-only reader for the modern 16-byte PEP 552 `.pyc` header (CPython 3.7 and newer). It validates the four-byte magic signature, the allowed flag bits and the relationship between the hash-based and source-check flags. It reports the magic number/version mapping, timestamp and source size or the embedded source hash, and checks that the first marshal object has the code-object type marker (with or without `FLAG_REF`).

A separate custom marshal reader decodes the code-object layout used by CPython 3.11, 3.12 and 3.13. It uses explicit limits: 32 MiB maximum marshal payload, 8 MiB per byte/string object, 100,000 objects/references, 65,536 container entries, depth 64, 256 displayed code objects and 8,192 displayed instructions. It supports primitive values, strings/bytes, tuples, lists, dictionaries, sets, object references and nested code objects. Code-object metadata includes argument counts, stack size, flags, source filename, qualified name, first line, bytecode bytes, constants, names and local-variable names.

The base opcode table and 2-byte wordcode disassembly are versioned: CPython 3.11 magic 3495 receives the semantic decoder, while the 3.12 and 3.13 release tables provide opcode names and raw numeric operands only. Specialized, instrumented and compiler-only pseudo-opcodes are not treated as ordinary on-disk instructions.

Only CPython 3.11 receives CFG/exception-table interpretation and the Python-like pseudodecompiler. CPython 3.12 and 3.13 bytecode views deliberately omit CFG and pseudocode until their jump, cache, operand and exception semantics are implemented and differentially tested. The 3.12/3.13 maps retain an unknown numeric opcode as an `UNKNOWN` entry with its raw argument rather than guessing. For CPython 3.11, the instruction stream is also partitioned into bounded basic blocks. Leaders are derived from the entry point, in-range branch destinations and instructions following branch/terminal instructions; successors are emitted for conditional, unconditional and fall-through paths. Out-of-range or non-instruction branch targets are omitted with an inspection note. The 3.11 `co_exceptiontable` is decoded as bounded four-field entries using CPython's 6-bit varint representation (start code-unit offset, protected length, handler code-unit offset, and packed stack-depth / push-lasti bits). Offsets are converted to byte offsets, ranges are checked against the code length, and complete instruction views validate start, exclusive end and handler target against decoded instruction boundaries. The WPF panel and HTML report expose the per-code-object handler entries; protected basic blocks receive exceptional CFG edges marked `EXC->offset`. For a complete instruction listing, a bounded reachability pass starts at bytecode offset 0 and follows modeled normal and conservative exceptional edges; blocks outside that graph are marked unreachable in the WPF view and HTML report. If the instruction listing is truncated by the instruction budget, reachability is left unknown rather than treating undisplayed successors as dead code. If the instruction listing is truncated, boundary validation and exceptional-edge emission are explicitly marked as partial rather than treating an undisplayed offset as malformed. Call-site hints are generated for `CALL` and `CALL_FUNCTION_EX` when a nearby global/name/attribute load can be identified. These hints are deliberately low-confidence: they do not resolve imports, aliases, function objects, dynamic dispatch or cross-function edges, and must not be treated as a complete call graph.

`PythonPseudoDecompiler` emits a bounded Python-like preview for supported CPython 3.11 instruction patterns. It uses an approximate expression stack for constants, names, local variables, arithmetic, comparisons, collections, calls, imports, branches and returns. At control-flow boundaries and unsupported stack operations it clears inferred stack state and emits an explicit comment instead of inventing an expression. Output is limited to 12 KiB / 384 lines per code object and 64 KiB per .pyc file. This is not original source reconstruction, may not compile and is not bytecode verification. It does not reconstruct structured loops, source-level try/except syntax, exact comprehensions, decorators, source formatting or other high-level constructs; exception support is limited to the bytecode handler table and CFG edges described above.

For CPython 3.12/3.13, the version-matched base opcode tables provide instruction names and raw numeric operands, including retained unknown opcodes; no CFG, call-site, exception-table interpretation or pseudocode is emitted until their jump, cache, operand and exception semantics are implemented and differentially tested. Relative jump targets and common constant/name/local operands are resolved for CPython 3.11, and nested code objects are listed.

The payload is never passed to a Python runtime, `marshal.loads`, `pickle` or any execution engine. The parser treats every value as untrusted and rejects malformed structures. Python documents marshal as version-dependent and not safe against malformed or malicious input; see the [official marshal documentation](https://docs.python.org/3/library/marshal.html) and [CPython's PEP 552 header validation](https://github.com/python/cpython/blob/main/Lib/importlib/_bootstrap_external.py). Unknown magic values are shown numerically rather than assigned an unsupported interpreter version.

### .NET Decompiler

Для восстановления C# из управляемых .NET-сборок используется библиотека ICSharpCode.Decompiler из проекта ILSpy.
For managed .NET decompilation, `DotNetDecompiler` opens the input read-only, loads a bounded snapshot of at most 128 MiB through `BoundedFileReader`, and gives ILSpy a stream-backed `PEFile`. When the UI supplies the SHA-256 captured during initial analysis, the decompiler verifies the exact snapshot bytes with a fixed-time hash comparison before passing them to ILSpy. The UI also rechecks the on-disk file after decompilation and before export. The resolver still uses the source assembly's directory and detected target framework; ILSpy does not reopen the main assembly path, and no target code is executed. The UI passes cancellation tokens to decompilation and native disassembly and cancels these operations when a different file is selected or the window closes; cancellation is handled separately from analysis errors.

- Выводит декомпилированный C# для всей сборки.
- Результат можно просмотреть в приложении и сохранить в файл .cs.
- Декомпиляция работает с метаданными и IL и не запускает исследуемую программу.
- Перед передачей снимка в ILSpy сверяется SHA-256 с хешем исходного анализа; приложение также повторно проверяет файл после декомпиляции и перед экспортом.
- Для ограничения потребления ресурсов установлен максимальный размер входного файла 128 MiB.
- Результат является восстановленным представлением, а не гарантированно исходным кодом автора. Имена и структура могут быть потеряны из-за оптимизаций, обфускации или отсутствующих метаданных.

## Многоязычные движки

C#/.NET остаётся основой настольного приложения и общего ядра, но не является обязательным языком для каждого анализатора.

Внешние движки могут быть написаны на C++, Rust, Python, Java, Go или другом языке. Umveil будет подключать их через адаптеры: адаптер отвечает за проверку доступности инструмента, безопасную передачу аргументов без shell-интерпретации, ограничение времени выполнения и преобразование результатов в общие модели Umveil.

Это позволяет использовать подходящий инструмент для конкретного формата, а не переписывать его на C#. Версия, лицензия, путь установки и ограничения каждого внешнего движка должны быть задокументированы.

Планируемые направления:
- Java/Kotlin — декомпиляция JVM bytecode и Android-пакеты; структурный парсер Java class уже реализован.
- Python — bytecode и восстановление доступного исходного представления.
- C/C++/Rust/Go — нативный анализ и декомпиляция.
- JavaScript/TypeScript — анализ исходников и пакетов.

Перечень выше — план поддержки, а не заявление о том, что все эти декомпиляторы уже реализованы.

### Static API indicators

Реализован первый эвристический слой по таблице импортов PE. Правила сопоставляют импортируемые API с категориями поведения и уровнем ручного внимания (`REVIEW` или `NOTICE`). Каждый сигнал содержит DLL, имя функции и объяснение. Импорт указывает на наличие записи в таблице, но не доказывает вызов функции, достижимость кода или вредоносность файла. API, загружаемые динамически через `LoadLibrary`/`GetProcAddress`, этим слоем не обнаруживаются.

### Native x86/x64 disassembly

Разбор заголовков и таблиц PE выполняет `PeInspector` на C#. Структурную проверку безопасности выполняет `PeSecurityAnalyzer`: при наличии `umveil_native.dll` метаданные секций передаются через C ABI в Rust-модуль `pe_security`; при недоступности DLL, ошибке ABI или некорректном JSON используется управляемая C#-реализация. Проверяются флаги ASLR, DEP/NX и CFG, сочетание прав записи/исполнения у секций, RVA точки входа, пересечения и выход raw-диапазонов за пределы файла, `SizeOfHeaders`, security directory и trailing overlay. Число секций ограничено 96, число находок — 128. Это triage-сигналы, а не подтверждение вредоносности; отсутствие встроенного сертификата не исключает внешнюю catalog-подпись.

Для нативных PE-файлов добавлен ограниченный линейный дизассемблер на базе Iced. Он отображает инструкции с файловых байтов точки входа и экспортированных функций в исполняемых секциях x86/x64. Входной файл ограничен 128 MiB, число целевых адресов, байтов и инструкций ограничено; перед запуском проверяется SHA-256 из первоначального анализа. Файл читается как данные и не загружается в процесс.

The x64 PE exception directory (data-directory index 3) is also read as a bounded `RUNTIME_FUNCTION` table. A record is accepted only if its non-empty begin/end RVA range fits both an executable section's declared `VirtualSize` (or `SizeOfRawData` when `VirtualSize` is zero) and the file-backed raw bytes, and its referenced `UNWIND_INFO` header is aligned and structurally checked for supported versions/flags, prologue/frame fields, and bounded unwind-code plus handler/chain trailer data. Scanning is capped at 16,384 records. Accepted internal function starts become separate analysis targets and decoding is clipped to each function's end RVA; the total target count is capped at 64 and each target at 0x800 bytes / 512 instructions. This improves function boundaries but does not decode unwind opcodes or recover full function semantics; invalid or unsupported records are skipped.

Для ELF32/ELF64 и тонких Mach-O x86/x64 добавлен отдельный `PortableNativeDisassembler`. Он повторно проверяет SHA-256, сопоставляет точку входа с файловыми байтами исполняемого `PT_LOAD` или сегмента Mach-O, учитывает `LC_MAIN`, ограничивает вход 128 MiB, окно кода 4 KiB и 512 инструкций. Для ELF он находит до 16 именованных функций `STT_FUNC` с ненулевым размером из динамической `SHT_DYNSYM` и статической `SHT_SYMTAB` таблиц, если диапазон полностью помещается в файловую часть исполняемого `PT_LOAD`; stripped-функции и функции без имён не восстанавливаются. Для тонкого Mach-O он также просматривает до 16 именованных `N_SECT`-символов в `__text`. Так как nlist не хранит размер функции, граница каждого такого фрагмента выводится по следующему символу в той же секции или по концу секции; это ограниченный просмотр цели по символу, а не подтверждённая граница функции. На выходе указывает адреса вызовов и переходов и строит частичный CFG базовых блоков по прямым целям и fall-through-рёбрам внутри окна. Косвенные цели остаются неразрешёнными; оценка достижимости не является доказательством мёртвого кода, поскольку линейный проход может включать встроенные данные. Big-endian ELF, universal Mach-O и архитектуры, отличные от x86/x64, остаются только на уровне структурного разбора.

Это не декомпиляция в C/C++ и не полноценный анализ графа управления: дизассемблер не восстанавливает типы, классы, переменные, комментарии или точные границы функций. В конце листинга прямые/косвенные вызовы выводятся отдельно от условных и безусловных переходов. Для каждого ограниченного декодированного диапазона строится частичный CFG: выделяются базовые блоки, прямые цели и fall-through-рёбра. Для полностью декодированных x64-диапазонов `RUNTIME_FUNCTION` без косвенных переходов, внешних целей прямых переходов и необработанных unwind-handler также вычисляется достижимость от входа функции; недостижимые блоки помечаются как `Unreachable`. Если границы функции не подтверждены, листинг усечён или присутствует неразрешённый поток управления, такие блоки помечаются как `Unknown`. Байты после `RET` могут быть встроенными данными, поэтому результат описывает смоделированный статический CFG и сам по себе не доказывает, что байты являются мёртвым кодом. Дополнительно формируется ограниченный граф прямых вызовов: адрес назначения связывается с функцией только при точном совпадении с началом точки входа, экспорта или найденной RUNTIME_FUNCTION. Косвенные вызовы и цели вне известных начал остаются неразрешёнными; это не полный межпроцедурный call graph. Цели вне декодированного диапазона показываются как внешние; переходы на середину инструкции не создают ребро к блоку. Дополнительно выводится экспериментальный C-подобный псевдокод для ограниченного набора операций перемещения, арифметики, сравнений, вызовов, переходов и возвратов; неподдерживаемые инструкции остаются комментариями с ассемблером. Регистры, флаги и адреса памяти сохраняются явно. Это не полный CFG/call graph и не восстановление исходного кода. Линейное декодирование может интерпретировать недостижимые байты или данные внутри исполняемой секции как инструкции; блоки после return/безусловного перехода могут быть недостижимыми продолжениями линейного прохода. Полноценный native decompiler с восстановлением структурированных циклов, типов, переменных, прототипов и выражений остаётся отдельной задачей.

## Будущие модули

- **Other decompiler adapters** — подключение движков для Java, Python bytecode, native PE и других форматов.
- **Full static analysis** — AST, intraprocedural and interprocedural data flow, compiler-bound call analysis and expanded configuration review. C# now has a bounded explicit-source-set API for cross-file taint; cross-language AST/CFG frontends, field/property state, broad sanitizer models and complete runtime dispatch remain future work.
- **Runtime lab** — запуск только внутри изолированной виртуальной машины.
- **Network monitor** — DNS, соединения, адреса и доступные метаданные сетевого трафика.
- **AI assistant** — объяснение результатов с привязкой к конкретным доказательствам.
- **Call graph** — полноценный project-wide interprocedural graph для .NET и native кода; сейчас доступны bounded same-file semantic C# flow and limited native call references.
- **Bytecode CFG** — JVM per-method basic blocks and call-site hints are available; Python CFG currently targets CPython 3.11. Cross-method call resolution and data-flow are still future work.

## Поток первичного анализа

1. Пользователь выбирает файл или перетаскивает его в приложение.
2. FileAnalyzer открывает файл только для чтения.
3. Рассчитывается SHA-256 и читается небольшой заголовок.
4. Format detection проверяет сигнатуры форматов.
5. Для PE-файла PeInspector проверяет DOS/PE/COFF/Optional Header, секции и безопасно отображает RVA в диапазоны файла.
6. Извлекаются ограниченные по количеству записи таблиц импортов и экспортов; некорректные ссылки пропускаются.
7. Результат возвращается в UI как обычная модель данных.
8. Если подтверждены отображаемый CLR header и metadata root `BSJB`, пользователь может вручную запустить декомпиляцию .NET-сборки.

## Границы определения форматов

Для PE, ELF и Mach-O выполняется ограниченный структурный разбор. Mach-O дополнительно показывает ограниченный список символов из LC_SYMTAB (nlist32/nlist64); dyld export trie, chained fixups и криптографическая проверка подписи пока не реализованы. JavaClassInspector валидирует структуру JVM class-файлов и показывает constant pool, поля, методы, атрибуты и границы инструкций; Java-подобный псевдокод остаётся экспериментальным. Python .pyc bytecode и его псевдокод также являются ограниченным экспериментальным представлением, а не восстановлением исходника.

## Точность определения языка

Расширение файла не считается доказательством языка. Ненулевой CLR Directory сам по себе недостаточен: `PeInspector` проверяет файловое отображение и размер `IMAGE_COR20_HEADER`, а также сигнатуру `BSJB` и границы начальной структуры metadata root. Это структурная проверка, а не полная валидация всех metadata streams; она также не позволяет отличить C# от F#, VB.NET и других языков CLI. ILSpy восстанавливает C#-представление IL-кода; это не гарантирует восстановления исходного языка, исходных имён или комментариев.

## Сборка в Windows

В корне репозитория находится build.bat. Его можно запустить двойным щелчком: он проверяет наличие .NET 10 SDK, выполняет restore и собирает Release-конфигурацию решения. Скрипт использует путь к собственному расположению, поэтому его можно запускать из любой текущей рабочей директории.

## Правила безопасности

- Никакого автоматического запуска анализируемого файла.
- Все смещения, размеры и количества записей проверяются до чтения.
- Вход для декомпилятора считается недоверенным; размер файла ограничен.
- Любые выводы статического сканера должны ссылаться на конкретную находку.
- Динамический анализ не должен выполняться на хост-системе.
- Сетевой мониторинг должен быть явно включаемым и ограниченным лабораторной средой.
- Внешние движки подключаются через адаптеры; их версии и лицензии фиксируются отдельно.


## PE imports and exports

PE Inspector additionally parses the import and export data directories.

- Import descriptors are capped at 512; imported thunk entries are capped at 8,192.
- Export function and name entries are capped at 4,096.
- RVA resolution is restricted to file-backed section bytes or the declared PE headers. Virtual-only tails are not treated as file data.
- Import-by-name and import-by-ordinal entries are represented separately. Exports without names remain visible by ordinal.
- Forwarded exports are displayed when the function RVA points back into the export-directory range.
- The parser reads the file only; it does not load DLLs or execute the target image.

The dependency-free `Umveil.SelfTest` project builds a synthetic PE image with known imports and exports and checks malformed offsets. The CI workflow runs these checks after compilation.

## User-preference loading

The local settings JSON is read through a read-only stream into a buffer capped at 1 MiB; the stream length is rechecked before JSON parsing, which is limited to a maximum depth of 16. Missing, oversized, malformed or inaccessible settings fall back to safe defaults without preventing the WPF application from starting.

## Source-code heuristic review

`SourceCodeAnalyzer` reads supported text source files up to 8 MiB and at most 250,000 lines. Strict UTF decoding is used with BOM-based encoding detection. Bounded-time rules cover process execution, dynamic evaluation, unsafe deserialization, disabled TLS validation, possible hard-coded credentials, legacy cryptography, dynamic SQL construction and selected unsafe C/C++ buffer functions. Each heuristic result includes a rule ID, severity, line, excerpt, confidence, explanation and recommendation.

`CSharpControlFlowGraphInspector` builds bounded compiler-derived CFGs for C# method/accessor bodies and exports block kinds, source-line spans, branch values and conditional/fall-through successors. `CSharpAstFlowAnalyzer` performs a bounded intraprocedural Roslyn source-to-sink pass, tracking selected request/interactive-input origins through local assignments and conservative control-flow joins. `CSharpInterproceduralFlowAnalyzer` adds bounded same-file argument and return-value propagation through compiler-bound non-virtual methods. `CSharpProjectSourceAnalyzer` accepts either an explicit path-to-source-text dictionary or explicitly selected `.cs` file paths (`AnalyzeFilesAsync`); the WPF Source Review page exposes multi-select file analysis. The project compilation is bounded to 128 files, 8 MiB per file, 32 MiB combined source, 8,192 declarations, 32,768 invocation sites, 2,048 expansions and 200 findings. It transfers taint through compiler-resolved direct non-virtual calls and by-value positional/named arguments and returned values. Findings retain the sink `SourceFile` and sink-relative line/evidence coordinates. Dynamic/delegate, ambiguous, unresolved, external, virtual/interface and reduced extension targets are not guessed; ref/out/in parameters are not followed. Project files, MSBuild properties and NuGet references are not loaded, directories are not crawled, and the normal `SourceCodeAnalyzer.Analyze(path)` entry point remains file-scoped. Only syntactic `this.Member` state transfers through explicitly bound same-type `this.Method()` calls, including partial classes; general object field/property semantics, object identity, alias analysis, complete runtime dispatch and general sanitizer models remain unsupported. C# source detection remains restricted to selected request members, unshadowed `Console.ReadLine`/`Console.In.ReadLine`, unshadowed `Environment.GetCommandLineArgs` and request `getParameter` patterns. Shadowing by parameters, locals, type members or using aliases prevents system API recognition.

`PythonSourceAstAnalyzer` is used by the ordinary `.py` Source Review path. It tokenizes and parses a restricted Python grammar into statement/expression nodes without invoking a Python runtime, then performs bounded taint tracking for selected request/interactive-input sources through assignments, selected branch joins and direct local-function argument/return flows. It checks selected process-launch, dynamic-evaluation and SQL sinks. The scan note includes parser scope and partial-result information when syntax diagnostics or resource ceilings are reached. This is not a full Python parser, import/module resolver, complete CFG or runtime model.

`SourceFlowAnalyzer` remains the bounded line-oriented pass for Java, Kotlin, JavaScript/TypeScript, PHP, Go and PowerShell. It tracks selected request/interactive-input sources through simple identifier assignments and aliases, then checks process-launch/dynamic-evaluation and SQL execution sinks. The pass has explicit line/finding limits, masks comments and string literals, uses bounded-time expressions and resets state at recognized function boundaries. Its function-boundary recognition and supported source/sink patterns are heuristic.

All source-flow passes are bounded triage signals, not proof of exploitability or complete taint analysis. They may miss unsupported syntax and may produce false positives where sources, overloads or control flow are ambiguous. Same-file C# analysis follows only unambiguous Roslyn-bound non-virtual source methods. The explicit project-source API additionally transfers by-value argument and returned-value taint across the supplied files, but only carries syntactic `this.Member` state across an explicitly bound same-type `this.Method()` call; it does not model different object instances, general field/property semantics, aliases, virtual runtime dispatch or broad sanitizer behavior. Non-C# source frontends remain line-oriented; cancellation and file-size limits are enforced.

## ZIP/JAR/APK archive inspection

`ArchiveInspector` preflights classic ZIP EOCD and ZIP64 entry counts before constructing `ZipArchive`, because the framework materializes central-directory entries during construction. Root archives declaring more than 10,000 entries are skipped; nested archives are checked against the remaining combined display budget before they are opened. The preflight validates the EOCD comment boundary, rejects multi-disk layouts, checks ZIP64 locator/record bounds, and uses a bounded 1 MiB backward search for self-extracting ZIP64 offsets. It then reads the ZIP central directory and can recursively inspect candidate nested ZIP/JAR/APK-like entries to a depth of two. Nested entries are decompressed only into bounded in-memory buffers: at most 32 nested containers, 4 MiB per nested archive and 32 MiB total nested bytes. The outer archive is limited to 128 MiB, with the size limit checked against the opened stream before ZIP central-directory parsing; combined display is limited to 10,000 entries, and declared uncompressed metadata to 1 GiB. Nested paths are displayed with `!/` separators. Rooted/traversal paths and unusually high compression ratios are flagged. Java `.class` entries are parsed in per-entry memory buffers up to 4 MiB; the combined limit is 64 class entries and 32 MiB, including classes inside nested JARs. Parsed metadata includes class/superclass names, class-file version, field/method counts and SourceFile. No entry is written to disk or executed; cancellation is checked while enumerating and reading nested candidates.

## Bounded native-image reads

`BoundedFileReader` reads native PE, ELF and Mach-O images from one opened, read-only file handle. The 128 MiB ceiling is checked against the stream's actual length before allocating the image buffer; reads are chunked, cancellation is checked between reads, and the stream length/position are verified again before the buffer is returned. `NativeDisassembler` and `PortableNativeDisassembler` then verify the loaded bytes against the SHA-256 captured during initial analysis. A file that grows, shrinks or is cancelled during the bounded read is rejected rather than silently exceeding the checked allocation size.

## Report generation

`ReportExporter` creates JSON and standalone HTML reports. The HTML output encodes all file-controlled strings and includes file metadata, PE sections/imports/exports, API indicators, source findings, archive entries, parsed Java classes, cross-class Java call edges from archives and inspection notes. Reports are generated locally without network access.

## Remaining modules

Full AST/data-flow analysis and interprocedural call graphs, Java/Kotlin source decompilation, full Python source reconstruction beyond the bounded CPython 3.11–3.13 code-object reader and 3.11 wordcode/CFG preview, complete native decompilation, dynamic VM execution, VM network telemetry, and an evidence-grounded AI assistant remain separate roadmap items. The desktop app does not simulate a VM sandbox or execute unknown binaries on the host.


## Rust native engine

The desktop application, WPF interface, primary file-format parsers and shared models remain in C#/.NET. The Rust `cdylib` currently contains two native modules:

1. `lib.rs` provides bounded, parallel ASCII/UTF-16LE string extraction and streaming byte-profile metrics for PE/ELF/Mach-O files.
2. `pe_security.rs` performs structural PE security triage over section metadata already parsed by `PeInspector`. It does not replace the PE header parser and does not read the target file directly.

The app loads `umveil_native.dll` dynamically through a controlled C ABI. The PE ABI accepts at most 96 fixed-layout section records and returns JSON containing at most 128 findings. The managed wrapper validates the JSON and frees native return buffers through the exported free function. If the library is absent, the native call fails, or the result is invalid, `PeSecurityAnalyzer` uses its managed C# implementation. This keeps the app usable without Cargo or the native DLL.

The native scanner can inspect up to 50 GiB per file using 8 MiB streaming windows with bounded look-ahead; it does not allocate memory proportional to the file size. Each window is divided across up to four worker threads for ASCII extraction, while a bounded UTF-16LE pass preserves byte offsets. The C# fallback streams through the file with a fixed 128 KiB buffer and the same 50 GiB scan ceiling; it compares the final stream length with the initial length so both growth and shrinkage during scanning are marked incomplete. Both engines emit at most 2,000 strings and ignore printable runs shorter than 5 or longer than 512 characters. Reaching the byte ceiling or result limit is reported as truncated. The Rust scanner also rechecks the opened file's length after scanning, so growth or truncation during the scan is reported as incomplete. The scanner does not execute or load the inspected file.

The controlled C ABI exposes cancellation and progress callbacks with an opaque user-data pointer. Rust checks cancellation before reading and between 8 MiB windows; a window already being processed is allowed to finish. The managed fallback checks cancellation between its 128 KiB buffer reads. During that same streaming pass, both engines accumulate a 256-entry byte-frequency histogram and report Shannon entropy, printable-ASCII percentage and zero-byte percentage; no second full-file pass or file-sized allocation is needed. The analyzer reports incremental SHA-256 progress followed by string-scan progress. The WPF status bar displays the current phase, percentage and byte counts, and includes a Cancel button. Cancellation is cooperative rather than forced thread termination. Entropy is a descriptive indicator: high values can occur in compressed, encrypted or packed data and are not proof of maliciousness.

Rust is an optional build-time dependency for local builds: when Cargo is available, `build.bat` builds the native DLL; otherwise the app remains functional using the managed fallbacks. CI runs the Rust unit tests, builds the DLL, verifies deployment and then runs the .NET parser self-tests. Native Rust is used only where a bounded native implementation is useful; moving further analyzers out of .NET requires correctness-parity tests and benchmarks rather than language rewrites for their own sake.


## Explicit C# source-set analysis

`CSharpProjectSourceAnalyzer` is a caller-fed API: it accepts source text keyed by path or reads only an explicit list of selected `.cs` paths through `AnalyzeFilesAsync`, performs bounded Roslyn compilation, returns call-reference edges and propagates taint across direct non-virtual argument/return flows. The WPF Source Review page allows multi-select `.cs` files and displays the sink source path. It does not discover project files, evaluate MSBuild, load arbitrary NuGet references or recursively crawl directories. The regular `SourceCodeAnalyzer.Analyze(path)` scanner remains file-scoped.


## Compiler-bound C# process-launch sink

The Roslyn-backed C# taint pass indexes recognized process-launch sink sites by syntax-tree identity and invocation span. Process.Start is classified as System.Diagnostics.Process.Start only when the semantic symbol is static, its containing type is global::System.Diagnostics.Process, and the first parameter is a string. The semantic invocation operation must then bind an actual argument to parameter ordinal 0; taint is checked only in that fileName argument. This avoids treating a user-defined Process class or unrelated Start method as the .NET process API.

The syntax-only C# flow pass no longer infers Process.Start from receiver text, and the generic command-execution regex rule is excluded from .cs files so it cannot bypass semantic binding. This slice does not model ProcessStartInfo object/property/field flows or taint limited to the separate arguments parameter; it also does not claim coverage of every process-launch API. Those cases remain explicit Phase 4 work.


The Process.Start sink also compares the Roslyn symbol's containing assembly identity against typeof(System.Diagnostics.Process).Assembly. A same-named source type in the analyzed compilation therefore cannot impersonate the runtime framework type. IInvocationOperation parameter binding is used to inspect the argument mapped to ordinal 0. For the string overload, this is the fileName value, including named arguments; taint confined to the separate arguments parameter does not produce a fileName finding. For the ProcessStartInfo overload, the analyzer requires a direct local of the exact runtime type and reads only tracked FileName state written in the same callable.


## Bounded local aliases for C# instance-member state

The shared C# interprocedural analyzer recognizes a current-instance local receiver by Roslyn symbol identity. The local symbol must have a declaration in the same callable and an initializer chain resolving to this or to an earlier accepted alias; parenthesized expressions are unwrapped. Any intervening assignment or ref/out/in passing invalidates the alias. On a resolved direct method call to the same containing type, explicit this.Member state (field or property) is copied into the callee's analysis state and merged back after the call. This behavior applies to both single-file analysis and explicitly selected project source sets, including calls between partial-class declarations in different selected files. It does not follow arbitrary object construction, parameter aliases, field/property-held object references, captured outer aliases, or dynamic dispatch.


The current-instance alias binding is computed while indexing compiler-resolved calls and stored on the bound-call record. This keeps the later data-flow pass independent of receiver-name heuristics: the receiver must be an actual Roslyn local symbol, and the same symbol must remain stable through the relevant statements before the call.


## Bounded Python source AST-style analysis

The normal `.py` Source Review route invokes `PythonSourceAstAnalyzer`; it never launches a Python runtime. The frontend handles a documented syntax subset, selected request/input sources, direct local-function by-value argument/return flows, conservative branch joins, and selected process-launch, dynamic-evaluation and SQL sinks. Implemented parser/analyzer ceilings include 8 MiB source, 100,000 logical lines, 300,000 tokens, 50,000 statements, nesting depth 64, call depth 8, 512 call expansions, 500,000 analysis operations and 200 AST findings. Its note exposes parser scope and partial-result status. This is not full Python semantics, import/module resolution, complete CFG construction or a source decompiler.


## Python AST-style source-flow frontend

The `.py` path is routed to `PythonSourceAstAnalyzer` before the generic source-flow analyzer. The frontend performs lexical tokenization, indentation-aware logical-line formation, a bounded recursive block parse, and expression-node construction. The parser emits statement nodes for assignments, expression/return statements, functions/classes, branch blocks, loops and grouped try/with suites. The flow runner tracks a bounded name-to-taint state, clones and joins states across branches, performs one conservative loop-body transfer, and resolves unique direct local-function calls with positional or named parameter bindings up to a fixed recursion/call budget.

Call names are matched against bounded source/sink registries. A tainted call argument may reach process-launch, dynamic-evaluation or SQL sinks; common string transformations preserve taint from their receiver. F-string interpolation fragments and dictionary value expressions are parsed recursively. A bounded top-level import map canonicalizes selected aliases such as Flask's request object and subprocess callables. This import map does not model local shadowing or full lexical import binding.

The analysis is static and never runs the Python program. Hard bounds protect source size, token count, logical line count, statement count, nesting, operation count, call depth/expansions, findings and evidence length. Parser diagnostics or bound exhaustion are surfaced as partial-analysis notes. The implementation intentionally does not implement full CPython grammar, class/instance dispatch, comprehensions, general heap aliases, dynamic imports, full decorators/async semantics or cross-module call graphs.


## Bounded C# ProcessStartInfo.FileName flow

The Roslyn-backed process sink resolver recognizes Process.Start(ProcessStartInfo) only when the static method, fully qualified containing type, runtime assembly identity and exact parameter type all match the .NET framework API. The first argument must be a direct local identifier; casts, aliases, fields and property-held references are not resolved as object identity.

Within the same callable, an assignment to local.FileName stores taint under a local-specific state key, and the sink reads that state only when the same local is passed directly to the resolved overload. A clean overwrite clears the state. Reassignment or redeclaration of the local clears the prior property state. Passing the local directly to another invocation also clears the state because an unknown callee may mutate the object. The supported property is only FileName; taint in Arguments is not currently a separate rule. Object initializers and interprocedural object mutation are outside the model.
