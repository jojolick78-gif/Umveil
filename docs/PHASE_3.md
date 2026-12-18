# Phase 3 — semantic source analysis

**Status: IN PROGRESS.**

Phase 3 expands source review from bounded syntax and line-oriented heuristics toward compiler-backed program analysis. Implemented slices include same-file C# interprocedural taint propagation, a bounded call-reference graph over an explicitly supplied source set, and cross-file taint propagation through compiler-resolved direct calls with by-value argument mapping and return-value flow. Automatic project discovery, project-file evaluation and complete runtime dispatch remain out of scope.

## Phase 3 workstreams

| Workstream | Current state | Acceptance target |
|---|---|---|
| C# method binding | Roslyn SemanticModel resolves source method symbols and explicit arguments in one syntax tree. | Keep overloads, named arguments, typed receivers and same-file cross-type calls correct; skip unresolved and dynamic dispatch. |
| C# multi-file/project analysis | A bounded Roslyn compilation, cross-file taint transfer and WPF multi-select of explicitly selected `.cs` files are implemented. | Add richer source-graph views and summaries; automatic directory crawling/MSBuild project evaluation remain explicitly out of scope. |
| Interprocedural data flow | Bounded positional/named argument propagation and conservative return propagation work within one file and across explicitly supplied files. Explicit `this.Member` state is also transferred through direct same-type `this.Method()` calls, including partial classes split across files. Sink findings retain the sink file path and line. | Extend to verified field/property semantics, object identity and alias/parameter mapping with conservative joins and regression tests. |
| Sanitizer and sink modeling | Selected request sources, process/evaluation sinks and SQL sinks exist; sanitizer modeling is not general. | Add API-specific, evidence-backed sanitizer models with tests against bypasses and false trust assumptions. |
| Other source languages | Several languages still use bounded line-oriented passes. | Add a parser/AST and bounded control/data-flow support one language at a time; publish exact supported syntax and limitations. |
| Call graphs | A bounded C# project call-reference graph now resolves direct non-virtual targets across the explicitly supplied files; unresolved, ambiguous, dynamic, virtual and external references are retained with separate states. | Add richer source graph views and connect verified edges to conservative data-flow summaries without implying complete runtime dispatch. |
| Robustness | Deterministic malformed-input corpus and two CI self-test modes are available. | Expand property/differential tests for semantic analysis and parser/front-end edge cases. |

## Implemented in the first Phase 3 slice

- Roslyn semantic binding resolves method invocations to exact declarations in the current source file, keyed by symbol identity rather than name/arity.
- Explicit arguments are mapped to their true parameter symbols, including named arguments and compiler-selected overloads.
- Resolved calls can cross type boundaries inside the same file, including typed receivers and accessible using-static imports.
- Ambiguous/unresolved and dynamic calls, virtual/abstract/override dispatch, reduced extension methods, external declarations, and ref/out/in arguments are conservatively skipped. If a host-framework type is missing and Roslyn leaves exactly one same-file method candidate, a narrow positional/by-value fallback is permitted only for exact argument count and methods without optional/params parameters; the resulting flow finding is explicitly marked Low confidence.
- Existing safety bounds remain: 512 method declarations, call depth 8, 2,048 interprocedural expansions per file and unseeded helper depth 2.
- Tests cover overload selection, named-argument mapping, same-file typed cross-type flow and conservative rejection of virtual dispatch.

## Project-source call graph (second slice)

- `CSharpProjectCallGraphAnalyzer` accepts an explicit path-to-source-text dictionary; it does not crawl directories, discover project files or load references from arbitrary project files.
- A single Roslyn compilation covers up to 128 supplied C# files, 8 MiB per file, 32 MiB total source, 8,192 method declarations and 32,768 invocation sites. The platform reference set is bounded to 512 trusted platform assemblies.
- Compiler-bound non-virtual calls are linked to the exact declaration file across the supplied source set. Overload selection and named-argument binding use Roslyn symbols.
- Dynamic/delegate, virtual/interface, ambiguous, unresolved and external calls are preserved as distinct edge states. The analyzer does not invent a target when Roslyn cannot bind one.
- `CSharpProjectSourceAnalyzer` combines this graph with interprocedural taint propagation over the same explicit source set. The WPF Source Review page can multi-select `.cs` files and invokes the bounded file loader; it never executes source code or evaluates project files. Direct non-virtual calls transfer by-value arguments and tainted helper return values into sinks in another file.
- Cross-file findings include `SourceFile` for the sink; line/evidence coordinates refer to that source file. Source origins are retained in the flow trace.
- Self-tests exercise cross-file named-argument binding, return-value flow, sink attribution and same-instance `this.Member` transfer across partial files, plus dynamic, virtual, external and ambiguous call states.
- The project API remains bounded to 128 files, 8 MiB per file, 32 MiB combined source, 8,192 method declarations, 32,768 invocation sites, 2,048 interprocedural expansions and 200 findings.

## Explicit non-goals for this slice

- No implicit directory/project crawl, no automatic `.csproj` evaluation and no loading of project-defined build properties or NuGet references. Callers must explicitly supply source files and project-specific references remain unsupported.
- Only direct syntactic `this.Member` state is carried across an explicitly bound same-type `this.Method()` call. General object-field/property semantics, different object instances, alias analysis and getter/setter behavior are not modeled; no claim of a complete runtime call graph, complete C# language semantics, all-framework API modeling or vulnerability proof.
- No automatic execution of analyzed code.
- No general sanitizer inference; only explicit, reviewed models may be added.

## Completion rule

Phase 3 is complete only after the implementation, acceptance tests, documentation and CI result refer to the same commit. Each workstream must state its syntax/semantic limits and retain unresolved targets rather than inventing a target. The Phase 3 status remains **in progress** until every planned acceptance item is either completed or formally moved to a later phase with documented justification.
