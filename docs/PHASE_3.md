# Phase 3 — semantic source analysis

**Status: IN PROGRESS.**

Phase 3 expands source review from bounded syntax and line-oriented heuristics toward compiler-backed program analysis. The first implementation slice improves C# interprocedural resolution within a single source file. It is not yet project-wide analysis and does not claim a complete vulnerability or call-graph model.

## Phase 3 workstreams

| Workstream | Current state | Acceptance target |
|---|---|---|
| C# method binding | Roslyn SemanticModel resolves source method symbols and explicit arguments in one syntax tree. | Keep overloads, named arguments, typed receivers and same-file cross-type calls correct; skip unresolved and dynamic dispatch. |
| C# multi-file/project analysis | Not implemented. | Build a bounded compilation from an explicitly selected project/source set; resolve symbols across files without scanning unrelated files implicitly. |
| Interprocedural data flow | Bounded positional/named argument propagation and conservative return propagation are implemented for resolved same-file calls. | Add field/property propagation and explicit alias/parameter mapping with conservative joins and regression tests. |
| Sanitizer and sink modeling | Selected request sources, process/evaluation sinks and SQL sinks exist; sanitizer modeling is not general. | Add API-specific, evidence-backed sanitizer models with tests against bypasses and false trust assumptions. |
| Other source languages | Several languages still use bounded line-oriented passes. | Add a parser/AST and bounded control/data-flow support one language at a time; publish exact supported syntax and limitations. |
| Call graphs | Format-specific partial references and bounded C# call propagation exist. | Add a source call graph only where binding is proven; preserve unresolved and dynamic targets as unresolved. |
| Robustness | Deterministic malformed-input corpus and two CI self-test modes are available. | Expand property/differential tests for semantic analysis and parser/front-end edge cases. |

## Implemented in the first Phase 3 slice

- Roslyn semantic binding resolves method invocations to exact declarations in the current source file, keyed by symbol identity rather than name/arity.
- Explicit arguments are mapped to their true parameter symbols, including named arguments and compiler-selected overloads.
- Resolved calls can cross type boundaries inside the same file, including typed receivers and accessible using-static imports.
- Ambiguous/unresolved and dynamic calls, virtual/abstract/override dispatch, reduced extension methods, external declarations, and ref/out/in arguments are conservatively skipped. If a host-framework type is missing and Roslyn leaves exactly one same-file method candidate, a narrow positional/by-value fallback is permitted only for exact argument count and methods without optional/params parameters; the resulting flow finding is explicitly marked Low confidence.
- Existing safety bounds remain: 512 method declarations, call depth 8, 2,048 interprocedural expansions per file and unseeded helper depth 2.
- Tests cover overload selection, named-argument mapping, same-file typed cross-type flow and conservative rejection of virtual dispatch.

## Explicit non-goals for this slice

- No implicit directory/project crawl and no cross-file or cross-project binding.
- No claim of a complete call graph, complete C# language semantics, all-framework API modeling or vulnerability proof.
- No automatic execution of analyzed code.
- No general sanitizer inference; only explicit, reviewed models may be added.

## Completion rule

Phase 3 is complete only after the implementation, acceptance tests, documentation and CI result refer to the same commit. Each workstream must state its syntax/semantic limits and retain unresolved targets rather than inventing a target. The Phase 3 status remains **in progress** until every planned acceptance item is either completed or formally moved to a later phase with documented justification.
