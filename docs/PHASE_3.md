# Phase 3 — semantic source analysis

**Status: COMPLETE — bounded C# semantic-analysis scope accepted.**

Phase 3 establishes a compiler-backed C# source-review path from a single file to an explicitly selected multi-file source set. “Complete” applies to the bounded acceptance scope below; it does not mean complete language semantics, universal taint analysis, a full runtime call graph, or vulnerability proof. Broader features that were part of the original exploration are explicitly transferred to [Phase 4](PHASE_4.md).

## Accepted scope

| Workstream | Accepted result | Explicit boundary |
|---|---|---|
| C# method binding | Roslyn SemanticModel resolves source declarations, exact overloads, named arguments, typed receivers and supported same-file cross-type calls. | Unresolved, ambiguous, dynamic/delegate, virtual/interface, reduced extension and by-reference cases are not guessed. The narrow single-candidate fallback remains low confidence. |
| C# multi-file analysis | A bounded Roslyn compilation operates over explicitly supplied .cs files. The WPF Source Review supports multi-select and displays findings for that source set. | No automatic directory crawling, .csproj/MSBuild evaluation or project NuGet-reference loading. |
| Interprocedural taint | Direct compiler-resolved non-virtual calls transfer tainted by-value arguments and return values across selected files. Findings retain sink file and sink-relative line. | No complete path-sensitive dataflow, general alias/object identity model, or complete field/property semantics. Only explicit this.Member state is transferred through a bound same-type this.Method() call, including partial classes. |
| Call references | Bounded project call-reference graph links resolved direct calls and retains dynamic, virtual, ambiguous, external and unresolved states distinctly. | This is not complete runtime dispatch and does not resolve the final target of virtual/interface/dynamic calls. |
| Robustness and fallback | Deterministic regression/self-tests cover semantic binding, flow, call-edge states, source limits and partial results. CI runs the suite with the Rust native module and again without it. | Broader property-based, fuzz and differential testing is transferred to Phase 4. |

## Verification coverage

The regression suite includes:

- exact overload selection and named-argument mapping;
- cross-file direct-call and return-value propagation with sink-file attribution;
- explicit this.Member flow across partial-class files;
- dynamic, virtual, external, ambiguous and unresolved call states;
- bounded source-set handling that preserves findings from accepted files when a limit is reached;
- native Rust and managed-fallback execution of the self-test suite.

The implementation baseline was validated on commit 924533cc2ae974c75318fc1c3ea3c8ac97f350ad by GitHub Actions run [#468](https://github.com/jojolick78-gif/Umveil/actions/runs/50312788833). The documentation synchronization commit must also pass the full workflow before this status is treated as finally accepted.

## Transferred to Phase 4

These items remain unimplemented or partial and are not represented as Phase 3 features:

1. General field/property semantics, object identity, alias analysis, accessor behavior, interprocedural joins and broader parameter/by-reference models.
2. Reviewed, API- and context-specific sanitizer models; source/sink catalog expansion beyond the selected current models.
3. Compiler-backed parser/AST/CFG and data-flow frontends for Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go and PowerShell. These languages currently retain bounded line-oriented analysis.
4. Richer call-graph visualization, graph summaries and integration of verified graph edges into richer data-flow summaries.
5. Property-based, fuzz and differential tests for language frontends and semantic-analysis edge cases.
6. Isolated disposable-VM dynamic analysis, in-VM process/file/registry/network telemetry and safe result correlation with static findings.

The reason for deferral is deliberate: each item requires its own semantic contract, limits, deterministic regressions and safety review. Guessing at object identity, sanitizer trust or runtime dispatch would create misleading findings. The next phase can implement and verify these capabilities independently without weakening the guarantees already accepted here.

## Completion rule

Phase 3 is complete for the bounded scope above when the implementation, regression tests, support documentation and successful full CI run refer to the same repository revision. Any failure on the final synchronization revision returns this status to IN PROGRESS until corrected.