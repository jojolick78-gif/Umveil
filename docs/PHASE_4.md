# Phase 4 — advanced analysis and isolated dynamic inspection

**Status: IN PROGRESS.** This document is a roadmap, not a claim that these capabilities are already implemented.

Phase 4 takes the accepted bounded C# static-analysis baseline from [Phase 3](PHASE_3.md) and expands it in separately testable modules. Every new analysis must retain explicit uncertainty, resource limits and evidence. No analyzer may infer a safe sanitizer, object identity or runtime call target from a method name alone.

## Workstreams

### 1. Richer C# data-flow semantics

- Model field and property reads/writes beyond the limited explicit this.Member transfer currently supported.
- Track object-instance identity only when it can be established by compiler-bound, conservative rules; avoid merging unrelated receivers.
- Add alias and parameter/return mapping with conservative state joins for branches and loops.
- Treat getters, setters, auto-properties, ref-like behavior and inheritance as explicit, separately tested cases.
- Keep dynamic, virtual and interface dispatch unresolved unless a supported, evidence-backed rule can identify a safe target.

**Acceptance:** deterministic tests cover positive and negative flows, different object instances, aliases, property accessors, branch joins, recursion and configured limits. Findings must preserve origin, sink file/line and the reason for every propagated edge.

### 2. Source, sink and sanitizer models

- Expand request, environment, file, process, database and network source/sink models where evidence supports them.
- Add sanitizer models only for specific APIs, overloads, encodings and output contexts.
- Distinguish validation from encoding and escaping; do not treat generic string transformations as sanitizers.
- Add bypass and false-trust regressions for each model.

**Acceptance:** every model has documented API signatures, context assumptions, positive tests, bypass tests and negative tests. Unknown APIs remain unknown rather than being treated as safe.

### 3. Compiler-backed frontends for additional languages

Implement one target language at a time, starting with a documented subset rather than claiming broad language support at once.

Candidate order:
1. Python source AST and bounded CFG/data-flow.
2. JavaScript/TypeScript AST and bounded CFG/data-flow.
3. PHP, Go, PowerShell and other currently line-oriented targets.

Java/Kotlin class-file parsing and pseudocode inspection remain separate from Java/Kotlin source-code analysis.

**Acceptance:** each frontend publishes its supported syntax and language/runtime versions, deterministic parse errors, control-flow limits, source/sink rules and regression corpus. Unsupported syntax must be reported or conservatively skipped.

### 4. Call-graph and report integration

- Add a bounded graph view for explicitly selected source sets, with per-edge resolution state and evidence.
- Show unresolved and dynamic/virtual edges rather than hiding them.
- Connect only verified edges to data-flow summaries and preserve sink coordinates in exported reports.
- Keep project discovery and build evaluation opt-in and bounded; never execute arbitrary build scripts merely to inspect source.

**Acceptance:** the graph view matches the analyzer's structured result, is bounded for large projects, and reports truncation. Exported findings retain file paths, line numbers, confidence and evidence.

### 5. Semantic-analysis robustness

- Add property-based and mutation-generated tests for malformed source and parser/front-end boundaries.
- Add differential checks where a trustworthy compiler or independent parser can serve as an oracle.
- Test deterministic output, cancellation, resource limits, partial results and hostile input sizes.
- Keep native and managed-fallback paths behaviorally aligned where they share a contract.

**Acceptance:** generated tests are reproducible from recorded seeds; crashes, hangs and unbounded allocations are excluded by limits; regression cases are retained.

### 6. Isolated dynamic-analysis lab

- Design an optional disposable virtual-machine workflow, separated from ordinary static inspection.
- Require an explicit user-selected sample and clear confirmation before any execution.
- Use snapshots/revert, resource/time limits, restricted networking, no host credentials and no writable host-shared folders by default.
- Collect bounded process, file, registry and network activity inside the guest and correlate it with static findings.
- Preserve the distinction between observed behavior and inferred intent.

**Acceptance:** destructive tests show that guest state is disposable, host files and credentials are not exposed, networking follows policy, collection is bounded, cancellation works and a complete activity report is produced. Static analysis remains the default and never launches the sample.

## Cross-cutting rules

- Keep all analysis read-only unless the user explicitly starts the isolated dynamic workflow.
- Never claim source reconstruction, language semantics, sanitizer safety or runtime dispatch beyond tested behavior.
- Every limit hit must be surfaced as a partial result, not a silent success.
- Every milestone must update README files in all supported languages, the support matrix, architecture notes, regression tests and CI.
- A workstream is complete only when its code, tests, docs and successful CI run refer to the same commit.

## Ordering

1. Establish the source/sink/sanitizer contracts and expand C# dataflow tests.
2. Implement richer C# field/property and alias semantics.
3. Add the first additional-language frontend and its support matrix entry.
4. Add graph/report presentation and broaden generated robustness tests.
5. Design and validate the isolated dynamic lab as a separate opt-in subsystem.

This ordering is a planning baseline. Each workstream may be split into smaller accepted slices; no estimated completion date or unsupported capability claim is implied.

## Implementation log

### Slice 4.1 — compiler-bound C# process-launch sink (baseline validated by CI run #491)

The bounded C# semantic flow pass recognizes System.Diagnostics.Process.Start only when Roslyn resolves the fully qualified framework type and the tainted expression is bound to the first string fileName parameter. The syntax-only C# pass and generic command-execution regex no longer provide C# Process.Start findings; non-C# heuristics remain separate. CI run #491 passed both the Rust-native and managed-fallback self-test legs for the baseline implementation at commit 3005ca054c78066176723d2312850e9be56e0d69.

### Slice 4.1.1 — runtime assembly identity and argument-binding boundaries (validated by CI runs #492–#494)

The sink check additionally compares the resolved symbol's containing assembly identity with the runtime assembly that defines System.Diagnostics.Process. Regression coverage now rejects both a same-simple-name user-defined Process type and a source-defined shadow of the full System.Diagnostics.Process name. It also confirms that taint passed only as the separate arguments parameter is not misreported as taint in fileName, while a named fileName argument is recognized through Roslyn's parameter binding. The runtime assembly guard and the type-shadow, named-fileName and arguments-only regression cases were validated by successful CI runs #492–#494. Both native and managed-fallback legs passed.

Slice 4.3.2 adds a bounded ProcessStartInfo property path: the analyzer recognizes the exact runtime Process.Start(ProcessStartInfo) overload and follows a tainted FileName write on a directly named local within the same callable. This does not yet model Arguments as a separate process-argument risk rule, aliases or shared object identity, object initializers, fields/properties holding ProcessStartInfo, mutation across methods, every process-launch API, or general sanitizer semantics.


### Slice 4.2.1 — bounded local aliases of the current C# instance (validated by CI run #503)

The C# interprocedural flow pass carries explicit this-member state across a same-containing-type method call when the receiver is either this or a local alias chain initialized from this (self = this; alias = self). The implementation is shared by single-file analysis and explicitly selected project source sets. CI run #503 passed the single-file property-flow and unrelated-instance tests, the Release build, Rust-native tests and managed-fallback tests.


### Slice 4.2.2 — Roslyn-bound alias identity and cross-file partial-class propagation (validated by CI run #507)

The receiver is now resolved by Roslyn to an ILocalSymbol. Alias tracking follows only local declarations whose initializer is this or an earlier supported local alias in the same callable. Before accepting the alias, the analysis checks for intervening local reassignment and ref/out/in passing; either causes the alias to be rejected. Non-local receivers (parameters, fields, properties and object-creation expressions) do not carry this-member state.

Regression coverage includes a reassigned alias negative case and a project source-set case where a property is assigned in one partial-class file, the same instance is called through a two-local alias chain, and the process sink is in a second partial-class file. CI run #507 passed the Release build, Rust-native self-tests and managed-fallback self-tests.


### Slice 4.3.1 — Python source AST-style frontend integrated into Source Review

The bounded Python AST-style parser is wired into the ordinary `.py` Source Review path. Python no longer uses the generic line-oriented source-flow pass: selected input sources are tracked through assignments, selected branch joins and bounded direct local-function argument/return flows into process-launch, dynamic-evaluation and SQL sinks. Static regex indicators remain active where applicable.

The frontend never executes Python. It reports syntax diagnostics and reached parser/analysis budgets as partial results. Regression tests cover request-input flow through aliases, branch joins, local helper calls, f-strings and dictionary values, SQL sinks, and command/eval examples in comments and strings. Additional coverage includes safe string transforms, taint kills and named local-call arguments. This remains a documented grammar subset, not full Python semantics, a complete CFG or a source decompiler.


### Slice 4.3.2 — bounded ProcessStartInfo.FileName flow (validated by Windows CI run #50331013349)

The Roslyn semantic sink catalog now recognizes the exact framework Process.Start(ProcessStartInfo) overload in addition to the existing string fileName overload. For the ProcessStartInfo form, the first argument must be a directly named local variable whose compile-time type and containing assembly match the runtime framework type. Within the same callable, tainted assignments to that local's FileName property are tracked to the sink.

The state is cleared by a clean FileName overwrite, local reassignment/declaration and a direct call that receives the mutable object, because that call may change its property. Regression tests cover the positive request-to-FileName flow and negative cases for safe overwrite, different local instances, Arguments-only taint, reassignment and unknown mutation. Windows CI run #50331013349 passed the Release build, native Rust self-tests and managed-fallback self-tests.

This remains a deliberately narrow object-property slice. It does not follow object aliases, object initializers, field/property-held references, mutation across method boundaries or tainted ProcessStartInfo.Arguments; the latter requires its own risk model and tests.
