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

### Slice 4.1 — compiler-bound C# process-launch sink (implementation committed; CI validation pending)

The C# semantic flow pass now recognizes System.Diagnostics.Process.Start only when Roslyn resolves the call to the fully qualified System.Diagnostics.Process framework type and the tainted expression is bound to the first string fileName parameter (parameter ordinal 0). This prevents a user-defined Process.Start method from being treated as the framework process API based only on its name. The syntax-only C# pass and the generic UMV-SRC-001 regular-expression rule no longer provide a C# Process.Start finding; non-C# source extensions retain their existing heuristic rule.

The regression suite includes the existing real-framework positive flows and a new negative case with a user-defined Process class. The slice does not model ProcessStartInfo object/property/field state, values tainted only in the separate arguments parameter, all process-launch APIs, or general sanitizer behavior. The CI run for the implementation commit must succeed before this slice is accepted.


### Slice 4.1 — compiler-bound C# process-launch sink (baseline validated by CI run #491)

The bounded C# semantic flow pass recognizes System.Diagnostics.Process.Start only when Roslyn resolves the fully qualified framework type and the tainted expression is bound to the first string fileName parameter. The syntax-only C# pass and generic command-execution regex no longer provide C# Process.Start findings; non-C# heuristics remain separate. CI run #491 passed both the Rust-native and managed-fallback self-test legs for the baseline implementation at commit 3005ca054c78066176723d2312850e9be56e0d69.

### Slice 4.1.1 — runtime assembly identity and argument-binding boundaries (validated by CI runs #492–#494)

The sink check additionally compares the resolved symbol's containing assembly identity with the runtime assembly that defines System.Diagnostics.Process. Regression coverage now rejects both a same-simple-name user-defined Process type and a source-defined shadow of the full System.Diagnostics.Process name. It also confirms that taint passed only as the separate arguments parameter is not misreported as taint in fileName, while a named fileName argument is recognized through Roslyn's parameter binding. The runtime assembly guard and the type-shadow, named-fileName and arguments-only regression cases were validated by successful CI runs #492–#494. Both native and managed-fallback legs passed.

The implementation still does not model ProcessStartInfo property/field state, tainted command-line arguments as a separate risk rule, all process-launch APIs, general sanitizer semantics, or project-wide propagation beyond the documented bounded model.


### Slice 4.2.1 — bounded local aliases of the current C# instance (implementation committed; CI pending)

The single-file C# interprocedural flow pass now carries explicit this-member state across a same-containing-type method call when the receiver is either this or a local variable initialized from this, including a simple earlier alias chain (self = this; alias = self). The alias must be declared before the call in a lexical block that contains the call and in the same callable. This lets a value stored in an explicit this-qualified field or property flow into a helper invoked through the local alias.

This is not general alias analysis: arbitrary assignments, aliases supplied through parameters, references stored in fields/properties, newly constructed objects, captured outer aliases and dynamic receivers are not inferred. This is a single-file taint-flow feature; the separate project source-set analyzer remains separately bounded. CI must validate the implementation and its positive property-flow regression before acceptance.
