
## Phase 4 progress — compiler-bound C# process sink

C# data-flow now recognizes System.Diagnostics.Process.Start as a process-launch sink only when Roslyn resolves the call to the .NET framework type and the tainted value is bound to the first string fileName parameter. A user-defined type with the same name is excluded. This initial slice does not yet model ProcessStartInfo property/field flows, values passed only through the separate arguments parameter, or every process-launch API. Other command-execution heuristics remain bounded and are not a complete API-semantics model.


The C# process sink is bound to the actual runtime implementation: Roslyn must resolve the fully qualified type and its containing assembly must match the runtime System.Diagnostics.Process assembly. This also rejects a source-defined type that shadows the full System.Diagnostics.Process name.
