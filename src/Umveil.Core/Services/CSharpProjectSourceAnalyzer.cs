using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Combines compiler-bound project call references with bounded interprocedural taint
/// propagation over an explicitly supplied set of C# source files.
/// </summary>
public static class CSharpProjectSourceAnalyzer
{
    public static CSharpProjectSourceAnalysisResult Analyze(
        IReadOnlyDictionary<string, string> sourceFiles,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sourceFiles);
        cancellationToken.ThrowIfCancellationRequested();

        CSharpProjectCallGraphResult graph = CSharpProjectCallGraphAnalyzer.Analyze(
            sourceFiles, cancellationToken);
        IReadOnlyList<SourceFinding> findings = CSharpInterproceduralFlowAnalyzer.AnalyzeProject(
            sourceFiles, cancellationToken);

        var notes = graph.Notes.ToList();
        notes.Add(
            "Cross-file taint propagation follows compiler-resolved, direct non-virtual C# calls and transfers explicit by-value arguments and returned values. Field/property state, alias analysis, virtual runtime dispatch, project-file evaluation and NuGet references are not modeled.");
        notes.Add(
            "A finding's SourceFile identifies the file containing the sink; its line number and evidence are relative to that file.");

        return new CSharpProjectSourceAnalysisResult(
            graph.AnalyzedFiles,
            findings,
            graph.Edges,
            notes,
            graph.LimitReached);
    }
}

public sealed record CSharpProjectSourceAnalysisResult(
    IReadOnlyList<string> AnalyzedFiles,
    IReadOnlyList<SourceFinding> Findings,
    IReadOnlyList<CSharpProjectCallEdge> CallEdges,
    IReadOnlyList<string> Notes,
    bool LimitReached);
