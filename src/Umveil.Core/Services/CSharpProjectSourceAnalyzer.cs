using System.Security;
using System.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Combines compiler-bound project call references with bounded interprocedural taint
/// propagation over an explicitly supplied set of C# source files.
/// </summary>
public static class CSharpProjectSourceAnalyzer
{
    private const int MaximumProjectFiles = 128;
    private const int MaximumSourceFileBytes = 8 * 1024 * 1024;
    private const long MaximumCombinedSourceBytes = 32L * 1024 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>
    /// Reads only the explicitly supplied C# file paths. This method never enumerates directories
    /// or evaluates project/MSBuild files, and it enforces per-file and combined byte limits.
    /// </summary>
    public static async Task<CSharpProjectSourceAnalysisResult> AnalyzeFilesAsync(
        IEnumerable<string> sourceFilePaths,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sourceFilePaths);

        string[] requestedPaths = sourceFilePaths
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .Take(MaximumProjectFiles + 1)
            .ToArray();
        bool limitReached = requestedPaths.Length > MaximumProjectFiles;
        if (limitReached)
            requestedPaths = requestedPaths.Take(MaximumProjectFiles).ToArray();

        var sourceFiles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var notes = new List<string>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long totalBytes = 0;

        foreach (string requestedPath in requestedPaths)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(requestedPath);
            }
            catch (Exception exception) when (
                exception is ArgumentException or NotSupportedException or PathTooLongException)
            {
                notes.Add("A selected source path was invalid and was skipped.");
                limitReached = true;
                continue;
            }

            if (!seenPaths.Add(fullPath))
                continue;
            if (!Path.GetExtension(fullPath).Equals(".cs", StringComparison.OrdinalIgnoreCase))
            {
                notes.Add($"Skipped non-C# source: {Path.GetFileName(fullPath)}.");
                limitReached = true;
                continue;
            }

            try
            {
                var info = new FileInfo(fullPath);
                if (!info.Exists || (info.Attributes & FileAttributes.Directory) != 0)
                {
                    notes.Add($"Skipped missing or non-file source: {Path.GetFileName(fullPath)}.");
                    limitReached = true;
                    continue;
                }

                long expectedLength = info.Length;
                DateTime expectedWriteUtc = info.LastWriteTimeUtc;
                if (expectedLength <= 0)
                {
                    notes.Add($"Skipped empty source file: {Path.GetFileName(fullPath)}.");
                    continue;
                }
                if (expectedLength > MaximumSourceFileBytes)
                {
                    notes.Add($"Skipped {Path.GetFileName(fullPath)}: the file exceeds the 8 MiB source limit.");
                    limitReached = true;
                    continue;
                }
                if (totalBytes + expectedLength > MaximumCombinedSourceBytes)
                {
                    notes.Add($"Skipped {Path.GetFileName(fullPath)}: the combined 32 MiB source limit was reached.");
                    limitReached = true;
                    continue;
                }

                await using var stream = new FileStream(
                    fullPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read,
                    bufferSize: 64 * 1024,
                    options: FileOptions.Asynchronous | FileOptions.SequentialScan);
                if (stream.Length != expectedLength)
                {
                    notes.Add($"Skipped {Path.GetFileName(fullPath)}: the file changed before reading.");
                    limitReached = true;
                    continue;
                }

                byte[] bytes = new byte[checked((int)expectedLength)];
                await stream.ReadExactlyAsync(bytes.AsMemory(), cancellationToken);
                byte[] extraByte = new byte[1];
                int extraRead = await stream.ReadAsync(extraByte.AsMemory(), cancellationToken);
                info.Refresh();
                if (extraRead != 0 || stream.Length != expectedLength ||
                    info.Length != expectedLength || info.LastWriteTimeUtc != expectedWriteUtc)
                {
                    notes.Add($"Skipped {Path.GetFileName(fullPath)}: the file changed while it was being read.");
                    limitReached = true;
                    continue;
                }

                string source;
                try
                {
                    source = StrictUtf8.GetString(bytes);
                }
                catch (DecoderFallbackException)
                {
                    notes.Add($"Skipped {Path.GetFileName(fullPath)}: the file is not valid UTF-8 text.");
                    limitReached = true;
                    continue;
                }

                if (source.Length > 0 && source[0] == '\uFEFF')
                    source = source[1..];

                sourceFiles.Add(fullPath, source);
                totalBytes += expectedLength;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or SecurityException)
            {
                notes.Add($"Skipped {Path.GetFileName(fullPath)}: {exception.GetType().Name}.");
                limitReached = true;
            }
        }

        if (requestedPaths.Length == 0)
            notes.Add("No C# source files were selected.");

        if (sourceFiles.Count == 0)
        {
            notes.Add("No readable C# source files were available for analysis.");
            return new CSharpProjectSourceAnalysisResult(
                Array.Empty<string>(),
                Array.Empty<SourceFinding>(),
                Array.Empty<CSharpProjectCallEdge>(),
                notes,
                limitReached);
        }

        CSharpProjectSourceAnalysisResult result = Analyze(sourceFiles, cancellationToken);
        return result with
        {
            Notes = notes.Concat(result.Notes).ToArray(),
            LimitReached = limitReached || result.LimitReached
        };
    }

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
            "Cross-file taint propagation follows compiler-resolved, direct non-virtual C# calls and transfers explicit by-value arguments, returned values, and bounded explicit this.Member state through same-partial-type calls on this or a local alias chain initialized from this within the same callable. Arbitrary object/heap aliases, field/property-held object references, aliases passed through parameters, virtual runtime dispatch, project-file evaluation and NuGet references are not modeled.");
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
