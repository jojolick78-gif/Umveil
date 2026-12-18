using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Umveil.Core.Services;

/// <summary>
/// Builds a bounded call-reference graph from an explicitly supplied set of C# source files.
/// This reports compiler-bound call references; it does not perform cross-file taint propagation.
/// </summary>
public static class CSharpProjectCallGraphAnalyzer
{
    private const int MaximumSourceFiles = 128;
    private const int MaximumSourceBytesPerFile = 8 * 1024 * 1024;
    private const long MaximumTotalSourceBytes = 32L * 1024 * 1024;
    private const int MaximumMethodDeclarations = 8192;
    private const int MaximumCallSites = 32768;
    private const int MaximumDisplayedCallLength = 240;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly Lazy<IReadOnlyList<MetadataReference>> PlatformReferences =
        new(CreatePlatformReferences, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>
    /// Analyzes only the source files supplied by the caller. The dictionary key is the
    /// source path shown in results; values are source text. No directory traversal occurs.
    /// </summary>
    public static CSharpProjectCallGraphResult Analyze(
        IReadOnlyDictionary<string, string> sourceFiles,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sourceFiles);
        cancellationToken.ThrowIfCancellationRequested();

        if (sourceFiles.Count > MaximumSourceFiles)
        {
            return new CSharpProjectCallGraphResult(
                Array.Empty<string>(),
                Array.Empty<CSharpProjectCallEdge>(),
                [$"Input contains {sourceFiles.Count} files; the limit is {MaximumSourceFiles}. No files were analyzed."],
                true);
        }

        var notes = new List<string>();
        var selected = new List<(string Path, SyntaxTree Tree)>();
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long totalBytes = 0;

        foreach (KeyValuePair<string, string> item in sourceFiles
                     .OrderBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string path = item.Key?.Trim() ?? string.Empty;
            string source = item.Value ?? string.Empty;

            if (path.Length == 0)
            {
                notes.Add("A source entry with an empty path was skipped.");
                continue;
            }

            if (!Path.GetExtension(path).Equals(".cs", StringComparison.OrdinalIgnoreCase))
            {
                notes.Add($"Non-C# source entry was skipped: {path}");
                continue;
            }

            if (!paths.Add(path))
            {
                notes.Add($"Duplicate source path was skipped: {path}");
                continue;
            }

            if (source.Length == 0)
            {
                notes.Add($"Empty source file was skipped: {path}");
                continue;
            }

            if (source.IndexOf('\0') >= 0)
            {
                notes.Add($"Source containing NUL bytes was skipped: {path}");
                continue;
            }

            int sourceBytes;
            try
            {
                sourceBytes = Utf8.GetByteCount(source);
            }
            catch (EncoderFallbackException)
            {
                notes.Add($"Source with invalid UTF-16 text was skipped: {path}");
                continue;
            }

            if (sourceBytes > MaximumSourceBytesPerFile)
            {
                notes.Add($"Source exceeded the {MaximumSourceBytesPerFile / 1024 / 1024} MiB per-file limit and was skipped: {path}");
                continue;
            }

            if (totalBytes + sourceBytes > MaximumTotalSourceBytes)
            {
                notes.Add($"The combined source-size limit of {MaximumTotalSourceBytes / 1024 / 1024} MiB was reached; remaining files were not analyzed.");
                return new CSharpProjectCallGraphResult(
                    selected.Select(file => file.Path).ToArray(),
                    Array.Empty<CSharpProjectCallEdge>(),
                    notes,
                    true);
            }

            SyntaxTree tree = CSharpSyntaxTree.ParseText(
                source,
                CSharpParseOptions.Default,
                path,
                cancellationToken: cancellationToken);
            selected.Add((path, tree));
            totalBytes += sourceBytes;
        }

        if (selected.Count == 0)
        {
            notes.Add("No eligible C# source files were supplied.");
            return new CSharpProjectCallGraphResult(
                Array.Empty<string>(),
                Array.Empty<CSharpProjectCallEdge>(),
                notes,
                false);
        }

        int methodCount = 0;
        foreach ((_, SyntaxTree tree) in selected)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CompilationUnitSyntax root = tree.GetCompilationUnitRoot(cancellationToken);
            methodCount += root.DescendantNodes().Count(node =>
                node is BaseMethodDeclarationSyntax or LocalFunctionStatementSyntax);

            if (methodCount > MaximumMethodDeclarations)
            {
                notes.Add($"The selected source set exceeds the {MaximumMethodDeclarations} method-declaration limit; semantic call analysis was skipped.");
                return new CSharpProjectCallGraphResult(
                    selected.Select(file => file.Path).ToArray(),
                    Array.Empty<CSharpProjectCallEdge>(),
                    notes,
                    true);
            }
        }

        CSharpCompilation compilation = CSharpCompilation.Create(
            "Umveil.ProjectCallGraph",
            selected.Select(file => file.Tree),
            PlatformReferences.Value,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));

        var pathByTree = selected.ToDictionary(file => file.Tree, file => file.Path);
        var edges = new List<CSharpProjectCallEdge>();
        int examinedCallSites = 0;
        bool limitReached = false;

        foreach ((string callerPath, SyntaxTree tree) in selected)
        {
            cancellationToken.ThrowIfCancellationRequested();
            SemanticModel semanticModel = compilation.GetSemanticModel(tree, ignoreAccessibility: true);
            CompilationUnitSyntax root = tree.GetCompilationUnitRoot(cancellationToken);

            foreach (InvocationExpressionSyntax invocation in root.DescendantNodes()
                         .OfType<InvocationExpressionSyntax>())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (examinedCallSites >= MaximumCallSites)
                {
                    notes.Add($"Call-site limit reached ({MaximumCallSites}); remaining invocations were not analyzed.");
                    limitReached = true;
                    break;
                }

                examinedCallSites++;
                SymbolInfo symbolInfo = semanticModel.GetSymbolInfo(invocation, cancellationToken);
                CSharpProjectCallResolution resolution;
                string? targetFile = null;
                string? targetMethod = null;
                string detail;

                if (symbolInfo.Symbol is IMethodSymbol method)
                {
                    targetMethod = method.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);

                    if (method.MethodKind == MethodKind.DelegateInvoke ||
                        semanticModel.GetTypeInfo(invocation.Expression, cancellationToken).Type?.TypeKind == TypeKind.Dynamic)
                    {
                        resolution = CSharpProjectCallResolution.Dynamic;
                        detail = "Invocation uses a delegate or dynamic target; no concrete source method was assumed.";
                    }
                    else if (method.ReducedFrom is not null)
                    {
                        resolution = CSharpProjectCallResolution.Unresolved;
                        detail = "Reduced extension-method dispatch is not modeled.";
                    }
                    else if (method.IsVirtual || method.IsAbstract || method.IsOverride ||
                             method.ContainingType.TypeKind == TypeKind.Interface)
                    {
                        resolution = CSharpProjectCallResolution.VirtualDispatch;
                        detail = "The compiler identified a virtual/interface slot, but the runtime target may differ.";
                    }
                    else
                    {
                        SyntaxReference? declaration = method.DeclaringSyntaxReferences
                            .FirstOrDefault(reference => pathByTree.ContainsKey(reference.SyntaxTree));

                        if (declaration is null)
                        {
                            resolution = CSharpProjectCallResolution.External;
                            detail = "The selected method has no declaration in the explicitly supplied source set.";
                        }
                        else
                        {
                            resolution = CSharpProjectCallResolution.Resolved;
                            targetFile = pathByTree[declaration.SyntaxTree];
                            detail = "Roslyn bound this call to a non-virtual method declared in the supplied source set.";
                        }
                    }
                }
                else
                {
                    ITypeSymbol? expressionType =
                        semanticModel.GetTypeInfo(invocation.Expression, cancellationToken).Type;

                    if (expressionType?.TypeKind == TypeKind.Dynamic)
                    {
                        resolution = CSharpProjectCallResolution.Dynamic;
                        detail = "The invocation receiver or callable expression is dynamic.";
                    }
                    else if (symbolInfo.CandidateSymbols.Length > 1)
                    {
                        resolution = CSharpProjectCallResolution.Ambiguous;
                        targetMethod = string.Join(
                            " | ",
                            symbolInfo.CandidateSymbols.OfType<IMethodSymbol>()
                                .Take(4)
                                .Select(candidate => candidate.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat)));
                        detail = $"Roslyn reported {symbolInfo.CandidateSymbols.Length} candidates; no target was selected.";
                    }
                    else if (symbolInfo.CandidateSymbols.Length == 1)
                    {
                        targetMethod = symbolInfo.CandidateSymbols[0].ToDisplayString();
                        resolution = CSharpProjectCallResolution.Unresolved;
                        detail = "Roslyn reported one candidate but did not bind the invocation; no fallback target was invented.";
                    }
                    else
                    {
                        resolution = CSharpProjectCallResolution.Unresolved;
                        detail = "Roslyn did not produce a method symbol or candidate.";
                    }
                }

                FileLinePositionSpan lineSpan = invocation.GetLocation().GetLineSpan();
                string call = invocation.ToString();
                if (call.Length > MaximumDisplayedCallLength)
                    call = call[..(MaximumDisplayedCallLength - 1)] + "…";

                edges.Add(new CSharpProjectCallEdge(
                    callerPath,
                    lineSpan.StartLinePosition.Line + 1,
                    call,
                    resolution,
                    targetFile,
                    targetMethod,
                    detail));
            }

            if (limitReached)
                break;
        }

        notes.Add(
            $"Analyzed {selected.Count} explicitly supplied C# files, {methodCount} method declarations and {examinedCallSites} invocation sites. Compilation diagnostics are retained by Roslyn but are not emitted as security findings.");
        notes.Add(
            "This is a bounded call-reference graph, not a complete runtime call graph and not cross-file taint propagation.");

        return new CSharpProjectCallGraphResult(
            selected.Select(file => file.Path).ToArray(),
            edges,
            notes,
            limitReached);
    }

    private static IReadOnlyList<MetadataReference> CreatePlatformReferences()
    {
        string? trustedAssemblies = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string;
        if (string.IsNullOrWhiteSpace(trustedAssemblies))
            return [MetadataReference.CreateFromFile(typeof(object).Assembly.Location)];

        var references = new List<MetadataReference>();
        foreach (string path in trustedAssemblies.Split(Path.PathSeparator)
                     .Where(File.Exists).Distinct(StringComparer.OrdinalIgnoreCase).Take(512))
        {
            try
            {
                references.Add(MetadataReference.CreateFromFile(path));
            }
            catch (Exception exception) when (
                exception is BadImageFormatException or IOException or UnauthorizedAccessException)
            {
                // A missing or invalid platform reference must not abort bounded source analysis.
            }
        }

        return references;
    }
}

public enum CSharpProjectCallResolution
{
    Resolved,
    Ambiguous,
    Dynamic,
    VirtualDispatch,
    External,
    Unresolved
}

public sealed record CSharpProjectCallEdge(
    string CallerFile,
    int LineNumber,
    string Call,
    CSharpProjectCallResolution Resolution,
    string? TargetFile,
    string? TargetMethod,
    string Detail);

public sealed record CSharpProjectCallGraphResult(
    IReadOnlyList<string> AnalyzedFiles,
    IReadOnlyList<CSharpProjectCallEdge> Edges,
    IReadOnlyList<string> Notes,
    bool LimitReached);
