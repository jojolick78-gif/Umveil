using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.FlowAnalysis;
using Microsoft.CodeAnalysis.Operations;
using Microsoft.CodeAnalysis.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Builds bounded, compiler-derived control-flow graphs for C# method and accessor bodies.
/// CFGs are structural evidence; they do not imply complete symbol-aware taint analysis.
/// </summary>
internal static class CSharpControlFlowGraphInspector
{
    private const int MaximumSourceLength = 8 * 1024 * 1024;
    private const int MaximumMembers = 512;
    private const int MaximumBlocks = 8192;
    private const int MaximumBranchText = 160;
    private static readonly Lazy<IReadOnlyList<MetadataReference>> PlatformReferences =
        new(CreatePlatformReferences, LazyThreadSafetyMode.ExecutionAndPublication);

    public static IReadOnlyList<CSharpControlFlowGraphInfo> Inspect(
        string source,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.Length == 0 || source.Length > MaximumSourceLength)
            return Array.Empty<CSharpControlFlowGraphInfo>();

        SyntaxTree tree = CSharpSyntaxTree.ParseText(
            source, CSharpParseOptions.Default, cancellationToken: cancellationToken);
        CompilationUnitSyntax root = tree.GetCompilationUnitRoot(cancellationToken);
        CSharpCompilation compilation = CSharpCompilation.Create(
            "Umveil.SourceControlFlow",
            [tree],
            PlatformReferences.Value,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        SemanticModel semanticModel = compilation.GetSemanticModel(tree, ignoreAccessibility: true);

        var result = new List<CSharpControlFlowGraphInfo>();
        int totalBlocks = 0;
        IEnumerable<SyntaxNode> members = root.DescendantNodes()
            .Where(node => node is BaseMethodDeclarationSyntax or AccessorDeclarationSyntax)
            .Take(MaximumMembers);

        foreach (SyntaxNode member in members)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ControlFlowGraph? graph;
            try
            {
                IOperation? operation = semanticModel.GetOperation(member, cancellationToken);
                graph = operation switch
                {
                    IMethodBodyOperation methodBody => ControlFlowGraph.Create(methodBody, cancellationToken),
                    IConstructorBodyOperation constructorBody => ControlFlowGraph.Create(constructorBody, cancellationToken),
                    _ => null
                };
            }
            catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
            {
                // A malformed or unsupported member must not abort analysis of the rest of the source file.
                continue;
            }
            if (graph is null || graph.Blocks.Length == 0)
                continue;

            int remaining = MaximumBlocks - totalBlocks;
            if (remaining <= 0)
                break;

            BasicBlock[] blocks = graph.Blocks.Take(remaining).ToArray();
            result.Add(new CSharpControlFlowGraphInfo(
                GetMemberName(member),
                graph.Blocks.Length,
                blocks.Select(block => CreateBlockInfo(block, tree)).ToArray()));
            totalBlocks += blocks.Length;
        }

        return result;
    }

    private static CSharpControlFlowBlockInfo CreateBlockInfo(BasicBlock block, SyntaxTree tree)
    {
        IEnumerable<TextSpan> branchSpans = block.BranchValue is null
            ? Enumerable.Empty<TextSpan>()
            : new[] { block.BranchValue.Syntax.Span };
        TextSpan[] spans = block.Operations.Select(operation => operation.Syntax.Span)
            .Concat(branchSpans)
            .ToArray();
        int startLine = 0;
        int endLine = 0;
        if (spans.Length > 0)
        {
            startLine = tree.GetLineSpan(spans.MinBy(span => span.Start)).StartLinePosition.Line + 1;
            endLine = tree.GetLineSpan(spans.MaxBy(span => span.End)).EndLinePosition.Line + 1;
        }

        return new CSharpControlFlowBlockInfo(
            block.Ordinal,
            block.Kind.ToString(),
            startLine,
            endLine,
            FormatBranch(block.FallThroughSuccessor),
            FormatBranch(block.ConditionalSuccessor),
            Limit(block.BranchValue?.Syntax.ToString()));
    }

    private static string? FormatBranch(ControlFlowBranch? branch)
    {
        if (branch is null)
            return null;
        string destination = branch.Destination is null
            ? "exit"
            : $"B{branch.Destination.Ordinal}";
        return $"{destination} ({branch.Semantics})";
    }

    private static string GetMemberName(SyntaxNode member) => member switch
    {
        MethodDeclarationSyntax method => method.Identifier.ValueText,
        ConstructorDeclarationSyntax constructor => constructor.Identifier.ValueText,
        DestructorDeclarationSyntax destructor => $"~{destructor.Identifier.ValueText}",
        OperatorDeclarationSyntax op => $"operator {op.OperatorToken.ValueText}",
        ConversionOperatorDeclarationSyntax conversion => $"operator {conversion.Type}",
        AccessorDeclarationSyntax accessor => accessor.Keyword.ValueText,
        _ => member.Kind().ToString()
    };

    private static string? Limit(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        string compact = string.Join(" ", value.Split((char[]?)null,
            StringSplitOptions.RemoveEmptyEntries));
        return compact.Length <= MaximumBranchText
            ? compact
            : compact[..(MaximumBranchText - 1)] + "…";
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
            catch (Exception exception) when (exception is BadImageFormatException or IOException or UnauthorizedAccessException)
            {
                // Ignore a platform reference that cannot be loaded; syntax analysis remains available.
            }
        }

        return references;
    }
}
