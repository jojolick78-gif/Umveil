using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;
using Microsoft.CodeAnalysis.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Bounded semantic interprocedural taint propagation over one C# source file or an explicit source set.
/// Roslyn binds call sites; only unique, non-virtual source declarations are followed.
/// </summary>
internal static class CSharpInterproceduralFlowAnalyzer
{
    private const int MaximumSourceLength = 8 * 1024 * 1024;
    private const int MaximumProjectFiles = 128;
    private const long MaximumProjectSourceLength = 32L * 1024 * 1024;
    private const int MaximumProjectMethods = 8192;
    private const int MaximumProjectCallSites = 32768;
    private const int MaximumMethods = 512;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private const int MaximumCallDepth = 8;
    private const int MaximumUnseededCallDepth = 2;
    private const int MaximumInterproceduralCallExpansions = 2048;
    private const int MaximumFindings = 200;
    private const string ReturnStateKey = "\0return";
    private const string InvocationReturnPrefix = "\0call-return:";
    private const string ThisMemberStatePrefix = "\0this-member:";
    private const string ProcessStartInfoFileNameStatePrefix = "\0process-start-info-file-name:";
    private const int MaximumPathLength = 900;
    private static readonly Lazy<IReadOnlyList<MetadataReference>> PlatformReferences =
        new(CreatePlatformReferences, LazyThreadSafetyMode.ExecutionAndPublication);

    private readonly record struct InvocationKey(SyntaxTree Tree, int Start, int Length);
    private sealed record Taint(string Origin, int SourceLine, string Path);
    private sealed record ArgumentBinding(ArgumentSyntax Syntax, string ParameterName);
    private sealed record BoundCall(
        Callable Target,
        IReadOnlyList<ArgumentBinding> Arguments,
        bool UsedSingleCandidateFallback,
        bool CarriesThisMemberState);
    private sealed record SinkSite(
        IReadOnlyList<ArgumentSyntax> InputArguments,
        string? ProcessStartInfoVariable);
    private sealed record Callable(
        string Owner,
        string Name,
        ParameterListSyntax Parameters,
        BlockSyntax? Body,
        ExpressionSyntax? ExpressionBody,
        SyntaxNode Identity,
        string FilePath,
        SourceText SourceText);

    public static IReadOnlyList<SourceFinding> Analyze(
        string source,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.Length == 0 || source.Length > MaximumSourceLength)
            return Array.Empty<SourceFinding>();

        return AnalyzeCore(
            new Dictionary<string, string> { [string.Empty] = source },
            projectMode: false,
            cancellationToken);
    }

    /// <summary>
    /// Propagates taint across direct, compiler-resolved calls in an explicitly supplied set of
    /// C# source files. No project discovery, directory traversal, or arbitrary reference loading occurs.
    /// </summary>
    public static IReadOnlyList<SourceFinding> AnalyzeProject(
        IReadOnlyDictionary<string, string> sourceFiles,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sourceFiles);
        return AnalyzeCore(sourceFiles, projectMode: true, cancellationToken);
    }

    private static IReadOnlyList<SourceFinding> AnalyzeCore(
        IReadOnlyDictionary<string, string> sourceFiles,
        bool projectMode,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        int maximumFiles = projectMode ? MaximumProjectFiles : 1;
        int maximumMethods = projectMode ? MaximumProjectMethods : MaximumMethods;
        int maximumCallSites = projectMode ? MaximumProjectCallSites : int.MaxValue;
        long maximumTotalBytes = projectMode ? MaximumProjectSourceLength : MaximumSourceLength;
        var documents = new List<(string Path, SyntaxTree Tree, SourceText Text, CompilationUnitSyntax Root)>();
        var sourcePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long totalBytes = 0;
        int examinedSourceEntries = 0;

        foreach (KeyValuePair<string, string> item in sourceFiles
                     .OrderBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (examinedSourceEntries++ >= maximumFiles || documents.Count >= maximumFiles)
                break;

            string path = projectMode ? item.Key?.Trim() ?? string.Empty : string.Empty;
            string source = item.Value ?? string.Empty;
            if (projectMode &&
                (path.Length == 0 ||
                 !Path.GetExtension(path).Equals(".cs", StringComparison.OrdinalIgnoreCase) ||
                 !sourcePaths.Add(path)))
                continue;
            if (source.Length == 0 || source.IndexOf('\0') >= 0)
                continue;

            int sourceBytes;
            try
            {
                sourceBytes = StrictUtf8.GetByteCount(source);
            }
            catch (EncoderFallbackException)
            {
                continue;
            }

            if (sourceBytes > MaximumSourceLength || totalBytes + sourceBytes > maximumTotalBytes)
                continue;

            SyntaxTree tree = CSharpSyntaxTree.ParseText(
                source,
                CSharpParseOptions.Default,
                path,
                cancellationToken: cancellationToken);
            SourceText text = tree.GetText(cancellationToken);
            CompilationUnitSyntax root = tree.GetCompilationUnitRoot(cancellationToken);
            documents.Add((path, tree, text, root));
            totalBytes += sourceBytes;
        }

        if (documents.Count == 0)
            return Array.Empty<SourceFinding>();

        CSharpCompilation compilation = CSharpCompilation.Create(
            "Umveil.SemanticSourceFlow",
            documents.Select(document => document.Tree),
            PlatformReferences.Value,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        var semanticModels = documents.ToDictionary(
            document => document.Tree,
            document => compilation.GetSemanticModel(document.Tree, ignoreAccessibility: true));

        var declarations = new List<Callable>();
        foreach (var document in documents)
        {
            declarations.AddRange(document.Root.DescendantNodes().OfType<MethodDeclarationSyntax>()
                .Select(method => new Callable(
                    GetContainingTypeKey(method), method.Identifier.ValueText, method.ParameterList, method.Body,
                    method.ExpressionBody?.Expression, method, document.Path, document.Text)));
            declarations.AddRange(document.Root.DescendantNodes().OfType<LocalFunctionStatementSyntax>()
                .Select(method => new Callable(
                    GetContainingTypeKey(method), method.Identifier.ValueText, method.ParameterList, method.Body,
                    method.ExpressionBody?.Expression, method, document.Path, document.Text)));
        }

        if (declarations.Count > maximumMethods)
            declarations = declarations.Take(maximumMethods).ToList();

        var callablesBySymbol = new Dictionary<ISymbol, Callable>(SymbolEqualityComparer.Default);
        foreach (Callable declaration in declarations)
        {
            cancellationToken.ThrowIfCancellationRequested();
            SemanticModel semanticModel = semanticModels[declaration.Identity.SyntaxTree];
            ISymbol? declaredSymbol = declaration.Identity switch
            {
                MethodDeclarationSyntax method => semanticModel.GetDeclaredSymbol(method, cancellationToken),
                LocalFunctionStatementSyntax localFunction => semanticModel.GetDeclaredSymbol(localFunction, cancellationToken),
                _ => null
            };
            if (declaredSymbol is not IMethodSymbol methodSymbol)
                continue;

            IMethodSymbol key = methodSymbol.OriginalDefinition;
            if (!callablesBySymbol.TryGetValue(key, out Callable? existing) ||
                (!HasExecutableBody(existing) && HasExecutableBody(declaration)))
                callablesBySymbol[key] = declaration;
        }

        var resolvedCalls = new Dictionary<InvocationKey, BoundCall>();
        var sinkSites = new Dictionary<InvocationKey, SinkSite>();
        int examinedCallSites = 0;
        foreach (var document in documents)
        {
            cancellationToken.ThrowIfCancellationRequested();
            SemanticModel semanticModel = semanticModels[document.Tree];
            foreach (InvocationExpressionSyntax invocation in document.Root.DescendantNodes()
                         .OfType<InvocationExpressionSyntax>())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (examinedCallSites >= maximumCallSites)
                    break;
                examinedCallSites++;

                SymbolInfo symbolInfo = semanticModel.GetSymbolInfo(invocation, cancellationToken);
                if (symbolInfo.Symbol is IMethodSymbol sinkMethod &&
                    TryCreateProcessStartSinkSite(semanticModel, invocation, sinkMethod, cancellationToken) is SinkSite sinkSite)
                {
                    sinkSites[new InvocationKey(invocation.SyntaxTree, invocation.SpanStart, invocation.Span.Length)] = sinkSite;
                }

                IMethodSymbol? methodSymbol = symbolInfo.Symbol as IMethodSymbol;
                Callable? target = null;
                bool usedSingleCandidateFallback = false;

                if (methodSymbol is null)
                {
                    // Missing host-framework types may leave one local method candidate. Only use
                    // this conservative fallback for exact positional/by-value arity.
                    if (symbolInfo.CandidateSymbols.Length != 1 ||
                        symbolInfo.CandidateSymbols[0] is not IMethodSymbol candidate ||
                        !callablesBySymbol.TryGetValue(candidate.OriginalDefinition, out target) ||
                        candidate.ReducedFrom is not null ||
                        candidate.IsAbstract || candidate.IsVirtual || candidate.IsOverride ||
                        candidate.IsExtern || candidate.ContainingType.TypeKind == TypeKind.Interface ||
                        candidate.Parameters.Length != invocation.ArgumentList.Arguments.Count ||
                        candidate.Parameters.Any(parameter =>
                            parameter.IsOptional || parameter.IsParams || parameter.RefKind != RefKind.None) ||
                        invocation.ArgumentList.Arguments.Any(argument =>
                            argument.NameColon is not null || argument.RefOrOutKeyword.RawKind != 0))
                    {
                        continue;
                    }

                    methodSymbol = candidate;
                    usedSingleCandidateFallback = true;
                }
                else if (symbolInfo.CandidateSymbols.Length != 0 ||
                         methodSymbol.ReducedFrom is not null ||
                         methodSymbol.IsAbstract || methodSymbol.IsVirtual || methodSymbol.IsOverride ||
                         methodSymbol.IsExtern || methodSymbol.ContainingType.TypeKind == TypeKind.Interface ||
                         !callablesBySymbol.TryGetValue(methodSymbol.OriginalDefinition, out target))
                {
                    continue;
                }

                if (target is null || !IsLocalFunctionInScope(target, invocation))
                    continue;

                ArgumentBinding[] arguments;
                if (usedSingleCandidateFallback)
                {
                    arguments = invocation.ArgumentList.Arguments
                        .Select((argument, index) => new ArgumentBinding(
                            argument, methodSymbol.Parameters[index].Name))
                        .ToArray();
                }
                else
                {
                    if (semanticModel.GetOperation(invocation, cancellationToken) is not IInvocationOperation operation)
                        continue;

                    arguments = operation.Arguments
                        .Where(argument => argument.Syntax is ArgumentSyntax &&
                            argument.Parameter is { RefKind: RefKind.None })
                        .Select(argument => new ArgumentBinding(
                            (ArgumentSyntax)argument.Syntax, argument.Parameter!.Name))
                        .ToArray();
                }

                bool carriesThisMemberState =
                    target.Owner == GetContainingTypeKey(invocation) &&
                    invocation.Expression is MemberAccessExpressionSyntax receiverCall &&
                    IsThisInstanceReceiver(semanticModel, receiverCall.Expression, invocation, cancellationToken);

                resolvedCalls[new InvocationKey(invocation.SyntaxTree, invocation.SpanStart, invocation.Span.Length)] =
                    new BoundCall(target, arguments, usedSingleCandidateFallback, carriesThisMemberState);
            }

            if (examinedCallSites >= maximumCallSites)
                break;
        }

        var findings = new List<SourceFinding>();
        int[] callBudget = [MaximumInterproceduralCallExpansions];
        foreach (Callable callable in declarations)
        {
            cancellationToken.ThrowIfCancellationRequested();
            AnalyzeCallable(callable, new Dictionary<string, Taint>(StringComparer.Ordinal),
                resolvedCalls, sinkSites, callable.SourceText, findings, new HashSet<SyntaxNode>(), 0, callBudget, cancellationToken);
            if (findings.Count >= MaximumFindings)
                break;
        }

        return findings
            .DistinctBy(item => (item.RuleId, item.SourceFile, item.LineNumber, item.Description))
            .Take(MaximumFindings)
            .ToArray();
    }

    private static bool HasExecutableBody(Callable callable) =>
        callable.Body is not null || callable.ExpressionBody is not null;

    private static Taint? AnalyzeCallable(
        Callable callable,
        Dictionary<string, Taint> state,
        IReadOnlyDictionary<InvocationKey, BoundCall> resolvedCalls,
        IReadOnlyDictionary<InvocationKey, SinkSite> sinkSites,
        SourceText sourceText,
        List<SourceFinding> findings,
        HashSet<SyntaxNode> activeCallStack,
        int depth,
        int[] callBudget,
        CancellationToken cancellationToken)
    {
        if (depth > MaximumCallDepth || !activeCallStack.Add(callable.Identity))
            return null;

        // Recursive callees must use their own syntax tree's line map.
        sourceText = callable.SourceText;
        try
        {
            foreach (ParameterSyntax parameter in callable.Parameters.Parameters)
                state.TryAdd(parameter.Identifier.ValueText,
                    state.TryGetValue(parameter.Identifier.ValueText, out Taint? existing) ? existing :
                    new Taint(string.Empty, 0, string.Empty));

            if (callable.Body is not null)
                AnalyzeStatement(callable.Body, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
            else if (callable.ExpressionBody is not null)
            {
                AnalyzeExpression(callable.ExpressionBody, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                Taint? expressionTaint = FindTaint(callable.ExpressionBody, state, sourceText);
                if (expressionTaint is not null)
                    state[ReturnStateKey] = expressionTaint;
            }

            return state.TryGetValue(ReturnStateKey, out Taint? returned) &&
                   !string.IsNullOrEmpty(returned.Path)
                ? returned
                : null;
        }
        finally
        {
            state.Remove(ReturnStateKey);
            activeCallStack.Remove(callable.Identity);
        }
    }

    private static void AnalyzeStatement(
        StatementSyntax statement,
        Dictionary<string, Taint> state,
        IReadOnlyDictionary<InvocationKey, BoundCall> resolvedCalls,
        IReadOnlyDictionary<InvocationKey, SinkSite> sinkSites,
        SourceText sourceText,
        List<SourceFinding> findings,
        HashSet<SyntaxNode> activeCallStack,
        int depth,
        int[] callBudget,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        switch (statement)
        {
            case BlockSyntax block:
                foreach (StatementSyntax child in block.Statements)
                {
                    AnalyzeStatement(child, state, resolvedCalls, sinkSites, sourceText, findings,
                        activeCallStack, depth, callBudget, cancellationToken);
                    if (findings.Count >= MaximumFindings)
                        return;
                }
                break;

            case LocalFunctionStatementSyntax:
                // The local function is indexed and analyzed independently.
                break;

            case LocalDeclarationStatementSyntax declaration:
                foreach (VariableDeclaratorSyntax variable in declaration.Declaration.Variables)
                {
                    string name = variable.Identifier.ValueText;
                    state.Remove(GetProcessStartInfoFileNameStateKey(name));
                    if (variable.Initializer is null)
                    {
                        state.Remove(name);
                        continue;
                    }

                    AnalyzeExpression(variable.Initializer.Value, state, resolvedCalls, sinkSites, sourceText,
                        findings, activeCallStack, depth, callBudget, cancellationToken);
                    Taint? taint = FindTaint(variable.Initializer.Value, state, sourceText);
                    if (taint is null) state.Remove(name);
                    else state[name] = taint with
                    {
                        Path = AppendPath(taint.Path, $"{name} (line {LineOf(variable, sourceText)})")
                    };
                }
                break;

            case ExpressionStatementSyntax expression:
                AnalyzeExpression(expression.Expression, state, resolvedCalls, sinkSites, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                break;

            case IfStatementSyntax conditional:
                AnalyzeExpression(conditional.Condition, state, resolvedCalls, sinkSites, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                var thenState = Clone(state);
                AnalyzeStatement(conditional.Statement, thenState, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                var elseState = Clone(state);
                if (conditional.Else is not null)
                    AnalyzeStatement(conditional.Else.Statement, elseState, resolvedCalls, sinkSites, sourceText,
                        findings, activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, thenState, elseState);
                break;

            case SwitchStatementSyntax switchStatement:
                AnalyzeExpression(switchStatement.Expression, state, resolvedCalls, sinkSites, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                var switchBranches = new List<Dictionary<string, Taint>> { Clone(state) };
                foreach (SwitchSectionSyntax section in switchStatement.Sections)
                {
                    var branchState = Clone(state);
                    foreach (StatementSyntax child in section.Statements)
                        AnalyzeStatement(child, branchState, resolvedCalls, sinkSites, sourceText, findings,
                            activeCallStack, depth, callBudget, cancellationToken);
                    switchBranches.Add(branchState);
                }
                MergeInto(state, switchBranches.ToArray());
                break;

            case ForStatementSyntax forStatement:
                if (forStatement.Declaration is not null)
                {
                    foreach (VariableDeclaratorSyntax variable in forStatement.Declaration.Variables)
                    {
                        if (variable.Initializer is null) continue;
                        AnalyzeExpression(variable.Initializer.Value, state, resolvedCalls, sinkSites, sourceText,
                            findings, activeCallStack, depth, callBudget, cancellationToken);
                        Taint? initializerTaint = FindTaint(variable.Initializer.Value, state, sourceText);
                        if (initializerTaint is null) state.Remove(variable.Identifier.ValueText);
                        else state[variable.Identifier.ValueText] = initializerTaint;
                    }
                }
                foreach (ExpressionSyntax initializer in forStatement.Initializers)
                    AnalyzeExpression(initializer, state, resolvedCalls, sinkSites, sourceText, findings,
                        activeCallStack, depth, callBudget, cancellationToken);
                if (forStatement.Condition is not null)
                    AnalyzeExpression(forStatement.Condition, state, resolvedCalls, sinkSites, sourceText, findings,
                        activeCallStack, depth, callBudget, cancellationToken);
                var forState = Clone(state);
                AnalyzeStatement(forStatement.Statement, forState, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                foreach (ExpressionSyntax incrementor in forStatement.Incrementors)
                    AnalyzeExpression(incrementor, forState, resolvedCalls, sinkSites, sourceText, findings,
                        activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, state, forState);
                break;

            case DoStatementSyntax doStatement:
                var doState = Clone(state);
                AnalyzeStatement(doStatement.Statement, doState, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                AnalyzeExpression(doStatement.Condition, doState, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, state, doState);
                break;

            case ForEachStatementSyntax loop:
                AnalyzeExpression(loop.Expression, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                Taint? itemTaint = FindTaint(loop.Expression, state, sourceText);
                var loopState = Clone(state);
                if (itemTaint is not null)
                    loopState[loop.Identifier.ValueText] = itemTaint with
                    {
                        Path = AppendPath(itemTaint.Path, $"{loop.Identifier.ValueText} (foreach)")
                    };
                AnalyzeStatement(loop.Statement, loopState, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, state, loopState);
                break;

            case WhileStatementSyntax loop:
                AnalyzeExpression(loop.Condition, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                var whileState = Clone(state);
                AnalyzeStatement(loop.Statement, whileState, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, state, whileState);
                break;

            case ReturnStatementSyntax { Expression: not null } returned:
                AnalyzeExpression(returned.Expression, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                Taint? returnTaint = FindTaint(returned.Expression, state, sourceText);
                if (returnTaint is not null)
                    state[ReturnStateKey] = returnTaint;
                break;

            case ThrowStatementSyntax { Expression: not null } thrown:
                AnalyzeExpression(thrown.Expression, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case TryStatementSyntax tryStatement:
                var tryState = Clone(state);
                AnalyzeStatement(tryStatement.Block, tryState, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                var branches = new List<Dictionary<string, Taint>> { Clone(state), tryState };
                foreach (CatchClauseSyntax clause in tryStatement.Catches)
                {
                    var catchState = Clone(state);
                    AnalyzeStatement(clause.Block, catchState, resolvedCalls, sinkSites, sourceText, findings,
                        activeCallStack, depth, callBudget, cancellationToken);
                    branches.Add(catchState);
                }
                MergeInto(state, branches.ToArray());
                if (tryStatement.Finally is not null)
                    AnalyzeStatement(tryStatement.Finally.Block, state, resolvedCalls, sinkSites, sourceText,
                        findings, activeCallStack, depth, callBudget, cancellationToken);
                break;

            case UsingStatementSyntax usingStatement:
                if (usingStatement.Declaration is not null)
                {
                    foreach (VariableDeclaratorSyntax variable in usingStatement.Declaration.Variables)
                    {
                        if (variable.Initializer is null) continue;
                        AnalyzeExpression(variable.Initializer.Value, state, resolvedCalls, sinkSites, sourceText,
                            findings, activeCallStack, depth, callBudget, cancellationToken);
                        Taint? taint = FindTaint(variable.Initializer.Value, state, sourceText);
                        if (taint is null) state.Remove(variable.Identifier.ValueText);
                        else state[variable.Identifier.ValueText] = taint;
                    }
                }
                if (usingStatement.Expression is not null)
                    AnalyzeExpression(usingStatement.Expression, state, resolvedCalls, sinkSites, sourceText,
                        findings, activeCallStack, depth, callBudget, cancellationToken);
                AnalyzeStatement(usingStatement.Statement, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case LockStatementSyntax lockStatement:
                AnalyzeExpression(lockStatement.Expression, state, resolvedCalls, sinkSites, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                AnalyzeStatement(lockStatement.Statement, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case CheckedStatementSyntax checkedStatement:
                AnalyzeStatement(checkedStatement.Block, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case UnsafeStatementSyntax unsafeStatement:
                AnalyzeStatement(unsafeStatement.Block, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case FixedStatementSyntax fixedStatement:
                foreach (VariableDeclaratorSyntax variable in fixedStatement.Declaration.Variables)
                {
                    if (variable.Initializer is null) continue;
                    AnalyzeExpression(variable.Initializer.Value, state, resolvedCalls, sinkSites, sourceText,
                        findings, activeCallStack, depth, callBudget, cancellationToken);
                    Taint? fixedTaint = FindTaint(variable.Initializer.Value, state, sourceText);
                    if (fixedTaint is null) state.Remove(variable.Identifier.ValueText);
                    else state[variable.Identifier.ValueText] = fixedTaint;
                }
                AnalyzeStatement(fixedStatement.Statement, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case ForEachVariableStatementSyntax deconstructionLoop:
                AnalyzeExpression(deconstructionLoop.Expression, state, resolvedCalls, sinkSites, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                Taint? deconstructedTaint = FindTaint(deconstructionLoop.Expression, state, sourceText);
                var deconstructionState = Clone(state);
                if (deconstructedTaint is not null)
                {
                    foreach (SingleVariableDesignationSyntax designation in
                        deconstructionLoop.Variable.DescendantNodesAndSelf().OfType<SingleVariableDesignationSyntax>())
                        deconstructionState[designation.Identifier.ValueText] = deconstructedTaint with
                        {
                            Path = AppendPath(deconstructedTaint.Path, $"{designation.Identifier.ValueText} (foreach)")
                        };
                }
                AnalyzeStatement(deconstructionLoop.Statement, deconstructionState, resolvedCalls, sinkSites, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, state, deconstructionState);
                break;

            case LabeledStatementSyntax labeled:
                AnalyzeStatement(labeled.Statement, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;
        }
    }

    private static void AnalyzeExpression(
        ExpressionSyntax expression,
        Dictionary<string, Taint> state,
        IReadOnlyDictionary<InvocationKey, BoundCall> resolvedCalls,
        IReadOnlyDictionary<InvocationKey, SinkSite> sinkSites,
        SourceText sourceText,
        List<SourceFinding> findings,
        HashSet<SyntaxNode> activeCallStack,
        int depth,
        int[] callBudget,
        CancellationToken cancellationToken)
    {
        IEnumerable<SyntaxNode> nodes = expression
            .DescendantNodesAndSelf(node => node == expression || node is not AnonymousFunctionExpressionSyntax)
            .Where(node => node is AssignmentExpressionSyntax or InvocationExpressionSyntax)
            // Process nested calls before their callers, and assignments after their right-hand side.
            .OrderBy(node => node.Span.Length)
            .ThenBy(node => node.SpanStart);

        foreach (SyntaxNode node in nodes)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (node is AssignmentExpressionSyntax assignment)
            {
                if (GetProcessStartInfoFileNameStateKey(assignment.Left) is string processStartInfoKey)
                {
                    Taint? propertyTaint = FindTaint(assignment.Right, state, sourceText);
                    if (propertyTaint is null)
                        state.Remove(processStartInfoKey);
                    else
                        state[processStartInfoKey] = propertyTaint with
                        {
                            Path = AppendPath(propertyTaint.Path,
                                $"{assignment.Left} (line {LineOf(assignment, sourceText)})")
                        };
                }
                else if (GetAssignedIdentifier(assignment.Left) is string variable)
                {
                    Taint? taint = FindTaint(assignment.Right, state, sourceText);
                    if (taint is null) state.Remove(variable);
                    else state[variable] = taint with
                    {
                        Path = AppendPath(taint.Path, $"{assignment.Left} (line {LineOf(assignment, sourceText)})")
                    };

                    if (assignment.Left is IdentifierNameSyntax)
                        state.Remove(GetProcessStartInfoFileNameStateKey(variable));
                }
            }
            else if (node is InvocationExpressionSyntax invocation)
            {
                InvocationKey invocationKey = new(invocation.SyntaxTree, invocation.SpanStart, invocation.Span.Length);
                bool isProcessStartInfoSink =
                    sinkSites.TryGetValue(invocationKey, out SinkSite? recognizedSink) &&
                    recognizedSink.ProcessStartInfoVariable is not null;
                if (!isProcessStartInfoSink)
                {
                    // A call receiving the mutable object may change its FileName. Drop the
                    // tracked property state rather than assuming the callee cannot mutate it.
                    foreach (ArgumentSyntax argument in invocation.ArgumentList.Arguments)
                    {
                        if (argument.Expression is IdentifierNameSyntax identifier)
                            state.Remove(GetProcessStartInfoFileNameStateKey(identifier.Identifier.ValueText));
                    }
                }

                AddSinkFinding(invocation, sinkSites, state, sourceText, findings);
                Taint? returned = PropagateIntoLocalMethod(invocation, state, resolvedCalls, sinkSites, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                if (returned is not null)
                    state[GetInvocationReturnKey(invocation)] = returned;
            }

            if (findings.Count >= MaximumFindings)
                return;
        }
    }

    private static Taint? PropagateIntoLocalMethod(
        InvocationExpressionSyntax invocation,
        Dictionary<string, Taint> state,
        IReadOnlyDictionary<InvocationKey, BoundCall> resolvedCalls,
        IReadOnlyDictionary<InvocationKey, SinkSite> sinkSites,
        SourceText sourceText,
        List<SourceFinding> findings,
        HashSet<SyntaxNode> activeCallStack,
        int depth,
        int[] callBudget,
        CancellationToken cancellationToken)
    {
        if (depth >= MaximumCallDepth ||
            !resolvedCalls.TryGetValue(
                new InvocationKey(invocation.SyntaxTree, invocation.SpanStart, invocation.Span.Length),
                out BoundCall? boundCall))
        {
            return null;
        }

        Callable target = boundCall.Target;
        var parameterState = new Dictionary<string, Taint>(StringComparer.Ordinal);
        bool hasTaintedArgument = false;
        int callLine = LineOf(invocation, sourceText);
        foreach (ArgumentBinding binding in boundCall.Arguments)
        {
            Taint? taint = FindTaint(binding.Syntax.Expression, state, sourceText);
            if (taint is null) continue;

            parameterState[binding.ParameterName] = taint with
            {
                Path = AppendPath(taint.Path,
                    $"{invocation.Expression}({binding.ParameterName}) at line {callLine}" +
                    (boundCall.UsedSingleCandidateFallback
                        ? " [single local candidate; source type unresolved]"
                        : string.Empty))
            };
            hasTaintedArgument = true;
        }

        bool carriesThisMemberState = boundCall.CarriesThisMemberState;
        if (carriesThisMemberState)
        {
            foreach ((string key, Taint value) in state)
                if (key.StartsWith(ThisMemberStatePrefix, StringComparison.Ordinal))
                    parameterState[key] = value with
                    {
                        Path = AppendPath(value.Path,
                            $"{invocation.Expression} (this-member state) at line {callLine}")
                    };
        }

        bool hasTaintedThisMemberState = parameterState.Any(pair =>
            pair.Key.StartsWith(ThisMemberStatePrefix, StringComparison.Ordinal) &&
            !string.IsNullOrEmpty(pair.Value.Path));
        bool readsUntrustedSource = target.Body?.DescendantNodesAndSelf().Any(CSharpInputSourceDetector.IsUntrustedSource) == true ||
            target.ExpressionBody?.DescendantNodesAndSelf().Any(CSharpInputSourceDetector.IsUntrustedSource) == true;
        bool withinUnseededDepth = boundCall.Arguments.Count == 0 && depth < MaximumUnseededCallDepth;
        if (!hasTaintedArgument && !hasTaintedThisMemberState && !readsUntrustedSource && !withinUnseededDepth)
            return null;
        if (callBudget[0] <= 0)
            return null;

        callBudget[0]--;
        Taint? returned = AnalyzeCallable(target, parameterState, resolvedCalls, sinkSites, sourceText, findings,
            activeCallStack, depth + 1, callBudget, cancellationToken);

        if (carriesThisMemberState)
        {
            foreach (string key in state.Keys
                         .Where(key => key.StartsWith(ThisMemberStatePrefix, StringComparison.Ordinal))
                         .ToArray())
            {
                if (parameterState.TryGetValue(key, out Taint? updated) &&
                    !string.IsNullOrEmpty(updated.Path))
                    state[key] = updated;
                else
                    state.Remove(key);
            }

            foreach ((string key, Taint value) in parameterState)
                if (key.StartsWith(ThisMemberStatePrefix, StringComparison.Ordinal) &&
                    !string.IsNullOrEmpty(value.Path))
                    state[key] = value;
        }

        if (returned is null)
            return null;

        int returnCallLine = LineOf(invocation, sourceText);
        return returned with
        {
            Path = AppendPath(returned.Path,
                $"{invocation.Expression} returned at line {returnCallLine}")
        };
    }

    private static SinkSite? TryCreateProcessStartSinkSite(
        SemanticModel semanticModel,
        InvocationExpressionSyntax invocation,
        IMethodSymbol methodSymbol,
        CancellationToken cancellationToken)
    {
        // Bind only the real .NET Process API, not a user-defined type with the same name.
        if (methodSymbol.Name != "Start" ||
            !methodSymbol.IsStatic ||
            methodSymbol.ContainingType.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat) !=
                "global::System.Diagnostics.Process" ||
            !StringComparer.Ordinal.Equals(
                methodSymbol.ContainingAssembly.Identity.Name,
                typeof(global::System.Diagnostics.Process).Assembly.GetName().Name) ||
            methodSymbol.Parameters.Length == 0 ||
            semanticModel.GetOperation(invocation, cancellationToken) is not IInvocationOperation operation)
        {
            return null;
        }

        ITypeSymbol parameterType = methodSymbol.Parameters[0].Type;
        ArgumentSyntax[] firstArguments = operation.Arguments
            .Where(argument =>
                argument.Parameter?.Ordinal == 0 &&
                argument.ArgumentKind != ArgumentKind.DefaultValue &&
                argument.Syntax is ArgumentSyntax)
            .Select(argument => (ArgumentSyntax)argument.Syntax)
            .ToArray();

        if (firstArguments.Length != 1)
            return null;

        if (parameterType.SpecialType == SpecialType.System_String)
            return new SinkSite(firstArguments, ProcessStartInfoVariable: null);

        // ProcessStartInfo support is intentionally restricted to a direct local variable
        // of the exact framework type. Object aliases and heap references are not inferred.
        if (parameterType.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat) !=
                "global::System.Diagnostics.ProcessStartInfo" ||
            !StringComparer.Ordinal.Equals(
                parameterType.ContainingAssembly.Identity.Name,
                typeof(global::System.Diagnostics.ProcessStartInfo).Assembly.GetName().Name))
        {
            return null;
        }

        ExpressionSyntax argumentExpression = firstArguments[0].Expression;
        while (argumentExpression is ParenthesizedExpressionSyntax parenthesized)
            argumentExpression = parenthesized.Expression;

        if (argumentExpression is not IdentifierNameSyntax identifier ||
            semanticModel.GetSymbolInfo(identifier, cancellationToken).Symbol is not ILocalSymbol local ||
            !SymbolEqualityComparer.Default.Equals(
                semanticModel.GetTypeInfo(argumentExpression, cancellationToken).Type,
                parameterType))
        {
            return null;
        }

        return new SinkSite(Array.Empty<ArgumentSyntax>(), local.Name);
    }

    private static void AddSinkFinding(
        InvocationExpressionSyntax invocation,
        IReadOnlyDictionary<InvocationKey, SinkSite> sinkSites,
        IReadOnlyDictionary<string, Taint> state,
        SourceText sourceText,
        List<SourceFinding> findings)
    {
        InvocationKey key = new(invocation.SyntaxTree, invocation.SpanStart, invocation.Span.Length);
        bool resolvedProcessStart = sinkSites.TryGetValue(key, out SinkSite? sinkSite);
        string target = invocation.Expression.ToString();
        string method = GetInvokedMemberName(invocation.Expression);
        bool sqlSink = !resolvedProcessStart &&
            (method is "ExecuteNonQuery" or "ExecuteReader" or "ExecuteScalar" or
                "ExecuteSqlRaw" or "FromSqlRaw" or "FromSqlInterpolated" or "SqlQuery");
        bool commandSink = !resolvedProcessStart &&
            ((method.Equals("exec", StringComparison.OrdinalIgnoreCase) &&
              target.Contains("Runtime", StringComparison.OrdinalIgnoreCase)) ||
             method.Equals("eval", StringComparison.OrdinalIgnoreCase) ||
             method.Equals("InvokeExpression", StringComparison.OrdinalIgnoreCase));
        if (!resolvedProcessStart && !sqlSink && !commandSink)
            return;

        IEnumerable<ExpressionSyntax> sinkArguments = resolvedProcessStart
            ? sinkSite!.InputArguments.Select(argument => argument.Expression)
            : invocation.ArgumentList.Arguments.Select(argument => argument.Expression);
        Taint? taint;
        if (resolvedProcessStart && sinkSite!.ProcessStartInfoVariable is string processStartInfoVariable)
        {
            state.TryGetValue(GetProcessStartInfoFileNameStateKey(processStartInfoVariable), out taint);
        }
        else
        {
            taint = sinkArguments
                .Select(argument => FindTaint(argument, state, sourceText))
                .FirstOrDefault(item => item is not null);
        }
        if (taint is null)
            return;

        int line = LineOf(invocation, sourceText);
        string ruleId = sqlSink ? "UMV-SRC-010" : "UMV-SRC-009";
        string title = resolvedProcessStart
            ? "Untrusted input reaches System.Diagnostics.Process.Start"
            : sqlSink
                ? "Untrusted input reaches a SQL execution sink"
                : "Untrusted input reaches a command or code-execution sink";
        string processSinkEvidence = sinkSite?.ProcessStartInfoVariable is not null
            ? "Roslyn resolved the framework ProcessStartInfo overload, and the directly named local's FileName property carries the tainted value."
            : "Roslyn resolved this call to System.Diagnostics.Process.Start and the tainted value is bound to its string fileName parameter.";
        string description = resolvedProcessStart
            ? $"C# interprocedural AST flow trace (Roslyn semantic binding): {taint.Path} -> {target}(...) at line {line}. {processSinkEvidence}"
            : sqlSink
                ? $"C# interprocedural AST flow trace: {taint.Path} -> {target}(...) at line {line}. A request/input-controlled value reaches a SQL execution API."
                : $"C# interprocedural AST flow trace: {taint.Path} -> {target}(...) at line {line}. A request/input-controlled value reaches a process or dynamic-evaluation API.";
        string recommendation = sqlSink
            ? "Use parameterized queries and bind untrusted values as parameters. Avoid raw SQL string concatenation."
            : "Use a fixed, trusted executable path. Do not let request-controlled data choose the executable; validate arguments separately and avoid shell execution.";

        int evidenceLine = Math.Clamp(line - 1, 0, sourceText.Lines.Count - 1);
        string evidence = sourceText.Lines[evidenceLine].ToString().Trim();
        if (evidence.Length > 180) evidence = evidence[..179] + "…";

        string confidence = taint.Path.Contains(
            "[single local candidate; source type unresolved]", StringComparison.Ordinal)
            ? "Low"
            : "Medium";
        findings.Add(new SourceFinding(ruleId, "High", title, line, evidence,
            description, recommendation, confidence,
            string.IsNullOrWhiteSpace(invocation.SyntaxTree.FilePath)
                ? null
                : invocation.SyntaxTree.FilePath));
    }

    private static Taint? FindTaint(
        ExpressionSyntax expression,
        IReadOnlyDictionary<string, Taint> state,
        SourceText sourceText)
    {
        foreach (SyntaxNode node in expression.DescendantNodesAndSelf())
        {
            if (node is InvocationExpressionSyntax invocation &&
                state.TryGetValue(GetInvocationReturnKey(invocation), out Taint? returned) &&
                !string.IsNullOrEmpty(returned.Path))
                return returned;

            if (node is MemberAccessExpressionSyntax member &&
                GetThisMemberStateKey(member) is string memberKey &&
                state.TryGetValue(memberKey, out Taint? memberTaint) &&
                !string.IsNullOrEmpty(memberTaint.Path))
                return memberTaint;

            if (node is MemberAccessExpressionSyntax processInfoMember &&
                GetProcessStartInfoFileNameStateKey(processInfoMember) is string processInfoKey &&
                state.TryGetValue(processInfoKey, out Taint? processInfoTaint) &&
                !string.IsNullOrEmpty(processInfoTaint.Path))
                return processInfoTaint;

            if (node is IdentifierNameSyntax identifier &&
                state.TryGetValue(identifier.Identifier.ValueText, out Taint? taint) &&
                !string.IsNullOrEmpty(taint.Path))
                return taint;

            if (CSharpInputSourceDetector.IsUntrustedSource(node))
            {
                string origin = node.ToString();
                int line = LineOf(node, sourceText);
                string file = node.SyntaxTree.FilePath;
                string location = string.IsNullOrWhiteSpace(file)
                    ? $"line {line}"
                    : $"{Path.GetFileName(file)}:line {line}";
                return new Taint(origin, line, $"{origin} ({location})");
            }
        }

        return null;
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
                // An unavailable platform reference must not abort source analysis.
            }
        }

        return references;
    }

    private static bool HasSupportedLocalReceiver(ExpressionSyntax expression) =>
        expression is IdentifierNameSyntax or GenericNameSyntax ||
        expression is MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax };

    private static bool HasExplicitBaseTypes(SyntaxNode node)
    {
        TypeDeclarationSyntax? containingType = node.Ancestors()
            .OfType<TypeDeclarationSyntax>()
            .FirstOrDefault();
        return containingType?.BaseList is BaseListSyntax baseList && baseList.Types.Count > 0;
    }

    private static bool IsThisInstanceReceiver(
        SemanticModel semanticModel,
        ExpressionSyntax receiver,
        InvocationExpressionSyntax invocation,
        CancellationToken cancellationToken)
    {
        while (receiver is ParenthesizedExpressionSyntax parenthesized)
            receiver = parenthesized.Expression;

        if (receiver is ThisExpressionSyntax)
            return true;

        if (receiver is not IdentifierNameSyntax identifier ||
            semanticModel.GetSymbolInfo(identifier, cancellationToken).Symbol is not ILocalSymbol local)
        {
            return false;
        }

        SyntaxNode? callable = invocation.Ancestors().FirstOrDefault(node =>
            node is BaseMethodDeclarationSyntax or LocalFunctionStatementSyntax or AccessorDeclarationSyntax or
                ParenthesizedLambdaExpressionSyntax or SimpleLambdaExpressionSyntax or AnonymousMethodExpressionSyntax);
        if (callable is null)
            return false;

        return IsLocalAliasOfThis(
            semanticModel,
            local,
            invocation,
            callable,
            new HashSet<ISymbol>(SymbolEqualityComparer.Default),
            cancellationToken);
    }

    private static bool IsLocalAliasOfThis(
        SemanticModel semanticModel,
        ILocalSymbol local,
        SyntaxNode useLocation,
        SyntaxNode callable,
        HashSet<ISymbol> visited,
        CancellationToken cancellationToken)
    {
        if (!visited.Add(local))
            return false;

        VariableDeclaratorSyntax? declaration = local.DeclaringSyntaxReferences
            .Select(reference => reference.GetSyntax(cancellationToken))
            .OfType<VariableDeclaratorSyntax>()
            .SingleOrDefault();
        if (declaration?.Initializer is null ||
            !callable.Span.Contains(declaration.Span) ||
            declaration.SpanStart >= useLocation.SpanStart ||
            IsLocalReassignedBefore(semanticModel, local, declaration, useLocation, callable, cancellationToken))
        {
            return false;
        }

        ExpressionSyntax initializer = declaration.Initializer.Value;
        while (initializer is ParenthesizedExpressionSyntax parenthesized)
            initializer = parenthesized.Expression;

        if (initializer is ThisExpressionSyntax)
            return true;

        if (initializer is IdentifierNameSyntax sourceIdentifier &&
            semanticModel.GetSymbolInfo(sourceIdentifier, cancellationToken).Symbol is ILocalSymbol sourceLocal)
        {
            // Resolve the source local at the alias declaration site. This respects lexical
            // binding and ensures the source alias was still stable when it was copied.
            return IsLocalAliasOfThis(
                semanticModel,
                sourceLocal,
                declaration,
                callable,
                visited,
                cancellationToken);
        }

        return false;
    }

    private static bool IsLocalReassignedBefore(
        SemanticModel semanticModel,
        ILocalSymbol local,
        VariableDeclaratorSyntax declaration,
        SyntaxNode useLocation,
        SyntaxNode callable,
        CancellationToken cancellationToken)
    {
        foreach (AssignmentExpressionSyntax assignment in callable.DescendantNodes()
                     .OfType<AssignmentExpressionSyntax>())
        {
            if (assignment.SpanStart <= declaration.Span.End ||
                assignment.SpanStart >= useLocation.SpanStart)
            {
                continue;
            }

            if (SymbolEqualityComparer.Default.Equals(
                    semanticModel.GetSymbolInfo(assignment.Left, cancellationToken).Symbol,
                    local))
            {
                return true;
            }
        }

        foreach (ArgumentSyntax argument in callable.DescendantNodes().OfType<ArgumentSyntax>())
        {
            if (argument.RefOrOutKeyword.RawKind == 0 ||
                argument.SpanStart <= declaration.Span.End ||
                argument.SpanStart >= useLocation.SpanStart)
            {
                continue;
            }

            if (SymbolEqualityComparer.Default.Equals(
                    semanticModel.GetSymbolInfo(argument.Expression, cancellationToken).Symbol,
                    local))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsLocalFunctionInScope(
        Callable callable,
        InvocationExpressionSyntax invocation)
    {
        if (callable.Identity is not LocalFunctionStatementSyntax localFunction)
            return true;

        SyntaxNode? declarationScope = localFunction.Ancestors()
            .FirstOrDefault(ancestor => ancestor is BlockSyntax or SwitchSectionSyntax);
        return declarationScope is not null &&
               invocation.Ancestors().Any(ancestor => ReferenceEquals(ancestor, declarationScope));
    }

    private static bool IsShadowedByLocalValue(InvocationExpressionSyntax invocation, string name)
    {
        foreach (SyntaxNode ancestor in invocation.Ancestors())
        {
            IEnumerable<ParameterSyntax> parameters = ancestor switch
            {
                BaseMethodDeclarationSyntax method => method.ParameterList.Parameters,
                LocalFunctionStatementSyntax localFunction => localFunction.ParameterList.Parameters,
                ParenthesizedLambdaExpressionSyntax lambda => lambda.ParameterList.Parameters,
                SimpleLambdaExpressionSyntax lambda => [lambda.Parameter],
                AnonymousMethodExpressionSyntax { ParameterList: not null } anonymous =>
                    anonymous.ParameterList.Parameters,
                _ => Enumerable.Empty<ParameterSyntax>()
            };

            if (parameters.Any(parameter => parameter.Identifier.ValueText == name))
                return true;

            if (ancestor is BlockSyntax block)
            {
                bool localValueDeclaredBeforeCall = block.DescendantNodes()
                    .OfType<VariableDeclaratorSyntax>()
                    .Any(variable =>
                        variable.Identifier.ValueText == name &&
                        variable.SpanStart < invocation.SpanStart &&
                        ReferenceEquals(variable.Ancestors().OfType<BlockSyntax>().FirstOrDefault(), block));
                if (localValueDeclaredBeforeCall)
                    return true;

                bool patternValueDeclaredBeforeCall = block.DescendantNodes()
                    .OfType<SingleVariableDesignationSyntax>()
                    .Any(variable =>
                        variable.Identifier.ValueText == name &&
                        variable.SpanStart < invocation.SpanStart &&
                        ReferenceEquals(variable.Ancestors().OfType<BlockSyntax>().FirstOrDefault(), block));
                if (patternValueDeclaredBeforeCall)
                    return true;
            }

            if (ancestor is ForEachStatementSyntax forEach &&
                forEach.Identifier.ValueText == name)
                return true;
            if (ancestor is ForStatementSyntax forStatement &&
                forStatement.Declaration?.Variables.Any(variable => variable.Identifier.ValueText == name) == true)
                return true;
            if (ancestor is CatchClauseSyntax catchClause &&
                catchClause.Declaration?.Identifier.ValueText == name)
                return true;
        }

        return false;
    }

    private static string GetContainingTypeKey(SyntaxNode node)
    {
        var parts = new List<string>();
        parts.AddRange(node.Ancestors().OfType<BaseNamespaceDeclarationSyntax>()
            .Reverse()
            .Select(item => $"namespace:{item.Name}"));
        parts.AddRange(node.Ancestors().OfType<BaseTypeDeclarationSyntax>()
            .Reverse()
            .Select(type =>
            {
                int arity = type is TypeDeclarationSyntax declaredType
                    ? declaredType.TypeParameterList?.Parameters.Count ?? 0
                    : 0;
                return $"type:{type.Kind()}:{type.Identifier.ValueText}`{arity}";
            }));
        return string.Join("/", parts);
    }

    private static string GetInvocationReturnKey(InvocationExpressionSyntax invocation) =>
        $"{InvocationReturnPrefix}{invocation.SpanStart}:{invocation.Span.Length}";

    private static string GetInvokedMemberName(ExpressionSyntax expression) =>
        expression switch
        {
            MemberAccessExpressionSyntax member => member.Name.Identifier.ValueText,
            IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
            GenericNameSyntax generic => generic.Identifier.ValueText,
            _ => expression.ToString()
        };

    private static string? GetAssignedIdentifier(ExpressionSyntax expression) =>
        expression switch
        {
            IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
            MemberAccessExpressionSyntax member when member.Expression is ThisExpressionSyntax =>
                GetThisMemberStateKey(member),
            ParenthesizedExpressionSyntax parenthesized => GetAssignedIdentifier(parenthesized.Expression),
            _ => null
        };

    private static string? GetThisMemberStateKey(MemberAccessExpressionSyntax member) =>
        member.Expression is ThisExpressionSyntax
            ? $"{ThisMemberStatePrefix}{member.Name.Identifier.ValueText}"
            : null;

    private static string? GetProcessStartInfoFileNameStateKey(ExpressionSyntax expression)
    {
        if (expression is not MemberAccessExpressionSyntax member ||
            member.Expression is not IdentifierNameSyntax receiver ||
            member.Name.Identifier.ValueText != "FileName")
        {
            return null;
        }

        return GetProcessStartInfoFileNameStateKey(receiver.Identifier.ValueText);
    }

    private static string GetProcessStartInfoFileNameStateKey(string localName) =>
        $"{ProcessStartInfoFileNameStatePrefix}{localName}";

    private static Dictionary<string, Taint> Clone(IReadOnlyDictionary<string, Taint> state) =>
        new(state, StringComparer.Ordinal);

    private static void MergeInto(
        Dictionary<string, Taint> target,
        params Dictionary<string, Taint>[] branches)
    {
        var merged = new Dictionary<string, Taint>(StringComparer.Ordinal);
        foreach (Dictionary<string, Taint> branch in branches)
        {
            foreach ((string name, Taint taint) in branch)
            {
                if (!merged.TryGetValue(name, out Taint? current) ||
                    string.IsNullOrEmpty(current.Path) && !string.IsNullOrEmpty(taint.Path))
                    merged[name] = taint;
            }
        }
        target.Clear();
        foreach ((string name, Taint taint) in merged)
            if (!string.IsNullOrEmpty(taint.Path))
                target[name] = taint;
    }

    private static int LineOf(SyntaxNode node, SourceText sourceText) =>
        sourceText.Lines.GetLineFromPosition(Math.Clamp(node.SpanStart, 0, sourceText.Length)).LineNumber + 1;

    private static string AppendPath(string current, string next)
    {
        string combined = string.IsNullOrEmpty(current) ? next : $"{current} -> {next}";
        return combined.Length <= MaximumPathLength
            ? combined
            : combined[..(MaximumPathLength - 1)] + "…";
    }
}
