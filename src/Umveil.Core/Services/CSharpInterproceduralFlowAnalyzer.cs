using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Bounded, syntax-only interprocedural taint propagation for C# methods in one source file.
/// It follows positional arguments and conservative return-value flows through uniquely-resolved
/// local methods; it does not perform semantic binding, cross-file resolution or sanitizer modeling.
/// </summary>
internal static class CSharpInterproceduralFlowAnalyzer
{
    private const int MaximumSourceLength = 8 * 1024 * 1024;
    private const int MaximumMethods = 512;
    private const int MaximumCallDepth = 8;
    private const int MaximumUnseededCallDepth = 2;
    private const int MaximumInterproceduralCallExpansions = 2048;
    private const int MaximumFindings = 200;
    private const string ReturnStateKey = "\0return";
    private const string InvocationReturnPrefix = "\0call-return:";
    private const int MaximumPathLength = 900;

    private sealed record Taint(string Origin, int SourceLine, string Path);
    private sealed record Callable(
        string Owner,
        string Name,
        ParameterListSyntax Parameters,
        BlockSyntax? Body,
        ExpressionSyntax? ExpressionBody,
        SyntaxNode Identity);

    public static IReadOnlyList<SourceFinding> Analyze(
        string source,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.Length == 0 || source.Length > MaximumSourceLength)
            return Array.Empty<SourceFinding>();

        SyntaxTree tree = CSharpSyntaxTree.ParseText(
            source, CSharpParseOptions.Default, cancellationToken: cancellationToken);
        CompilationUnitSyntax root = tree.GetCompilationUnitRoot(cancellationToken);
        SourceText sourceText = tree.GetText(cancellationToken);

        var declarations = new List<Callable>();
        declarations.AddRange(root.DescendantNodes().OfType<MethodDeclarationSyntax>()
            .Select(method => new Callable(
                GetContainingTypeKey(method), method.Identifier.ValueText, method.ParameterList, method.Body,
                method.ExpressionBody?.Expression, method)));
        declarations.AddRange(root.DescendantNodes().OfType<LocalFunctionStatementSyntax>()
            .Select(method => new Callable(
                GetContainingTypeKey(method), method.Identifier.ValueText, method.ParameterList, method.Body,
                method.ExpressionBody?.Expression, method)));

        if (declarations.Count > MaximumMethods)
            declarations = declarations.Take(MaximumMethods).ToList();

        // Resolve only unique name/arity matches inside the same containing type.
        var callables = declarations
            .GroupBy(item => (item.Owner, item.Name, Arity: item.Parameters.Parameters.Count))
            .Where(group => group.Count() == 1)
            .ToDictionary(group => group.Key, group => group.Single());

        var findings = new List<SourceFinding>();
        int[] callBudget = [MaximumInterproceduralCallExpansions];
        foreach (Callable callable in declarations)
        {
            cancellationToken.ThrowIfCancellationRequested();
            AnalyzeCallable(callable, new Dictionary<string, Taint>(StringComparer.Ordinal),
                callables, sourceText, findings, new HashSet<SyntaxNode>(), 0, callBudget, cancellationToken);
            if (findings.Count >= MaximumFindings)
                break;
        }

        return findings
            .DistinctBy(item => (item.RuleId, item.LineNumber, item.Description))
            .Take(MaximumFindings)
            .ToArray();
    }

    private static Taint? AnalyzeCallable(
        Callable callable,
        Dictionary<string, Taint> state,
        IReadOnlyDictionary<(string Owner, string Name, int Arity), Callable> callables,
        SourceText sourceText,
        List<SourceFinding> findings,
        HashSet<SyntaxNode> activeCallStack,
        int depth,
        int[] callBudget,
        CancellationToken cancellationToken)
    {
        if (depth > MaximumCallDepth || !activeCallStack.Add(callable.Identity))
            return null;

        try
        {
            foreach (ParameterSyntax parameter in callable.Parameters.Parameters)
                state.TryAdd(parameter.Identifier.ValueText,
                    state.TryGetValue(parameter.Identifier.ValueText, out Taint? existing) ? existing :
                    new Taint(string.Empty, 0, string.Empty));

            if (callable.Body is not null)
                AnalyzeStatement(callable.Body, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
            else if (callable.ExpressionBody is not null)
            {
                AnalyzeExpression(callable.ExpressionBody, state, callables, sourceText, findings,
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
        IReadOnlyDictionary<(string Owner, string Name, int Arity), Callable> callables,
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
                    AnalyzeStatement(child, state, callables, sourceText, findings,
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
                    if (variable.Initializer is null)
                    {
                        state.Remove(name);
                        continue;
                    }

                    AnalyzeExpression(variable.Initializer.Value, state, callables, sourceText,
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
                AnalyzeExpression(expression.Expression, state, callables, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                break;

            case IfStatementSyntax conditional:
                AnalyzeExpression(conditional.Condition, state, callables, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                var thenState = Clone(state);
                AnalyzeStatement(conditional.Statement, thenState, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                var elseState = Clone(state);
                if (conditional.Else is not null)
                    AnalyzeStatement(conditional.Else.Statement, elseState, callables, sourceText,
                        findings, activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, thenState, elseState);
                break;

            case SwitchStatementSyntax switchStatement:
                AnalyzeExpression(switchStatement.Expression, state, callables, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                var switchBranches = new List<Dictionary<string, Taint>> { Clone(state) };
                foreach (SwitchSectionSyntax section in switchStatement.Sections)
                {
                    var branchState = Clone(state);
                    foreach (StatementSyntax child in section.Statements)
                        AnalyzeStatement(child, branchState, callables, sourceText, findings,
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
                        AnalyzeExpression(variable.Initializer.Value, state, callables, sourceText,
                            findings, activeCallStack, depth, callBudget, cancellationToken);
                        Taint? initializerTaint = FindTaint(variable.Initializer.Value, state, sourceText);
                        if (initializerTaint is null) state.Remove(variable.Identifier.ValueText);
                        else state[variable.Identifier.ValueText] = initializerTaint;
                    }
                }
                foreach (ExpressionSyntax initializer in forStatement.Initializers)
                    AnalyzeExpression(initializer, state, callables, sourceText, findings,
                        activeCallStack, depth, callBudget, cancellationToken);
                if (forStatement.Condition is not null)
                    AnalyzeExpression(forStatement.Condition, state, callables, sourceText, findings,
                        activeCallStack, depth, callBudget, cancellationToken);
                var forState = Clone(state);
                AnalyzeStatement(forStatement.Statement, forState, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                foreach (ExpressionSyntax incrementor in forStatement.Incrementors)
                    AnalyzeExpression(incrementor, forState, callables, sourceText, findings,
                        activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, state, forState);
                break;

            case DoStatementSyntax doStatement:
                var doState = Clone(state);
                AnalyzeStatement(doStatement.Statement, doState, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                AnalyzeExpression(doStatement.Condition, doState, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, state, doState);
                break;

            case ForEachStatementSyntax loop:
                AnalyzeExpression(loop.Expression, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                Taint? itemTaint = FindTaint(loop.Expression, state, sourceText);
                var loopState = Clone(state);
                if (itemTaint is not null)
                    loopState[loop.Identifier.ValueText] = itemTaint with
                    {
                        Path = AppendPath(itemTaint.Path, $"{loop.Identifier.ValueText} (foreach)")
                    };
                AnalyzeStatement(loop.Statement, loopState, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, state, loopState);
                break;

            case WhileStatementSyntax loop:
                AnalyzeExpression(loop.Condition, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                var whileState = Clone(state);
                AnalyzeStatement(loop.Statement, whileState, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, state, whileState);
                break;

            case ReturnStatementSyntax { Expression: not null } returned:
                AnalyzeExpression(returned.Expression, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                Taint? returnTaint = FindTaint(returned.Expression, state, sourceText);
                if (returnTaint is not null)
                    state[ReturnStateKey] = returnTaint;
                break;

            case ThrowStatementSyntax { Expression: not null } thrown:
                AnalyzeExpression(thrown.Expression, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case TryStatementSyntax tryStatement:
                var tryState = Clone(state);
                AnalyzeStatement(tryStatement.Block, tryState, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                var branches = new List<Dictionary<string, Taint>> { Clone(state), tryState };
                foreach (CatchClauseSyntax clause in tryStatement.Catches)
                {
                    var catchState = Clone(state);
                    AnalyzeStatement(clause.Block, catchState, callables, sourceText, findings,
                        activeCallStack, depth, callBudget, cancellationToken);
                    branches.Add(catchState);
                }
                MergeInto(state, branches.ToArray());
                if (tryStatement.Finally is not null)
                    AnalyzeStatement(tryStatement.Finally.Block, state, callables, sourceText,
                        findings, activeCallStack, depth, callBudget, cancellationToken);
                break;

            case UsingStatementSyntax usingStatement:
                if (usingStatement.Declaration is not null)
                {
                    foreach (VariableDeclaratorSyntax variable in usingStatement.Declaration.Variables)
                    {
                        if (variable.Initializer is null) continue;
                        AnalyzeExpression(variable.Initializer.Value, state, callables, sourceText,
                            findings, activeCallStack, depth, callBudget, cancellationToken);
                        Taint? taint = FindTaint(variable.Initializer.Value, state, sourceText);
                        if (taint is null) state.Remove(variable.Identifier.ValueText);
                        else state[variable.Identifier.ValueText] = taint;
                    }
                }
                if (usingStatement.Expression is not null)
                    AnalyzeExpression(usingStatement.Expression, state, callables, sourceText,
                        findings, activeCallStack, depth, callBudget, cancellationToken);
                AnalyzeStatement(usingStatement.Statement, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case LockStatementSyntax lockStatement:
                AnalyzeExpression(lockStatement.Expression, state, callables, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                AnalyzeStatement(lockStatement.Statement, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case CheckedStatementSyntax checkedStatement:
                AnalyzeStatement(checkedStatement.Block, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case UnsafeStatementSyntax unsafeStatement:
                AnalyzeStatement(unsafeStatement.Block, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case FixedStatementSyntax fixedStatement:
                foreach (VariableDeclaratorSyntax variable in fixedStatement.Declaration.Variables)
                {
                    if (variable.Initializer is null) continue;
                    AnalyzeExpression(variable.Initializer.Value, state, callables, sourceText,
                        findings, activeCallStack, depth, callBudget, cancellationToken);
                    Taint? fixedTaint = FindTaint(variable.Initializer.Value, state, sourceText);
                    if (fixedTaint is null) state.Remove(variable.Identifier.ValueText);
                    else state[variable.Identifier.ValueText] = fixedTaint;
                }
                AnalyzeStatement(fixedStatement.Statement, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;

            case ForEachVariableStatementSyntax deconstructionLoop:
                AnalyzeExpression(deconstructionLoop.Expression, state, callables, sourceText,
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
                AnalyzeStatement(deconstructionLoop.Statement, deconstructionState, callables, sourceText,
                    findings, activeCallStack, depth, callBudget, cancellationToken);
                MergeInto(state, state, deconstructionState);
                break;

            case LabeledStatementSyntax labeled:
                AnalyzeStatement(labeled.Statement, state, callables, sourceText, findings,
                    activeCallStack, depth, callBudget, cancellationToken);
                break;
        }
    }

    private static void AnalyzeExpression(
        ExpressionSyntax expression,
        Dictionary<string, Taint> state,
        IReadOnlyDictionary<(string Owner, string Name, int Arity), Callable> callables,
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
            if (node is AssignmentExpressionSyntax assignment &&
                GetAssignedIdentifier(assignment.Left) is string variable)
            {
                Taint? taint = FindTaint(assignment.Right, state, sourceText);
                if (taint is null) state.Remove(variable);
                else state[variable] = taint with
                {
                    Path = AppendPath(taint.Path, $"{variable} (line {LineOf(assignment, sourceText)})")
                };
            }
            else if (node is InvocationExpressionSyntax invocation)
            {
                AddSinkFinding(invocation, state, sourceText, findings);
                Taint? returned = PropagateIntoLocalMethod(invocation, state, callables, sourceText, findings,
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
        IReadOnlyDictionary<string, Taint> state,
        IReadOnlyDictionary<(string Owner, string Name, int Arity), Callable> callables,
        SourceText sourceText,
        List<SourceFinding> findings,
        HashSet<SyntaxNode> activeCallStack,
        int depth,
        int[] callBudget,
        CancellationToken cancellationToken)
    {
        if (depth >= MaximumCallDepth ||
            invocation.ArgumentList.Arguments.Any(argument => argument.NameColon is not null) ||
            !HasSupportedLocalReceiver(invocation.Expression) ||
            HasExplicitBaseTypes(invocation))
            return null;

        string name = GetInvokedMemberName(invocation.Expression);
        if (invocation.Expression is IdentifierNameSyntax or GenericNameSyntax &&
            IsShadowedByLocalValue(invocation, name))
            return null;

        int arity = invocation.ArgumentList.Arguments.Count;
        string owner = GetContainingTypeKey(invocation);
        if (!callables.TryGetValue((owner, name, arity), out Callable? target) ||
            !IsLocalFunctionInScope(target, invocation))
            return null;

        var parameterState = new Dictionary<string, Taint>(StringComparer.Ordinal);
        bool hasTaintedArgument = false;
        for (int index = 0; index < arity; index++)
        {
            ArgumentSyntax argument = invocation.ArgumentList.Arguments[index];
            Taint? taint = FindTaint(argument.Expression, state, sourceText);
            if (taint is null) continue;

            string parameterName = target.Parameters.Parameters[index].Identifier.ValueText;
            int callLine = LineOf(invocation, sourceText);
            parameterState[parameterName] = taint with
            {
                Path = AppendPath(taint.Path, $"{invocation.Expression}({parameterName}) at line {callLine}")
            };
            hasTaintedArgument = true;
        }

        bool readsUntrustedSource = target.Body?.DescendantNodesAndSelf().Any(IsUntrustedSource) == true ||
            target.ExpressionBody?.DescendantNodesAndSelf().Any(IsUntrustedSource) == true;
        bool withinUnseededDepth = arity == 0 && depth < MaximumUnseededCallDepth;
        if (!hasTaintedArgument && !readsUntrustedSource && !withinUnseededDepth)
            return null;
        if (callBudget[0] <= 0)
            return null;

        callBudget[0]--;
        Taint? returned = AnalyzeCallable(target, parameterState, callables, sourceText, findings,
            activeCallStack, depth + 1, callBudget, cancellationToken);
        if (returned is null)
            return null;

        int returnCallLine = LineOf(invocation, sourceText);
        return returned with
        {
            Path = AppendPath(returned.Path, $"{name} returned at line {returnCallLine}")
        };
    }

    private static void AddSinkFinding(
        InvocationExpressionSyntax invocation,
        IReadOnlyDictionary<string, Taint> state,
        SourceText sourceText,
        List<SourceFinding> findings)
    {
        if (invocation.ArgumentList.Arguments.Count == 0)
            return;

        string target = invocation.Expression.ToString();
        string method = GetInvokedMemberName(invocation.Expression);
        bool sqlSink = method is "ExecuteNonQuery" or "ExecuteReader" or "ExecuteScalar" or
            "ExecuteSqlRaw" or "FromSqlRaw" or "FromSqlInterpolated" or "SqlQuery";
        bool commandSink =
            (method == "Start" && target.Contains("Process", StringComparison.OrdinalIgnoreCase)) ||
            (method.Equals("exec", StringComparison.OrdinalIgnoreCase) &&
             target.Contains("Runtime", StringComparison.OrdinalIgnoreCase)) ||
            method.Equals("eval", StringComparison.OrdinalIgnoreCase) ||
            method.Equals("InvokeExpression", StringComparison.OrdinalIgnoreCase);
        if (!sqlSink && !commandSink)
            return;

        Taint? taint = invocation.ArgumentList.Arguments
            .Select(argument => FindTaint(argument.Expression, state, sourceText))
            .FirstOrDefault(item => item is not null);
        if (taint is null)
            return;

        int line = LineOf(invocation, sourceText);
        string ruleId = sqlSink ? "UMV-SRC-010" : "UMV-SRC-009";
        string title = sqlSink
            ? "Untrusted input reaches a SQL execution sink"
            : "Untrusted input reaches a command or code-execution sink";
        string description = sqlSink
            ? $"C# interprocedural AST flow trace: {taint.Path} -> {target}(...) at line {line}. A request/input-controlled value reaches a SQL execution API."
            : $"C# interprocedural AST flow trace: {taint.Path} -> {target}(...) at line {line}. A request/input-controlled value reaches a process or dynamic-evaluation API.";
        string recommendation = sqlSink
            ? "Use parameterized queries and bind untrusted values as parameters. Avoid raw SQL string concatenation."
            : "Validate and constrain input at the trust boundary. Avoid shell execution and dynamic evaluation; use fixed executable paths and argument arrays.";

        int evidenceLine = Math.Clamp(line - 1, 0, sourceText.Lines.Count - 1);
        string evidence = sourceText.Lines[evidenceLine].ToString().Trim();
        if (evidence.Length > 180) evidence = evidence[..179] + "…";

        findings.Add(new SourceFinding(ruleId, "High", title, line, evidence,
            description, recommendation, "Medium"));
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

            if (node is IdentifierNameSyntax identifier &&
                state.TryGetValue(identifier.Identifier.ValueText, out Taint? taint) &&
                !string.IsNullOrEmpty(taint.Path))
                return taint;

            if (IsUntrustedSource(node))
            {
                string origin = node.ToString();
                int line = LineOf(node, sourceText);
                return new Taint(origin, line, $"{origin} (line {line})");
            }
        }

        return null;
    }

    private static bool IsUntrustedSource(SyntaxNode node)
    {
        if (node is MemberAccessExpressionSyntax member)
        {
            string name = member.Name.Identifier.ValueText;
            string receiver = member.Expression.ToString();
            bool requestReceiver =
                receiver.Equals("Request", StringComparison.OrdinalIgnoreCase) ||
                receiver.Equals("request", StringComparison.OrdinalIgnoreCase) ||
                receiver.Equals("req", StringComparison.OrdinalIgnoreCase) ||
                receiver.EndsWith(".Request", StringComparison.OrdinalIgnoreCase) ||
                receiver.EndsWith(".request", StringComparison.OrdinalIgnoreCase);
            if (requestReceiver && name is "Query" or "Form" or "Headers" or "Body" or "Params")
                return true;
        }

        if (node is InvocationExpressionSyntax invocation)
        {
            string method = GetInvokedMemberName(invocation.Expression);
            string receiver = invocation.Expression is MemberAccessExpressionSyntax access
                ? access.Expression.ToString()
                : string.Empty;
            if (method == "ReadLine" &&
                (receiver.Equals("Console", StringComparison.Ordinal) ||
                 receiver.Equals("System.Console", StringComparison.Ordinal) ||
                 receiver.Equals("Console.In", StringComparison.Ordinal) ||
                 receiver.Equals("System.Console.In", StringComparison.Ordinal)))
                return true;
            if (method == "GetCommandLineArgs" &&
                (receiver.Equals("Environment", StringComparison.Ordinal) ||
                 receiver.Equals("System.Environment", StringComparison.Ordinal)))
                return true;
            if (method == "getParameter" &&
                receiver.Contains("request", StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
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
            ParenthesizedExpressionSyntax parenthesized => GetAssignedIdentifier(parenthesized.Expression),
            _ => null
        };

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
