using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Syntax-aware intraprocedural data-flow checks for C#.
/// Uses Roslyn's parser and conservative branch joins; it is not a compiler or an interprocedural taint engine.
/// </summary>
internal static class CSharpAstFlowAnalyzer
{
    private const int MaximumFindings = 200;
    private const int MaximumPathLength = 900;

    private sealed record Taint(string Origin, int SourceLine, string Path);

    public static IReadOnlyList<SourceFinding> Analyze(
        string source,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.Length == 0 || source.Length > 8 * 1024 * 1024)
            return Array.Empty<SourceFinding>();

        SyntaxTree tree = CSharpSyntaxTree.ParseText(
            source, CSharpParseOptions.Default, cancellationToken: cancellationToken);
        CompilationUnitSyntax root = tree.GetCompilationUnitRoot(cancellationToken);
        var findings = new List<SourceFinding>();
        var sourceText = tree.GetText(cancellationToken);

        foreach (BaseMethodDeclarationSyntax method in root.DescendantNodes().OfType<BaseMethodDeclarationSyntax>())
        {
            cancellationToken.ThrowIfCancellationRequested();
            var state = new Dictionary<string, Taint>(StringComparer.Ordinal);
            if (method.Body is not null)
                AnalyzeStatement(method.Body, state, sourceText, findings, cancellationToken);
            if (method.ExpressionBody is not null)
                AnalyzeExpression(method.ExpressionBody.Expression, state, sourceText, findings);
        }

        foreach (AccessorDeclarationSyntax accessor in root.DescendantNodes().OfType<AccessorDeclarationSyntax>())
        {
            cancellationToken.ThrowIfCancellationRequested();
            var state = new Dictionary<string, Taint>(StringComparer.Ordinal);
            if (accessor.Body is not null)
                AnalyzeStatement(accessor.Body, state, sourceText, findings, cancellationToken);
            if (accessor.ExpressionBody is not null)
                AnalyzeExpression(accessor.ExpressionBody.Expression, state, sourceText, findings);
        }

        foreach (LocalFunctionStatementSyntax function in root.DescendantNodes().OfType<LocalFunctionStatementSyntax>())
        {
            cancellationToken.ThrowIfCancellationRequested();
            var state = new Dictionary<string, Taint>(StringComparer.Ordinal);
            if (function.Body is not null)
                AnalyzeStatement(function.Body, state, sourceText, findings, cancellationToken);
            if (function.ExpressionBody is not null)
                AnalyzeExpression(function.ExpressionBody.Expression, state, sourceText, findings);
        }

        foreach (AnonymousFunctionExpressionSyntax function in root.DescendantNodes().OfType<AnonymousFunctionExpressionSyntax>())
        {
            cancellationToken.ThrowIfCancellationRequested();
            var state = new Dictionary<string, Taint>(StringComparer.Ordinal);
            if (function.Body is BlockSyntax block)
                AnalyzeStatement(block, state, sourceText, findings, cancellationToken);
            else if (function.Body is ExpressionSyntax expression)
                AnalyzeExpression(expression, state, sourceText, findings);
        }

        var topLevelState = new Dictionary<string, Taint>(StringComparer.Ordinal);
        foreach (GlobalStatementSyntax statement in root.Members.OfType<GlobalStatementSyntax>())
            AnalyzeStatement(statement.Statement, topLevelState, sourceText, findings, cancellationToken);

        return findings;
    }

    private static void AnalyzeStatement(
        StatementSyntax statement,
        Dictionary<string, Taint> state,
        SourceText sourceText,
        List<SourceFinding> findings,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        switch (statement)
        {
            case BlockSyntax block:
                foreach (StatementSyntax child in block.Statements)
                    AnalyzeStatement(child, state, sourceText, findings, cancellationToken);
                break;

            case LocalFunctionStatementSyntax:
                // Local functions are analyzed independently so their local variables
                // cannot leak into the containing method's state.
                break;

            case LocalDeclarationStatementSyntax declaration:
                AnalyzeDeclaration(declaration.Declaration, state, sourceText, findings);
                break;

            case ExpressionStatementSyntax expression:
                AnalyzeExpression(expression.Expression, state, sourceText, findings);
                break;

            case IfStatementSyntax conditional:
                AnalyzeExpression(conditional.Condition, state, sourceText, findings);
                var thenState = Clone(state);
                AnalyzeStatement(conditional.Statement, thenState, sourceText, findings, cancellationToken);
                var elseState = Clone(state);
                if (conditional.Else is not null)
                    AnalyzeStatement(conditional.Else.Statement, elseState, sourceText, findings, cancellationToken);
                MergeInto(state, thenState, elseState);
                break;

            case SwitchStatementSyntax switchStatement:
                AnalyzeExpression(switchStatement.Expression, state, sourceText, findings);
                var switchStates = new List<Dictionary<string, Taint>> { Clone(state) };
                foreach (SwitchSectionSyntax section in switchStatement.Sections)
                {
                    var branch = Clone(state);
                    foreach (StatementSyntax child in section.Statements)
                        AnalyzeStatement(child, branch, sourceText, findings, cancellationToken);
                    switchStates.Add(branch);
                }
                MergeInto(state, switchStates.ToArray());
                break;

            case WhileStatementSyntax loop:
                AnalyzeExpression(loop.Condition, state, sourceText, findings);
                var whileState = Clone(state);
                AnalyzeStatement(loop.Statement, whileState, sourceText, findings, cancellationToken);
                MergeInto(state, state, whileState);
                break;

            case DoStatementSyntax doLoop:
                var doState = Clone(state);
                AnalyzeStatement(doLoop.Statement, doState, sourceText, findings, cancellationToken);
                AnalyzeExpression(doLoop.Condition, doState, sourceText, findings);
                MergeInto(state, state, doState);
                break;

            case ForStatementSyntax forLoop:
                if (forLoop.Declaration is not null)
                    AnalyzeDeclaration(forLoop.Declaration, state, sourceText, findings);
                foreach (ExpressionSyntax initializer in forLoop.Initializers)
                    AnalyzeExpression(initializer, state, sourceText, findings);
                if (forLoop.Condition is not null)
                    AnalyzeExpression(forLoop.Condition, state, sourceText, findings);
                var forState = Clone(state);
                AnalyzeStatement(forLoop.Statement, forState, sourceText, findings, cancellationToken);
                foreach (ExpressionSyntax incrementor in forLoop.Incrementors)
                    AnalyzeExpression(incrementor, forState, sourceText, findings);
                MergeInto(state, state, forState);
                break;

            case ForEachStatementSyntax forEach:
                Taint? collectionTaint = FindTaint(forEach.Expression, state, sourceText);
                if (collectionTaint is not null)
                {
                    state[forEach.Identifier.ValueText] = collectionTaint with
                    {
                        Path = AppendPath(collectionTaint.Path, $"{forEach.Identifier.ValueText} (foreach)")
                    };
                }
                var foreachState = Clone(state);
                AnalyzeStatement(forEach.Statement, foreachState, sourceText, findings, cancellationToken);
                MergeInto(state, state, foreachState);
                break;

            case TryStatementSyntax tryStatement:
                var tryState = Clone(state);
                AnalyzeStatement(tryStatement.Block, tryState, sourceText, findings, cancellationToken);
                var exceptionStates = new List<Dictionary<string, Taint>> { Clone(state), tryState };
                foreach (CatchClauseSyntax clause in tryStatement.Catches)
                {
                    var catchState = Clone(state);
                    AnalyzeStatement(clause.Block, catchState, sourceText, findings, cancellationToken);
                    exceptionStates.Add(catchState);
                }
                MergeInto(state, exceptionStates.ToArray());
                if (tryStatement.Finally is not null)
                    AnalyzeStatement(tryStatement.Finally.Block, state, sourceText, findings, cancellationToken);
                break;

            case UsingStatementSyntax usingStatement:
                if (usingStatement.Declaration is not null)
                    AnalyzeDeclaration(usingStatement.Declaration, state, sourceText, findings);
                if (usingStatement.Expression is not null)
                    AnalyzeExpression(usingStatement.Expression, state, sourceText, findings);
                AnalyzeStatement(usingStatement.Statement, state, sourceText, findings, cancellationToken);
                break;

            case LockStatementSyntax lockStatement:
                AnalyzeExpression(lockStatement.Expression, state, sourceText, findings);
                AnalyzeStatement(lockStatement.Statement, state, sourceText, findings, cancellationToken);
                break;

            case ReturnStatementSyntax returnStatement when returnStatement.Expression is not null:
                AnalyzeExpression(returnStatement.Expression, state, sourceText, findings);
                break;

            case ThrowStatementSyntax throwStatement when throwStatement.Expression is not null:
                AnalyzeExpression(throwStatement.Expression, state, sourceText, findings);
                break;

            case CheckedStatementSyntax checkedStatement:
                AnalyzeStatement(checkedStatement.Block, state, sourceText, findings, cancellationToken);
                break;

            case UnsafeStatementSyntax unsafeStatement:
                AnalyzeStatement(unsafeStatement.Block, state, sourceText, findings, cancellationToken);
                break;

            case LabeledStatementSyntax labeled:
                AnalyzeStatement(labeled.Statement, state, sourceText, findings, cancellationToken);
                break;

        }

        if (findings.Count > MaximumFindings)
            findings.RemoveRange(MaximumFindings, findings.Count - MaximumFindings);
    }

    private static void AnalyzeDeclaration(
        VariableDeclarationSyntax declaration,
        Dictionary<string, Taint> state,
        SourceText sourceText,
        List<SourceFinding> findings)
    {
        foreach (VariableDeclaratorSyntax variable in declaration.Variables)
        {
            if (variable.Initializer is null)
            {
                state.Remove(variable.Identifier.ValueText);
                continue;
            }

            AnalyzeExpression(variable.Initializer.Value, state, sourceText, findings);
            Taint? taint = FindTaint(variable.Initializer.Value, state, sourceText);
            string name = variable.Identifier.ValueText;
            if (taint is null)
                state.Remove(name);
            else
                state[name] = taint with { Path = AppendPath(taint.Path, $"{name} (line {LineOf(variable, sourceText)})") };
        }
    }

    private static void AnalyzeExpression(
        ExpressionSyntax expression,
        Dictionary<string, Taint> state,
        SourceText sourceText,
        List<SourceFinding> findings)
    {
        IEnumerable<SyntaxNode> nodes = expression
            .DescendantNodesAndSelf(node => node == expression || node is not AnonymousFunctionExpressionSyntax)
            .OrderBy(node => node.SpanStart)
            .ThenByDescending(node => node.Span.Length);

        foreach (SyntaxNode node in nodes)
        {
            if (node is AssignmentExpressionSyntax assignment &&
                GetAssignedIdentifier(assignment.Left) is string variable)
            {
                Taint? taint = FindTaint(assignment.Right, state, sourceText);
                if (taint is null)
                    state.Remove(variable);
                else
                    state[variable] = taint with
                    {
                        Path = AppendPath(taint.Path, $"{variable} (line {LineOf(assignment, sourceText)})")
                    };
            }
            else if (node is InvocationExpressionSyntax invocation)
            {
                AddInvocationFinding(invocation, state, sourceText, findings);
            }

            if (findings.Count >= MaximumFindings)
                return;
        }
    }

    private static void AddInvocationFinding(
        InvocationExpressionSyntax invocation,
        IReadOnlyDictionary<string, Taint> state,
        SourceText sourceText,
        List<SourceFinding> findings)
    {
        if (invocation.ArgumentList.Arguments.Count == 0)
            return;

        string target = invocation.Expression.ToString();
        string method = GetInvokedMemberName(invocation.Expression);
        bool processSink =
            (method == "Start" && target.Contains("Process", StringComparison.OrdinalIgnoreCase)) ||
            (method.Equals("exec", StringComparison.OrdinalIgnoreCase) &&
             target.Contains("Runtime", StringComparison.OrdinalIgnoreCase)) ||
            method.Equals("eval", StringComparison.OrdinalIgnoreCase) ||
            method.Equals("InvokeExpression", StringComparison.OrdinalIgnoreCase);
        bool sqlSink = method is "ExecuteNonQuery" or "ExecuteReader" or "ExecuteScalar" or
            "ExecuteSqlRaw" or "FromSqlRaw" or "FromSqlInterpolated" or "SqlQuery";

        if (!processSink && !sqlSink)
            return;

        Taint? taint = null;
        foreach (ArgumentSyntax argument in invocation.ArgumentList.Arguments)
        {
            taint = FindTaint(argument.Expression, state, sourceText);
            if (taint is not null)
                break;
        }
        if (taint is null)
            return;

        int line = LineOf(invocation, sourceText);
        string ruleId = sqlSink ? "UMV-SRC-010" : "UMV-SRC-009";
        string title = sqlSink
            ? "Untrusted input reaches a SQL execution sink"
            : "Untrusted input reaches a command or code-execution sink";
        string description = sqlSink
            ? $"C# AST flow trace: {taint.Path} -> {target}(...) at line {line}. A request/input-controlled value reaches a SQL execution API."
            : $"C# AST flow trace: {taint.Path} -> {target}(...) at line {line}. A request/input-controlled value reaches a process or dynamic-evaluation API.";
        string recommendation = sqlSink
            ? "Use parameterized queries and bind untrusted values as parameters. Avoid raw SQL string concatenation."
            : "Validate and constrain input at the trust boundary. Avoid shell execution and dynamic evaluation; use fixed executable paths and argument arrays.";

        string evidence = sourceText.Lines[Math.Clamp(line - 1, 0, sourceText.Lines.Count - 1)].ToString().Trim();
        if (evidence.Length > 180)
            evidence = evidence[..179] + "…";

        if (findings.Any(item => item.RuleId == ruleId && item.LineNumber == line && item.Description == description))
            return;

        findings.Add(new SourceFinding(
            ruleId, "High", title, line, evidence,
            description, recommendation, "Medium"));
    }

    private static Taint? FindTaint(
        ExpressionSyntax expression,
        IReadOnlyDictionary<string, Taint> state,
        SourceText sourceText)
    {
        foreach (SyntaxNode node in expression.DescendantNodesAndSelf())
        {
            if (node is IdentifierNameSyntax identifier &&
                state.TryGetValue(identifier.Identifier.ValueText, out Taint? taint))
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
            string receiver = invocation.Expression is MemberAccessExpressionSyntax memberAccess
                ? memberAccess.Expression.ToString()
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

    private static string? GetAssignedIdentifier(ExpressionSyntax expression) =>
        expression switch
        {
            IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
            ParenthesizedExpressionSyntax parenthesized => GetAssignedIdentifier(parenthesized.Expression),
            _ => null
        };

    private static string GetInvokedMemberName(ExpressionSyntax expression) =>
        expression switch
        {
            MemberAccessExpressionSyntax member => member.Name.Identifier.ValueText,
            IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
            GenericNameSyntax generic => generic.Identifier.ValueText,
            _ => expression.ToString()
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
                if (!merged.ContainsKey(name))
                    merged[name] = taint;
            }
        }

        target.Clear();
        foreach ((string name, Taint taint) in merged)
            target[name] = taint;
    }

    private static int LineOf(SyntaxNode node, SourceText sourceText) =>
        sourceText.Lines.GetLineFromPosition(Math.Clamp(node.SpanStart, 0, sourceText.Length)).LineNumber + 1;

    private static string AppendPath(string current, string next)
    {
        string combined = $"{current} -> {next}";
        return combined.Length <= MaximumPathLength
            ? combined
            : combined[..(MaximumPathLength - 1)] + "…";
    }
}
