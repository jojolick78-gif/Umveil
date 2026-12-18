using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Umveil.Core.Services;

/// <summary>
/// Recognizes selected C# input APIs conservatively. Simple receiver names are accepted
/// only when they are not shadowed by a parameter, local, member or using alias.
/// </summary>
internal static class CSharpInputSourceDetector
{
    public static bool IsUntrustedSource(SyntaxNode node)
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
            string method = invocation.Expression switch
            {
                MemberAccessExpressionSyntax access => access.Name.Identifier.ValueText,
                IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
                GenericNameSyntax generic => generic.Identifier.ValueText,
                _ => string.Empty
            };
            ExpressionSyntax? receiverExpression = invocation.Expression is MemberAccessExpressionSyntax memberAccess
                ? memberAccess.Expression
                : null;
            string receiver = receiverExpression?.ToString() ?? string.Empty;

            if (method == "ReadLine" &&
                IsKnownRuntimeReceiver(invocation, receiverExpression, receiver,
                    "Console", "System.Console", "Console.In", "System.Console.In"))
                return true;

            if (method == "GetCommandLineArgs" &&
                IsKnownRuntimeReceiver(invocation, receiverExpression, receiver,
                    "Environment", "System.Environment"))
                return true;

            if (method == "getParameter" &&
                receiver.Contains("request", StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool IsKnownRuntimeReceiver(
        SyntaxNode location,
        ExpressionSyntax? expression,
        string receiver,
        params string[] acceptedNames)
    {
        if (expression is null ||
            !acceptedNames.Contains(receiver, StringComparer.Ordinal))
            return false;

        string? rootIdentifier = GetRootIdentifier(expression);
        return rootIdentifier is not null && !IsNameShadowed(location, rootIdentifier);
    }

    private static string? GetRootIdentifier(ExpressionSyntax expression) =>
        expression switch
        {
            IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
            GenericNameSyntax generic => generic.Identifier.ValueText,
            MemberAccessExpressionSyntax member => GetRootIdentifier(member.Expression),
            _ => null
        };

    private static bool IsNameShadowed(SyntaxNode location, string name)
    {
        CompilationUnitSyntax? compilationUnit = location.SyntaxTree.GetRoot() as CompilationUnitSyntax;
        if (compilationUnit?.Usings.Any(directive =>
                directive.Alias?.Name.Identifier.ValueText == name) == true ||
            location.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().Any(@namespace =>
                @namespace.Usings.Any(directive =>
                    directive.Alias?.Name.Identifier.ValueText == name)))
            return true;

        foreach (SyntaxNode ancestor in location.Ancestors())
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
                if (block.DescendantNodes().OfType<VariableDeclaratorSyntax>().Any(variable =>
                        variable.Identifier.ValueText == name &&
                        variable.SpanStart < location.SpanStart &&
                        ReferenceEquals(variable.Ancestors().OfType<BlockSyntax>().FirstOrDefault(), block)))
                    return true;

                if (block.DescendantNodes().OfType<SingleVariableDesignationSyntax>().Any(variable =>
                        variable.Identifier.ValueText == name &&
                        variable.SpanStart < location.SpanStart &&
                        ReferenceEquals(variable.Ancestors().OfType<BlockSyntax>().FirstOrDefault(), block)))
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
            if (ancestor is TypeDeclarationSyntax type &&
                type.Members.Any(member => DeclaresMemberNamed(member, name)))
                return true;
        }

        return false;
    }

    private static bool DeclaresMemberNamed(MemberDeclarationSyntax member, string name) =>
        member switch
        {
            FieldDeclarationSyntax field =>
                field.Declaration.Variables.Any(variable => variable.Identifier.ValueText == name),
            EventFieldDeclarationSyntax eventField =>
                eventField.Declaration.Variables.Any(variable => variable.Identifier.ValueText == name),
            PropertyDeclarationSyntax property => property.Identifier.ValueText == name,
            EventDeclarationSyntax @event => @event.Identifier.ValueText == name,
            BaseTypeDeclarationSyntax type => type.Identifier.ValueText == name,
            _ => false
        };
}
