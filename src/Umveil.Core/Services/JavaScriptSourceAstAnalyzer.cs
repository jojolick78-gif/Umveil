using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Bounded JavaScript/TypeScript AST-style source-flow frontend. It parses a documented
/// statement/expression subset and never launches Node.js or evaluates inspected source.
/// </summary>
internal static class JavaScriptSourceAstAnalyzer
{
    private const int MaximumSourceLength = 8 * 1024 * 1024;
    private const int MaximumTokens = 300_000;
    private const int MaximumStatements = 50_000;
    private const int MaximumNesting = 64;
    private const int MaximumCallDepth = 8;
    private const int MaximumCallExpansions = 512;
    private const int MaximumOperations = 500_000;
    private const int MaximumFindings = 200;
    private const int MaximumDiagnostics = 32;
    private const int MaximumPathLength = 900;

    private enum TokenKind { Identifier, Number, String, Template, Punctuation }
    private readonly record struct Token(TokenKind Kind, string Text, int Line, int Column, int Start, int Length);
    private sealed record ParseResult(
        IReadOnlyList<Statement> Statements,
        IReadOnlyList<string> Diagnostics,
        int TokenCount,
        bool LimitReached);

    private abstract record Expression(int Line, string Text);
    private sealed record NameExpression(int Line, string Text, string Name) : Expression(Line, Text);
    private sealed record LiteralExpression(int Line, string Text, bool IsTemplate = false) : Expression(Line, Text);
    private sealed record MemberExpression(int Line, string Text, Expression Receiver, string Name) : Expression(Line, Text);
    private sealed record IndexExpression(int Line, string Text, Expression Receiver, Expression Index) : Expression(Line, Text);
    private sealed record CallArgument(Expression Value);
    private sealed record CallExpression(int Line, string Text, Expression Target, IReadOnlyList<CallArgument> Arguments) : Expression(Line, Text);
    private sealed record BinaryExpression(int Line, string Text, Expression Left, Expression Right) : Expression(Line, Text);
    private sealed record UnaryExpression(int Line, string Text, Expression Operand) : Expression(Line, Text);
    private sealed record CollectionExpression(int Line, string Text, IReadOnlyList<Expression> Items) : Expression(Line, Text);
    private sealed record UnknownExpression(int Line, string Text, IReadOnlyList<Expression> Children) : Expression(Line, Text);

    private abstract record Statement(int Line);
    private sealed record AssignmentStatement(int Line, string Target, Expression Value) : Statement(Line);
    private sealed record ImportBinding(string LocalName, string QualifiedName);
    private sealed record ImportStatement(int Line, IReadOnlyList<ImportBinding> Bindings) : Statement(Line);
    private sealed record ExpressionStatement(int Line, Expression Value) : Statement(Line);
    private sealed record ReturnStatement(int Line, Expression? Value) : Statement(Line);
    private sealed record FunctionStatement(int Line, string Name, IReadOnlyList<string> Parameters, IReadOnlyList<Statement> Body) : Statement(Line);
    private sealed record Branch(Expression Condition, IReadOnlyList<Statement> Body);
    private sealed record IfStatement(int Line, Branch Then, IReadOnlyList<Statement>? ElseBody) : Statement(Line);
    private sealed record LoopStatement(int Line, Expression? Condition, IReadOnlyList<Statement> Body) : Statement(Line);
    private sealed record BlockStatement(int Line, IReadOnlyList<Statement> Body) : Statement(Line);
    private sealed record GroupStatement(int Line, IReadOnlyList<Statement> Statements) : Statement(Line);
    private sealed record JavaScriptTaint(string Origin, int SourceLine, string Path);

    public static JavaScriptSourceAnalysisResult Analyze(string source, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        cancellationToken.ThrowIfCancellationRequested();
        if (source.Length == 0)
            return new JavaScriptSourceAnalysisResult(Array.Empty<SourceFinding>(),
                "JavaScript AST analysis skipped: source is empty.", false);
        if (source.Length > MaximumSourceLength)
            return new JavaScriptSourceAnalysisResult(Array.Empty<SourceFinding>(),
                "JavaScript AST analysis skipped: source exceeds the 8 MiB parser limit.", true);

        ParseResult parsed = new Parser(source, cancellationToken).Parse();
        var runner = new AnalysisRunner(cancellationToken, parsed.Diagnostics.ToList(), parsed.LimitReached);
        IReadOnlyList<SourceFinding> findings = runner.Run(parsed.Statements);
        bool partial = parsed.LimitReached || parsed.Diagnostics.Count > 0 || runner.LimitReached;
        string note = partial
            ? $"JavaScript/TypeScript AST analysis is partial. Parsed {parsed.TokenCount} tokens. {string.Join(" ", parsed.Diagnostics.Take(8))} {runner.LimitNote}".Trim()
            : $"JavaScript/TypeScript AST subset analysis completed: {parsed.TokenCount} tokens, bounded branch joins and direct local-function calls. No JavaScript or TypeScript code was executed.";
        return new JavaScriptSourceAnalysisResult(findings, note, partial);
    }

    private sealed class Parser
    {
        private static readonly string[] Operators =
        [
            "===", "!==", ">>>=", "**=", "&&=", "||=", "??=", ">>>", "...", "=>", "?.", "??",
            "&&", "||", "==", "!=", "<=", ">=", "++", "--", "+=", "-=", "*=", "/=", "%=",
            "**", "<<", ">>", ">>>", "&=", "|=", "^=", "=", "+", "-", "*", "/", "%", "<", ">",
            "!", "~", "&", "|", "^", "?", ":", ".", ",", ";", "(", ")", "[", "]", "{", "}"
        ];

        private readonly string _source;
        private readonly CancellationToken _cancellationToken;
        private readonly List<Token> _tokens = [];
        private readonly List<string> _diagnostics = [];
        private int _index;
        private int _statementCount;
        private bool _limitReached;

        public Parser(string source, CancellationToken cancellationToken)
        {
            _source = source;
            _cancellationToken = cancellationToken;
        }

        public ParseResult Parse()
        {
            Tokenize();
            List<Statement> statements = ParseStatements(stopAtBrace: false, depth: 0);
            return new ParseResult(statements, _diagnostics, _tokens.Count, _limitReached);
        }

        private void Tokenize()
        {
            int index = 0;
            int line = 1;
            int column = 0;
            while (index < _source.Length)
            {
                if (_tokens.Count >= MaximumTokens)
                {
                    _limitReached = true;
                    AddDiagnostic("JavaScript token limit reached; remaining source was not parsed.");
                    break;
                }
                if ((_tokens.Count & 1023) == 0)
                    _cancellationToken.ThrowIfCancellationRequested();

                char current = _source[index];
                if (current is ' ' or '\t' or '\f')
                {
                    index++;
                    column++;
                    continue;
                }
                if (current is '\r' or '\n')
                {
                    AdvanceNewline(ref index, ref line, ref column);
                    continue;
                }

                if (current == '/' && index + 1 < _source.Length && _source[index + 1] == '/')
                {
                    while (index < _source.Length && _source[index] is not ('\r' or '\n'))
                    {
                        index++;
                        column++;
                    }
                    continue;
                }
                if (current == '/' && index + 1 < _source.Length && _source[index + 1] == '*')
                {
                    int commentLine = line;
                    index += 2;
                    column += 2;
                    bool closed = false;
                    while (index < _source.Length)
                    {
                        if (_source[index] == '*' && index + 1 < _source.Length && _source[index + 1] == '/')
                        {
                            index += 2;
                            column += 2;
                            closed = true;
                            break;
                        }
                        if (_source[index] is '\r' or '\n')
                            AdvanceNewline(ref index, ref line, ref column);
                        else
                        {
                            index++;
                            column++;
                        }
                    }
                    if (!closed)
                        AddDiagnostic($"Line {commentLine}: unterminated block comment.");
                    continue;
                }

                int start = index;
                int tokenLine = line;
                int tokenColumn = column;
                if (current is '\'' or '"')
                {
                    ReadQuotedString(ref index, ref line, ref column, current, start, tokenLine, tokenColumn);
                    continue;
                }
                if (current == (char)96)
                {
                    ReadTemplate(ref index, ref line, ref column, start, tokenLine, tokenColumn);
                    continue;
                }
                if (IsIdentifierStart(current))
                {
                    index++;
                    column++;
                    while (index < _source.Length && IsIdentifierPart(_source[index]))
                    {
                        index++;
                        column++;
                    }
                    AddToken(new Token(TokenKind.Identifier, _source[start..index], tokenLine, tokenColumn, start, index - start));
                    continue;
                }
                if (char.IsDigit(current))
                {
                    index++;
                    column++;
                    while (index < _source.Length &&
                           (char.IsLetterOrDigit(_source[index]) || _source[index] is '_' or '.'))
                    {
                        index++;
                        column++;
                    }
                    AddToken(new Token(TokenKind.Number, _source[start..index], tokenLine, tokenColumn, start, index - start));
                    continue;
                }

                string? op = Operators.FirstOrDefault(candidate =>
                    start + candidate.Length <= _source.Length &&
                    _source.AsSpan(start, candidate.Length).SequenceEqual(candidate.AsSpan()));
                if (op is not null)
                {
                    index += op.Length;
                    column += op.Length;
                    AddToken(new Token(TokenKind.Punctuation, op, tokenLine, tokenColumn, start, op.Length));
                    continue;
                }

                AddDiagnostic($"Line {line}: unsupported character U+{(int)current:X4}; this syntax may be outside the parser subset.");
                index++;
                column++;
                AddToken(new Token(TokenKind.Punctuation, current.ToString(), tokenLine, tokenColumn, start, 1));
            }
        }

        private void ReadQuotedString(
            ref int index, ref int line, ref int column, char quote,
            int start, int tokenLine, int tokenColumn)
        {
            index++;
            column++;
            bool escaped = false;
            bool closed = false;
            while (index < _source.Length)
            {
                char value = _source[index];
                if (value is '\r' or '\n')
                {
                    AddDiagnostic($"Line {tokenLine}: newline inside a quoted string literal.");
                    break;
                }
                if (escaped)
                {
                    escaped = false;
                    index++;
                    column++;
                    continue;
                }
                if (value == '\\')
                {
                    escaped = true;
                    index++;
                    column++;
                    continue;
                }
                if (value == quote)
                {
                    index++;
                    column++;
                    closed = true;
                    break;
                }
                index++;
                column++;
            }
            if (!closed)
                AddDiagnostic($"Line {tokenLine}: unterminated string literal.");
            AddToken(new Token(TokenKind.String, _source[start..index], tokenLine, tokenColumn, start, index - start));
        }

        private void ReadTemplate(
            ref int index, ref int line, ref int column, int start, int tokenLine, int tokenColumn)
        {
            index++;
            column++;
            bool escaped = false;
            bool closed = false;
            while (index < _source.Length)
            {
                char value = _source[index];
                if (escaped)
                {
                    escaped = false;
                    if (value is '\r' or '\n')
                        AdvanceNewline(ref index, ref line, ref column);
                    else
                    {
                        index++;
                        column++;
                    }
                    continue;
                }
                if (value == '\\')
                {
                    escaped = true;
                    index++;
                    column++;
                    continue;
                }
                if (value == (char)96)
                {
                    index++;
                    column++;
                    closed = true;
                    break;
                }
                if (value is '\r' or '\n')
                    AdvanceNewline(ref index, ref line, ref column);
                else
                {
                    index++;
                    column++;
                }
            }
            if (!closed)
                AddDiagnostic($"Line {tokenLine}: unterminated template literal.");
            AddToken(new Token(TokenKind.Template, _source[start..index], tokenLine, tokenColumn, start, index - start));
        }

        private void AdvanceNewline(ref int index, ref int line, ref int column)
        {
            if (_source[index] == '\r' && index + 1 < _source.Length && _source[index + 1] == '\n')
                index++;
            index++;
            line++;
            column = 0;
        }

        private void AddToken(Token token) => _tokens.Add(token);

        private void AddDiagnostic(string message)
        {
            if (_diagnostics.Count < MaximumDiagnostics && !_diagnostics.Contains(message, StringComparer.Ordinal))
                _diagnostics.Add(message);
        }

        private List<Statement> ParseStatements(bool stopAtBrace, int depth)
        {
            var statements = new List<Statement>();
            if (depth > MaximumNesting)
            {
                _limitReached = true;
                AddDiagnostic("JavaScript syntax nesting limit reached.");
                return statements;
            }

            while (!AtEnd && !(stopAtBrace && Is("}")))
            {
                _cancellationToken.ThrowIfCancellationRequested();
                if (Match(";"))
                    continue;
                int before = _index;
                Statement? statement = ParseStatement(depth);
                if (statement is not null)
                    statements.Add(statement);
                if (_index == before)
                {
                    AddDiagnostic($"Line {Current.Line}: parser skipped an unsupported statement.");
                    SkipStatement();
                }
                _statementCount++;
                if (_statementCount > MaximumStatements)
                {
                    _limitReached = true;
                    AddDiagnostic("JavaScript statement limit reached.");
                    break;
                }
            }
            return statements;
        }

        private Statement? ParseStatement(int depth)
        {
            if (AtEnd) return null;
            int line = Current.Line;
            if (Is("{"))
                return new BlockStatement(line, ParseBlock(depth + 1));
            if (Is("import"))
                return ParseImport();
            if (Is("export"))
            {
                Advance();
                Match("default");
                if (Is("function") || Is("async") || Is("const") || Is("let") || Is("var"))
                    return ParseStatement(depth);
            }
            if (Is("async") && Peek(1).Text == "function")
                Advance();
            if (Is("function"))
                return ParseFunction(depth);
            if (Is("if"))
                return ParseIf(depth);
            if (Is("while") || Is("for"))
                return ParseLoop(depth);
            if (Is("return") || Is("throw"))
            {
                Advance();
                Expression? value = Is(";") || Is("}") || AtEnd || Current.Line > line
                    ? null
                    : ParseExpression(line, allowLineBreak: false);
                Match(";");
                return new ReturnStatement(line, value);
            }
            if (Is("const") || Is("let") || Is("var"))
                return ParseVariableStatement(line);
            if (Is("interface") || Is("type") || Is("enum") || Is("namespace") || Is("declare"))
            {
                AddDiagnostic($"Line {line}: TypeScript declaration syntax is outside the supported subset.");
                SkipStatement();
                return null;
            }

            Expression expression = ParseExpression(line, allowLineBreak: false);
            if (Match("=") || Match("+=") || Match("-=") || Match("*=") || Match("/="))
            {
                string target = GetTargetName(expression);
                Expression right = ParseExpression(Current.Line, allowLineBreak: false);
                Match(";");
                if (string.IsNullOrWhiteSpace(target))
                    AddDiagnostic($"Line {line}: assignment target is not a simple local name.");
                return string.IsNullOrWhiteSpace(target) ? new ExpressionStatement(line, expression) :
                    new AssignmentStatement(line, target, right);
            }
            Match(";");
            return new ExpressionStatement(line, expression);
        }

        private Statement ParseImport()
        {
            Token start = Advance();
            var bindings = new List<ImportBinding>();
            if (Current.Line != start.Line)
            {
                AddDiagnostic($"Line {start.Line}: multiline import syntax is outside the supported subset.");
                SkipStatement();
                return new ImportStatement(start.Line, bindings);
            }

            if (Match("*"))
            {
                Match("as");
                if (Current.Kind == TokenKind.Identifier)
                {
                    string alias = Advance().Text;
                    Match("from");
                    if (Current.Kind == TokenKind.String)
                        bindings.Add(new ImportBinding(alias, Unquote(Advance().Text)));
                }
            }
            else if (Match("{"))
            {
                var named = new List<(string Imported, string Local)>();
                while (!AtEnd && !Is("}"))
                {
                    if (Current.Kind != TokenKind.Identifier)
                    {
                        Advance();
                        continue;
                    }
                    string imported = Advance().Text;
                    string local = imported;
                    if (Match("as") && Current.Kind == TokenKind.Identifier)
                        local = Advance().Text;
                    named.Add((imported, local));
                    if (!Match(",")) break;
                }
                Match("}");
                Match("from");
                if (Current.Kind == TokenKind.String)
                {
                    string module = Unquote(Advance().Text);
                    bindings.AddRange(named.Select(item =>
                        new ImportBinding(item.Local, module + "." + item.Imported)));
                }
                else
                {
                    AddDiagnostic($"Line {start.Line}: named import is missing a module string.");
                }
            }
            else if (Current.Kind == TokenKind.Identifier)
            {
                string local = Advance().Text;
                if (Match("from") && Current.Kind == TokenKind.String)
                    bindings.Add(new ImportBinding(local, Unquote(Advance().Text)));
            }

            while (!AtEnd && !Match(";") && Current.Line == start.Line)
                Advance();
            return new ImportStatement(start.Line, bindings);
        }

        private Statement ParseFunction(int depth)
        {
            Token functionToken = Advance();
            Match("*");
            if (Current.Kind != TokenKind.Identifier)
            {
                AddDiagnostic($"Line {functionToken.Line}: anonymous function expression is not a declaration in this subset.");
                SkipStatement();
                return new BlockStatement(functionToken.Line, []);
            }
            string name = Advance().Text;
            if (!Match("("))
            {
                AddDiagnostic($"Line {functionToken.Line}: function parameter list is missing.");
                SkipStatement();
                return new FunctionStatement(functionToken.Line, name, [], []);
            }
            var parameters = new List<string>();
            while (!AtEnd && !Is(")"))
            {
                if (Current.Kind == TokenKind.Identifier)
                {
                    string parameter = Advance().Text;
                    if (!parameters.Contains(parameter, StringComparer.Ordinal))
                        parameters.Add(parameter);
                    if (Match("?")) { }
                    if (Match(":"))
                        SkipTypeAnnotation(",", ")");
                }
                else
                {
                    Advance();
                }
                if (!Match(",")) break;
            }
            Match(")");
            if (Match(":"))
            {
                while (!AtEnd && !Is("{") && Current.Line == functionToken.Line)
                    Advance();
            }
            IReadOnlyList<Statement> body = Is("{") ? ParseBlock(depth + 1) : [];
            if (body.Count == 0 && !Is("{"))
                AddDiagnostic($"Line {functionToken.Line}: function body is missing or unsupported.");
            return new FunctionStatement(functionToken.Line, name, parameters, body);
        }

        private Statement ParseIf(int depth)
        {
            Token token = Advance();
            Expression condition = new UnknownExpression(token.Line, "condition", []);
            if (Match("("))
            {
                condition = ParseExpression(token.Line, allowLineBreak: true);
                Match(")");
            }
            else
            {
                AddDiagnostic($"Line {token.Line}: if condition parentheses are missing.");
            }
            IReadOnlyList<Statement> thenBody = ParseBody(depth + 1);
            IReadOnlyList<Statement>? elseBody = null;
            if (Match("else"))
            {
                if (Is("if"))
                    elseBody = [ParseIf(depth + 1)];
                else
                    elseBody = ParseBody(depth + 1);
            }
            return new IfStatement(token.Line, new Branch(condition, thenBody), elseBody);
        }

        private Statement ParseLoop(int depth)
        {
            Token token = Advance();
            Expression? condition = null;
            if (Match("("))
            {
                condition = ParseExpression(token.Line, allowLineBreak: true);
                while (!AtEnd && !Is(")")) Advance();
                Match(")");
            }
            IReadOnlyList<Statement> body = ParseBody(depth + 1);
            return new LoopStatement(token.Line, condition, body);
        }

        private Statement ParseVariableStatement(int line)
        {
            Advance();
            var statements = new List<Statement>();
            while (!AtEnd)
            {
                if (Is("{"))
                {
                    var names = new List<(string Imported, string Local)>();
                    Advance();
                    while (!AtEnd && !Is("}"))
                    {
                        if (Current.Kind != TokenKind.Identifier) { Advance(); continue; }
                        string imported = Advance().Text;
                        string local = imported;
                        if (Match(":") && Current.Kind == TokenKind.Identifier)
                            local = Advance().Text;
                        names.Add((imported, local));
                        if (!Match(",")) break;
                    }
                    Match("}");
                    if (!Match("="))
                    {
                        AddDiagnostic($"Line {line}: destructuring declaration without an initializer is not followed.");
                        SkipToStatementEnd(line);
                        break;
                    }
                    Expression value = ParseExpression(line, allowLineBreak: false);
                    if (TryGetRequiredModule(value) is string module)
                        statements.Add(new ImportStatement(line, names.Select(item =>
                            new ImportBinding(item.Local, module + "." + item.Imported)).ToArray()));
                    else
                        AddDiagnostic($"Line {line}: object destructuring is outside the taint subset.");
                }
                else
                {
                    if (Current.Kind != TokenKind.Identifier)
                    {
                        AddDiagnostic($"Line {line}: unsupported variable declaration.");
                        SkipToStatementEnd(line);
                        break;
                    }
                    string name = Advance().Text;
                    if (Match("?")) { }
                    if (Match(":"))
                        SkipTypeAnnotation("=", ",", ";");
                    if (Match("="))
                    {
                        if (LooksLikeArrowFunction())
                        {
                            FunctionStatement? arrow = ParseArrowFunction(line, name);
                            if (arrow is not null)
                                statements.Add(arrow);
                            else
                                AddDiagnostic($"Line {line}: arrow function could not be represented in the supported subset.");
                        }
                        else
                        {
                            Expression value = ParseExpression(line, allowLineBreak: false);
                            if (TryGetRequiredModule(value) is string module)
                                statements.Add(new ImportStatement(line, [new ImportBinding(name, module)]));
                            else
                                statements.Add(new AssignmentStatement(line, name, value));
                        }
                    }
                    else
                    {
                        statements.Add(new AssignmentStatement(line, name,
                            new LiteralExpression(line, "undefined")));
                    }
                }

                if (!Match(","))
                    break;
            }
            SkipToStatementEnd(line);
            return statements.Count switch
            {
                0 => new BlockStatement(line, []),
                1 => statements[0],
                _ => new GroupStatement(line, statements)
            };
        }

        private bool LooksLikeArrowFunction()
        {
            int offset = Is("async") ? 1 : 0;
            if (Peek(offset).Text == "(")
            {
                int nesting = 0;
                int cursor = offset;
                for (; _index + cursor < _tokens.Count; cursor++)
                {
                    string token = Peek(cursor).Text;
                    if (token == "(") nesting++;
                    else if (token == ")" && --nesting == 0)
                    {
                        cursor++;
                        while (_index + cursor < _tokens.Count && Peek(cursor).Text == ":")
                        {
                            cursor++;
                            while (_index + cursor < _tokens.Count && Peek(cursor).Text != "=>")
                                cursor++;
                        }
                        return _index + cursor < _tokens.Count && Peek(cursor).Text == "=>";
                    }
                }
                return false;
            }
            return Peek(offset).Kind == TokenKind.Identifier && Peek(offset + 1).Text == "=>";
        }

        private FunctionStatement? ParseArrowFunction(int line, string name)
        {
            Match("async");
            var parameters = new List<string>();
            if (Match("("))
            {
                while (!AtEnd && !Is(")"))
                {
                    if (Current.Kind == TokenKind.Identifier)
                    {
                        string parameter = Advance().Text;
                        if (!parameters.Contains(parameter, StringComparer.Ordinal))
                            parameters.Add(parameter);
                        if (Match("?")) { }
                        if (Match(":"))
                            SkipTypeAnnotation(",", ")");
                    }
                    else
                    {
                        Advance();
                    }
                    if (!Match(",")) break;
                }
                Match(")");
            }
            else if (Current.Kind == TokenKind.Identifier)
            {
                parameters.Add(Advance().Text);
            }
            else
            {
                return null;
            }

            if (Match(":"))
                SkipTypeAnnotation("=>");
            if (!Match("=>"))
                return null;

            IReadOnlyList<Statement> body;
            if (Is("{"))
            {
                body = ParseBlock(1);
            }
            else
            {
                Expression expression = ParseExpression(line, allowLineBreak: false);
                body = [new ReturnStatement(line, expression)];
            }
            return new FunctionStatement(line, name, parameters, body);
        }

        private void SkipTypeAnnotation(params string[] stopTokens)
        {
            int nesting = 0;
            while (!AtEnd)
            {
                if (nesting == 0 && stopTokens.Contains(Current.Text, StringComparer.Ordinal))
                    return;
                if (Current.Text is "<" or "[" or "(" or "{") nesting++;
                else if (Current.Text is ">" or "]" or ")" or "}") nesting = Math.Max(0, nesting - 1);
                Advance();
            }
        }

        private IReadOnlyList<Statement> ParseBody(int depth)
        {
            if (Is("{"))
                return ParseBlock(depth + 1);
            if (AtEnd) return [];
            Statement? single = ParseStatement(depth + 1);
            return single is null ? [] : [single];
        }

        private IReadOnlyList<Statement> ParseBlock(int depth)
        {
            int line = Current.Line;
            if (!Match("{"))
            {
                AddDiagnostic($"Line {line}: expected an opening block brace.");
                return [];
            }
            List<Statement> statements = ParseStatements(stopAtBrace: true, depth);
            if (!Match("}"))
                AddDiagnostic($"Line {line}: block ended without a closing brace.");
            return statements;
        }

        private Expression ParseExpression(int startLine, bool allowLineBreak)
        {
            Expression left = ParsePrimary(startLine, allowLineBreak);
            while (!AtEnd)
            {
                if (!allowLineBreak && Current.Line > startLine)
                    break;
                if (Is(".") || Is("?."))
                {
                    Advance();
                    if (Current.Kind == TokenKind.Identifier)
                    {
                        Token member = Advance();
                        left = new MemberExpression(left.Line, left.Text + "." + member.Text, left, member.Text);
                    }
                    else
                        AddDiagnostic($"Line {Current.Line}: member access is missing a property name.");
                    continue;
                }
                if (Match("["))
                {
                    Expression index = ParseExpression(startLine, allowLineBreak: true);
                    Token close = Current;
                    Match("]");
                    left = new IndexExpression(left.Line, left.Text + "[" + index.Text + "]", left, index);
                    continue;
                }
                if (Match("("))
                {
                    var arguments = new List<CallArgument>();
                    while (!AtEnd && !Is(")"))
                    {
                        arguments.Add(new CallArgument(ParseExpression(Current.Line, allowLineBreak: true)));
                        if (!Match(",")) break;
                    }
                    Token close = Current;
                    Match(")");
                    left = new CallExpression(left.Line, left.Text + "(" + string.Join(", ", arguments.Select(item => item.Value.Text)) + ")", left, arguments);
                    continue;
                }

                int precedence = BinaryPrecedence(Current.Text);
                if (precedence == 0 || Current.Text is "=>" or "=" or "+=" or "-=")
                    break;
                Token op = Advance();
                Expression right = ParseExpression(op.Line, allowLineBreak);
                left = new BinaryExpression(left.Line, left.Text + " " + op.Text + " " + right.Text, left, right);
            }
            return left;
        }

        private Expression ParsePrimary(int startLine, bool allowLineBreak)
        {
            if (AtEnd)
                return new UnknownExpression(startLine, string.Empty, []);
            Token token = Advance();
            if (token.Kind == TokenKind.Identifier)
            {
                if (token.Text is "!" or "~" or "+" or "-" or "typeof" or "void" or "delete" or "await" or "new")
                {
                    Expression operand = ParsePrimary(token.Line, allowLineBreak);
                    return new UnaryExpression(token.Line, Slice(token, operand), operand);
                }
                return new NameExpression(token.Line, token.Text, token.Text);
            }
            if (token.Kind is TokenKind.String or TokenKind.Number)
                return new LiteralExpression(token.Line, token.Text);
            if (token.Kind == TokenKind.Template)
                return new LiteralExpression(token.Line, token.Text, IsTemplate: true);
            if (token.Text == "(")
            {
                Expression inner = ParseExpression(token.Line, allowLineBreak: true);
                Match(")");
                return inner with { };
            }
            if (token.Text == "[")
            {
                var items = new List<Expression>();
                while (!AtEnd && !Is("]"))
                {
                    items.Add(ParseExpression(Current.Line, allowLineBreak: true));
                    if (!Match(",")) break;
                }
                Match("]");
                return new CollectionExpression(token.Line, "array", items);
            }
            if (token.Text == "{")
            {
                var items = new List<Expression>();
                while (!AtEnd && !Is("}"))
                {
                    if (Current.Kind == TokenKind.Identifier || Current.Kind == TokenKind.String)
                        Advance();
                    if (Match(":"))
                        items.Add(ParseExpression(Current.Line, allowLineBreak: true));
                    else if (Current.Kind == TokenKind.Identifier)
                        items.Add(new NameExpression(Current.Line, Current.Text, Current.Text));
                    if (!Match(",")) break;
                }
                Match("}");
                return new CollectionExpression(token.Line, "object", items);
            }
            if (token.Text is "!" or "~" or "+" or "-")
            {
                Expression operand = ParsePrimary(token.Line, allowLineBreak);
                return new UnaryExpression(token.Line, Slice(token, operand), operand);
            }
            return new UnknownExpression(token.Line, token.Text, []);
        }

        private static int BinaryPrecedence(string op) => op switch
        {
            "||" or "??" => 1,
            "&&" => 2,
            "==" or "===" or "!=" or "!==" => 3,
            "<" or ">" or "<=" or ">=" or "in" or "instanceof" => 4,
            "+" or "-" => 5,
            "*" or "/" or "%" or "**" => 6,
            _ => 0
        };

        private string Slice(string left, Token right)
        {
            int start = _tokens[Math.Max(0, _index - 1)].Start;
            _ = start;
            return left;
        }

        private string Slice(string left, Expression right) => left + " " + right.Text;
        private string Slice(Token left, Expression right) => left.Text + " " + right.Text;

        private string GetTargetName(Expression expression) => expression switch
        {
            NameExpression name => name.Name,
            _ => string.Empty
        };

        private string? TryGetRequiredModule(Expression expression)
        {
            if (expression is CallExpression call &&
                call.Target is NameExpression { Name: "require" } &&
                call.Arguments.Count == 1 &&
                call.Arguments[0].Value is LiteralExpression literal &&
                literal.Text.Length >= 2 &&
                literal.Text[0] is '\'' or '"' )
                return Unquote(literal.Text);
            return null;
        }

        private void SkipToStatementEnd(int line)
        {
            while (!AtEnd && !Is(";") && !Is("}") && Current.Line == line)
                Advance();
            Match(";");
        }

        private void SkipStatement()
        {
            int line = Current.Line;
            int braces = 0;
            while (!AtEnd)
            {
                if (Is("{")) braces++;
                if (Is("}"))
                {
                    if (braces == 0) return;
                    braces--;
                }
                if (Is(";") && braces == 0)
                {
                    Advance();
                    return;
                }
                if (Current.Line > line && braces == 0)
                    return;
                Advance();
            }
        }

        private bool Is(string text) => !AtEnd && Current.Text == text;
        private bool Match(string text)
        {
            if (!Is(text)) return false;
            Advance();
            return true;
        }
        private Token Advance() => _tokens[_index++];
        private Token Peek(int offset) => _index + offset < _tokens.Count
            ? _tokens[_index + offset]
            : new Token(TokenKind.Punctuation, string.Empty, Current.Line, Current.Column, _source.Length, 0);
        private bool AtEnd => _index >= _tokens.Count;
        private Token Current => !AtEnd
            ? _tokens[_index]
            : new Token(TokenKind.Punctuation, string.Empty, _tokens.Count == 0 ? 1 : _tokens[^1].Line,
                0, _source.Length, 0);
        private static bool IsIdentifierStart(char value) => char.IsLetter(value) || value is '_' or '$';
        private static bool IsIdentifierPart(char value) => char.IsLetterOrDigit(value) || value is '_' or '$';
        private static bool IsIdentifier(string value) =>
            value.Length > 0 && IsIdentifierStart(value[0]) && value.Skip(1).All(IsIdentifierPart);
        private static string Unquote(string value) =>
            value.Length >= 2 ? value[1..^1] : value;

        public static Expression ParseExpressionFragment(string expression, int sourceLine)
        {
            var parser = new Parser(expression, CancellationToken.None);
            parser.Tokenize();
            return parser.ParseExpression(sourceLine, allowLineBreak: true);
        }
    }

    private sealed class AnalysisRunner
    {
        private readonly CancellationToken _cancellationToken;
        private readonly List<string> _diagnostics;
        private readonly bool _parseLimitReached;
        private readonly List<SourceFinding> _findings = [];
        private readonly Dictionary<string, List<FunctionStatement>> _functions = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _imports = new(StringComparer.Ordinal);
        private readonly HashSet<string> _activeFunctions = new(StringComparer.Ordinal);
        private readonly HashSet<(string RuleId, int Line)> _findingKeys = [];
        private int _callBudget = MaximumCallExpansions;
        private int _operations;
        private bool _limitReached;

        public AnalysisRunner(CancellationToken cancellationToken, List<string> diagnostics, bool parseLimitReached)
        {
            _cancellationToken = cancellationToken;
            _diagnostics = diagnostics;
            _parseLimitReached = parseLimitReached;
        }

        public bool LimitReached => _limitReached || _parseLimitReached;
        public string LimitNote => _limitReached ? "A bounded call, operation or finding limit was reached." : string.Empty;

        public IReadOnlyList<SourceFinding> Run(IReadOnlyList<Statement> statements)
        {
            CollectDeclarations(statements);
            AnalyzeBlock(statements, new Dictionary<string, JavaScriptTaint>(StringComparer.Ordinal), 0);
            foreach (List<FunctionStatement> definitions in _functions.Values)
            {
                if (definitions.Count != 1) continue;
                AnalyzeFunction(definitions[0], [], null, 0);
                if (_findings.Count >= MaximumFindings) break;
            }
            return _findings;
        }

        private void CollectDeclarations(IReadOnlyList<Statement> statements)
        {
            foreach (Statement statement in statements)
            {
                switch (statement)
                {
                    case ImportStatement import:
                        foreach (ImportBinding binding in import.Bindings)
                            if (!string.IsNullOrWhiteSpace(binding.QualifiedName))
                                _imports[binding.LocalName] = binding.QualifiedName;
                        break;
                    case AssignmentStatement assignment:
                        if (assignment.Value is CallExpression call &&
                            call.Target is NameExpression { Name: "require" } &&
                            call.Arguments.Count == 1 &&
                            call.Arguments[0].Value is LiteralExpression literal)
                            _imports[assignment.Target] = Unquote(literal.Text);
                        break;
                    case FunctionStatement function:
                        if (!_functions.TryGetValue(function.Name, out List<FunctionStatement>? list))
                            _functions[function.Name] = list = [];
                        list.Add(function);
                        CollectDeclarations(function.Body);
                        break;
                    case IfStatement conditional:
                        CollectDeclarations(conditional.Then.Body);
                        if (conditional.ElseBody is not null) CollectDeclarations(conditional.ElseBody);
                        break;
                    case LoopStatement loop:
                        CollectDeclarations(loop.Body);
                        break;
                    case BlockStatement block:
                        CollectDeclarations(block.Body);
                        break;
                    case GroupStatement group:
                        CollectDeclarations(group.Statements);
                        break;
                }
            }
        }

        private JavaScriptTaint? AnalyzeBlock(
            IReadOnlyList<Statement> statements,
            Dictionary<string, JavaScriptTaint> state,
            int depth)
        {
            JavaScriptTaint? returned = null;
            foreach (Statement statement in statements)
            {
                if ((++_operations & 255) == 0)
                    _cancellationToken.ThrowIfCancellationRequested();
                if (_operations > MaximumOperations)
                {
                    _limitReached = true;
                    if (_diagnostics.Count < MaximumDiagnostics)
                        _diagnostics.Add("JavaScript analysis operation budget reached.");
                    break;
                }

                switch (statement)
                {
                    case AssignmentStatement assignment:
                    {
                        JavaScriptTaint? taint = Evaluate(assignment.Value, state, depth);
                        if (taint is null)
                            state.Remove(assignment.Target);
                        else
                            state[assignment.Target] = taint with
                            {
                                Path = AppendPath(taint.Path, $"{assignment.Target} (line {assignment.Line})")
                            };
                        break;
                    }
                    case ImportStatement:
                        break;
                    case ExpressionStatement expression:
                        _ = Evaluate(expression.Value, state, depth);
                        break;
                    case ReturnStatement returnStatement:
                    {
                        JavaScriptTaint? value = returnStatement.Value is null
                            ? null
                            : Evaluate(returnStatement.Value, state, depth);
                        return MergeTaint(returned, value, $"return at line {statement.Line}");
                    }
                    case IfStatement conditional:
                    {
                        _ = Evaluate(conditional.Then.Condition, state, depth);
                        var thenState = CloneState(state);
                        JavaScriptTaint? thenReturn = AnalyzeBlock(conditional.Then.Body, thenState, depth);
                        var branchStates = new List<Dictionary<string, JavaScriptTaint>> { thenState };
                        var branchReturns = new List<JavaScriptTaint?> { thenReturn };
                        if (conditional.ElseBody is not null)
                        {
                            var elseState = CloneState(state);
                            branchReturns.Add(AnalyzeBlock(conditional.ElseBody, elseState, depth));
                            branchStates.Add(elseState);
                        }
                        else
                        {
                            branchStates.Add(CloneState(state));
                            branchReturns.Add(null);
                        }
                        MergeStates(state, branchStates, statement.Line);
                        foreach (JavaScriptTaint? item in branchReturns)
                            returned = MergeTaint(returned, item, $"branch return at line {statement.Line}");
                        break;
                    }
                    case LoopStatement loop:
                    {
                        if (loop.Condition is not null)
                            _ = Evaluate(loop.Condition, state, depth);
                        var bodyState = CloneState(state);
                        JavaScriptTaint? bodyReturn = AnalyzeBlock(loop.Body, bodyState, depth);
                        MergeStates(state, [CloneState(state), bodyState], loop.Line);
                        returned = MergeTaint(returned, bodyReturn, $"loop return at line {loop.Line}");
                        break;
                    }
                    case BlockStatement block:
                        returned = MergeTaint(returned, AnalyzeBlock(block.Body, state, depth), $"block at line {block.Line}");
                        break;
                    case GroupStatement group:
                        returned = MergeTaint(returned, AnalyzeBlock(group.Statements, state, depth), $"group at line {group.Line}");
                        break;
                    case FunctionStatement:
                        break;
                }

                if (_findings.Count >= MaximumFindings)
                {
                    _limitReached = true;
                    break;
                }
            }
            return returned;
        }

        private JavaScriptTaint? Evaluate(Expression expression, Dictionary<string, JavaScriptTaint> state, int depth)
        {
            switch (expression)
            {
                case NameExpression name:
                    return state.TryGetValue(name.Name, out JavaScriptTaint? named) ? named : null;

                case LiteralExpression { IsTemplate: true } template:
                    foreach (string fragment in ExtractTemplateExpressions(template.Text))
                    {
                        Expression embedded = Parser.ParseExpressionFragment(fragment, template.Line);
                        JavaScriptTaint? embeddedTaint = Evaluate(embedded, state, depth);
                        if (embeddedTaint is not null)
                            return embeddedTaint with { Path = AppendPath(embeddedTaint.Path, $"template literal at line {template.Line}") };
                    }
                    return null;

                case MemberExpression member:
                {
                    string qualified = GetQualifiedName(member);
                    if (IsSourceMember(qualified))
                        return NewSource(member.Text, member.Line);
                    return Evaluate(member.Receiver, state, depth);
                }

                case IndexExpression index:
                {
                    string qualified = GetQualifiedName(index);
                    if (IsSourceMember(qualified) || IsSourceIndex(qualified))
                        return NewSource(index.Text, index.Line);
                    return Evaluate(index.Receiver, state, depth);
                }

                case CallExpression call:
                {
                    JavaScriptTaint? receiverTaint = call.Target is MemberExpression memberTarget
                        ? Evaluate(memberTarget.Receiver, state, depth)
                        : null;
                    var argumentTaints = call.Arguments
                        .Select(argument => Evaluate(argument.Value, state, depth))
                        .ToArray();
                    string target = GetQualifiedName(call.Target);
                    if (IsSourceCall(target))
                        return NewSource(call.Text, call.Line);

                    if (IsProcessSink(target))
                    {
                        JavaScriptTaint? taint = argumentTaints.FirstOrDefault(item => item is not null);
                        if (taint is not null)
                            AddFlowFinding("UMV-SRC-009", call, target, taint,
                                "Untrusted input reaches a JavaScript/TypeScript process-launch sink",
                                "Avoid shell command construction. Use a fixed executable path, argument arrays and strict allow-lists.");
                    }
                    if (IsDynamicSink(target))
                    {
                        JavaScriptTaint? taint = argumentTaints.FirstOrDefault(item => item is not null);
                        if (taint is not null)
                            AddFlowFinding("UMV-SRC-009", call, target, taint,
                                "Untrusted input reaches a JavaScript/TypeScript dynamic-evaluation sink",
                                "Do not evaluate untrusted strings. Replace dynamic evaluation with a constrained parser or explicit dispatch.");
                    }
                    if (IsSqlSink(target))
                    {
                        JavaScriptTaint? taint = argumentTaints.FirstOrDefault(item => item is not null);
                        if (taint is not null)
                            AddFlowFinding("UMV-SRC-010", call, target, taint,
                                "Untrusted input reaches a JavaScript/TypeScript SQL execution sink",
                                "Use parameterized queries and bind user-controlled values as parameters.");
                    }

                    if (call.Target is NameExpression functionName &&
                        _functions.TryGetValue(functionName.Name, out List<FunctionStatement>? candidates) &&
                        candidates.Count == 1)
                    {
                        JavaScriptTaint? returned = AnalyzeFunction(candidates[0],
                            call.Arguments.Select((argument, index) => (argument, index < argumentTaints.Length ? argumentTaints[index] : null)).ToArray(),
                            call, depth + 1);
                        if (returned is not null)
                            return returned;
                    }
                    JavaScriptTaint? forwarded = argumentTaints.FirstOrDefault(item => item is not null) ?? receiverTaint;
                    return forwarded is null
                        ? null
                        : forwarded with { Path = AppendPath(forwarded.Path, $"{call.Text} (line {call.Line})") };
                }

                case BinaryExpression binary:
                    return Evaluate(binary.Left, state, depth) ?? Evaluate(binary.Right, state, depth);
                case UnaryExpression unary:
                    return Evaluate(unary.Operand, state, depth);
                case CollectionExpression collection:
                    foreach (Expression item in collection.Items)
                    {
                        JavaScriptTaint? taint = Evaluate(item, state, depth);
                        if (taint is not null) return taint;
                    }
                    return null;
                case UnknownExpression unknown:
                    foreach (Expression child in unknown.Children)
                    {
                        JavaScriptTaint? taint = Evaluate(child, state, depth);
                        if (taint is not null) return taint;
                    }
                    return null;
                default:
                    return null;
            }
        }

        private JavaScriptTaint? AnalyzeFunction(
            FunctionStatement function,
            IReadOnlyList<(CallArgument Argument, JavaScriptTaint? Taint)> arguments,
            CallExpression? callSite,
            int depth)
        {
            if (depth > MaximumCallDepth || _callBudget <= 0 || _activeFunctions.Contains(function.Name))
            {
                _limitReached = true;
                return null;
            }
            _callBudget--;
            _activeFunctions.Add(function.Name);
            try
            {
                var state = new Dictionary<string, JavaScriptTaint>(StringComparer.Ordinal);
                for (int index = 0; index < function.Parameters.Count; index++)
                {
                    JavaScriptTaint? taint = index < arguments.Count ? arguments[index].Taint : null;
                    if (taint is not null)
                    {
                        string edge = callSite is null
                            ? $"{function.Name}({function.Parameters[index]})"
                            : $"{callSite.Text} -> {function.Name}({function.Parameters[index]}) at line {callSite.Line}";
                        state[function.Parameters[index]] = taint with { Path = AppendPath(taint.Path, edge) };
                    }
                }
                return AnalyzeBlock(function.Body, state, depth);
            }
            finally
            {
                _activeFunctions.Remove(function.Name);
            }
        }

        private string GetQualifiedName(Expression expression)
        {
            string raw = expression switch
            {
                NameExpression name => name.Name,
                MemberExpression member => $"{GetQualifiedName(member.Receiver)}.{member.Name}",
                IndexExpression index => $"{GetQualifiedName(index.Receiver)}[]",
                _ => expression.Text
            };
            int separator = raw.IndexOf('.');
            string root = separator >= 0 ? raw[..separator] : raw;
            return _imports.TryGetValue(root, out string? imported)
                ? imported + raw[root.Length..]
                : raw;
        }

        private static bool IsSourceMember(string target) =>
            target is "req.query" or "req.params" or "req.body" or
                "request.query" or "request.params" or "request.body" or
                "ctx.request.query" or "ctx.request.params" or "ctx.request.body" or
                "process.argv" or "process.env" or "event.query" or "event.body" ||
            target.StartsWith("req.query.", StringComparison.Ordinal) ||
            target.StartsWith("req.params.", StringComparison.Ordinal) ||
            target.StartsWith("req.body.", StringComparison.Ordinal) ||
            target.StartsWith("request.query.", StringComparison.Ordinal) ||
            target.StartsWith("request.params.", StringComparison.Ordinal) ||
            target.StartsWith("request.body.", StringComparison.Ordinal) ||
            target.StartsWith("ctx.request.query.", StringComparison.Ordinal) ||
            target.StartsWith("ctx.request.params.", StringComparison.Ordinal) ||
            target.StartsWith("ctx.request.body.", StringComparison.Ordinal);

        private static bool IsSourceIndex(string target) =>
            target is "req.query[]" or "req.params[]" or "req.body[]" or
                "request.query[]" or "request.params[]" or "request.body[]" or "process.argv[]" or "process.env[]";

        private static bool IsSourceCall(string target) =>
            target is "prompt" or "readline.question" or "readlineSync.question" or
                "process.stdin.read" or "process.stdin.on" ||
            target.StartsWith("req.query.get", StringComparison.Ordinal) ||
            target.StartsWith("req.params.get", StringComparison.Ordinal) ||
            target.StartsWith("req.body.get", StringComparison.Ordinal) ||
            target.StartsWith("request.query.get", StringComparison.Ordinal) ||
            target.StartsWith("request.params.get", StringComparison.Ordinal) ||
            target.StartsWith("request.body.get", StringComparison.Ordinal);

        private static bool IsProcessSink(string target) =>
            // exec/execSync always route the command string through a shell. Other
            // child_process APIs need argument-shape and shell-option analysis first.
            target is "child_process.exec" or "child_process.execSync" or
                "node:child_process.exec" or "node:child_process.execSync";

        private static bool IsDynamicSink(string target) =>
            target is "eval" or "globalThis.eval" or "Function" or "vm.runInNewContext" or "vm.runInThisContext";

        private static bool IsSqlSink(string target)
        {
            if (!target.EndsWith(".query", StringComparison.Ordinal) &&
                !target.EndsWith(".execute", StringComparison.Ordinal) &&
                !target.EndsWith(".raw", StringComparison.Ordinal))
                return false;
            string receiver = target[..target.LastIndexOf('.')];
            return receiver is "db" or "database" or "connection" or "pool" or "client" or
                "sequelize" or "knex" or "prisma" or "sql";
        }

        private void AddFlowFinding(
            string ruleId, CallExpression call, string target, JavaScriptTaint taint,
            string title, string recommendation)
        {
            if (_findings.Count >= MaximumFindings || !_findingKeys.Add((ruleId, call.Line)))
                return;
            string description =
                $"JavaScript/TypeScript AST data-flow: {taint.Path} -> {TrimEvidence(call.Text)} (resolved as {target}) at line {call.Line}. " +
                $"Tracked source: {taint.Origin} at line {taint.SourceLine}.";
            _findings.Add(new SourceFinding(ruleId, "High", title, call.Line,
                TrimEvidence(call.Text), description, recommendation, "Medium"));
        }

        private void MergeStates(
            Dictionary<string, JavaScriptTaint> destination,
            IReadOnlyList<Dictionary<string, JavaScriptTaint>> branches,
            int line)
        {
            var keys = new HashSet<string>(branches.SelectMany(item => item.Keys), StringComparer.Ordinal);
            destination.Clear();
            foreach (string key in keys)
            {
                JavaScriptTaint? merged = null;
                foreach (Dictionary<string, JavaScriptTaint> branch in branches)
                {
                    if (branch.TryGetValue(key, out JavaScriptTaint? taint))
                        merged = MergeTaint(merged, taint, $"branch merge at line {line}");
                }
                if (merged is not null)
                    destination[key] = merged;
            }
        }

        private static JavaScriptTaint? MergeTaint(JavaScriptTaint? left, JavaScriptTaint? right, string edge)
        {
            if (left is null)
                return right is null ? null : right with { Path = AppendPath(right.Path, edge) };
            if (right is null || string.Equals(left.Path, right.Path, StringComparison.Ordinal))
                return left;
            return left with { Path = AppendPath(left.Path, edge) };
        }

        private static Dictionary<string, JavaScriptTaint> CloneState(Dictionary<string, JavaScriptTaint> state) =>
            new(state, StringComparer.Ordinal);

        private static JavaScriptTaint NewSource(string origin, int line) =>
            new(origin, line, $"{origin} (line {line})");

        private static IEnumerable<string> ExtractTemplateExpressions(string literal)
        {
            int start = 1;
            int end = literal.Length > 1 && literal[^1] == (char)96 ? literal.Length - 1 : literal.Length;
            for (int i = start; i < end; i++)
            {
                if (literal[i] != '$' || i + 1 >= end || literal[i + 1] != '{')
                    continue;
                int expressionStart = i + 2;
                int depth = 1;
                char quote = '\0';
                bool escaped = false;
                int cursor = expressionStart;
                for (; cursor < end; cursor++)
                {
                    char c = literal[cursor];
                    if (quote != '\0')
                    {
                        if (escaped) escaped = false;
                        else if (c == '\\') escaped = true;
                        else if (c == quote) quote = '\0';
                        continue;
                    }
                    if (c is '\'' or '"') { quote = c; continue; }
                    if (c == '{') depth++;
                    else if (c == '}' && --depth == 0) break;
                }
                if (cursor >= end) yield break;
                string expression = literal[expressionStart..cursor].Trim();
                if (expression.Length > 0)
                    yield return expression;
                i = cursor;
            }
        }

        private static string AppendPath(string current, string next)
        {
            string combined = $"{current} -> {next}";
            return combined.Length <= MaximumPathLength
                ? combined
                : combined[..(MaximumPathLength - 1)] + "…";
        }

        private static string TrimEvidence(string value)
        {
            string compact = string.Join(" ", value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            return compact.Length <= 180 ? compact : compact[..179] + "…";
        }

        private static string Unquote(string value) => value.Length >= 2 ? value[1..^1] : value;
    }
}

internal sealed record JavaScriptSourceAnalysisResult(
    IReadOnlyList<SourceFinding> Findings,
    string Note,
    bool LimitReached);
