using System.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Bounded AST-style Python source frontend. It never executes Python code and intentionally
/// supports a documented subset instead of claiming full CPython grammar compatibility.
/// </summary>
internal static class PythonSourceAstAnalyzer
{
    private const int MaximumSourceLength = 8 * 1024 * 1024;
    private const int MaximumLogicalLines = 100_000;
    private const int MaximumTokens = 300_000;
    private const int MaximumStatements = 50_000;
    private const int MaximumNesting = 64;
    private const int MaximumCallDepth = 8;
    private const int MaximumCallExpansions = 512;
    private const int MaximumFindings = 200;
    private const int MaximumPathLength = 900;
    private const int MaximumDiagnostics = 32;

    private enum TokenKind { Identifier, Number, String, Operator }
    private readonly record struct Token(TokenKind Kind, string Text, int Line, int Column);
    private sealed record LogicalLine(int Indent, int Line, IReadOnlyList<Token> Tokens);

    private abstract record Expression(int Line, string Text);
    private sealed record NameExpression(int Line, string Text, string Name) : Expression(Line, Text);
    private sealed record LiteralExpression(int Line, string Text, bool IsInterpolated = false) : Expression(Line, Text);
    private sealed record AttributeExpression(int Line, string Text, Expression Receiver, string Name) : Expression(Line, Text);
    private sealed record SubscriptExpression(int Line, string Text, Expression Receiver, Expression Index) : Expression(Line, Text);
    private sealed record CallArgument(Expression Value, string? Name);
    private sealed record CallExpression(int Line, string Text, Expression Target, IReadOnlyList<CallArgument> Arguments) : Expression(Line, Text);
    private sealed record BinaryExpression(int Line, string Text, Expression Left, Expression Right) : Expression(Line, Text);
    private sealed record UnaryExpression(int Line, string Text, Expression Operand) : Expression(Line, Text);
    private sealed record CollectionExpression(int Line, string Text, IReadOnlyList<Expression> Items) : Expression(Line, Text);
    private sealed record UnknownExpression(int Line, string Text, IReadOnlyList<Expression> Children) : Expression(Line, Text);

    private abstract record Statement(int Line);
    private sealed record AssignmentStatement(int Line, IReadOnlyList<string> Targets, Expression Value, bool IsCompound) : Statement(Line);
    private sealed record ImportBinding(string LocalName, string QualifiedName);
    private sealed record ImportStatement(int Line, IReadOnlyList<ImportBinding> Imports) : Statement(Line);
    private sealed record ExpressionStatement(int Line, Expression Value) : Statement(Line);
    private sealed record ReturnStatement(int Line, Expression? Value) : Statement(Line);
    private sealed record FunctionStatement(int Line, string Name, IReadOnlyList<string> Parameters, IReadOnlyList<Statement> Body) : Statement(Line);
    private sealed record ClassStatement(int Line, string Name, IReadOnlyList<Statement> Body) : Statement(Line);
    private sealed record Branch(Expression Condition, IReadOnlyList<Statement> Body);
    private sealed record IfStatement(int Line, IReadOnlyList<Branch> Branches, IReadOnlyList<Statement>? ElseBody) : Statement(Line);
    private sealed record LoopStatement(int Line, string? Target, Expression? Condition, Expression? Iterable, IReadOnlyList<Statement> Body, IReadOnlyList<Statement>? ElseBody) : Statement(Line);
    private sealed record MultiBlockStatement(int Line, IReadOnlyList<IReadOnlyList<Statement>> Blocks) : Statement(Line);
    private sealed record PythonTaint(string Origin, int SourceLine, string Path);

    private sealed record ParseResult(
        IReadOnlyList<Statement> Statements,
        IReadOnlyList<string> Diagnostics,
        int LogicalLineCount,
        int TokenCount,
        bool LimitReached);

    public static PythonSourceAnalysisResult Analyze(string source, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        cancellationToken.ThrowIfCancellationRequested();
        if (source.Length == 0)
            return new PythonSourceAnalysisResult(Array.Empty<SourceFinding>(), "Python AST analysis skipped: source is empty.", false);
        if (source.Length > MaximumSourceLength)
            return new PythonSourceAnalysisResult(Array.Empty<SourceFinding>(),
                "Python AST analysis skipped: source exceeds the 8 MiB parser limit.", true);

        ParseResult parsed = new Parser(source, cancellationToken).Parse();
        var runner = new AnalysisRunner(cancellationToken, parsed.Diagnostics.ToList(), parsed.LimitReached);
        IReadOnlyList<SourceFinding> findings = runner.Run(parsed.Statements);
        bool partial = parsed.LimitReached || parsed.Diagnostics.Count > 0 || runner.LimitReached;
        string note = partial
            ? $"Python AST analysis is partial. Parsed {parsed.LogicalLineCount} logical lines and {parsed.TokenCount} tokens. {string.Join(" ", parsed.Diagnostics.Take(8))} {runner.LimitNote}".Trim()
            : $"Python AST subset analysis completed: {parsed.LogicalLineCount} logical lines, {parsed.TokenCount} tokens, bounded branch joins and direct local-function calls. No Python code was executed.";
        return new PythonSourceAnalysisResult(findings, note, partial);
    }

    private sealed class Parser
    {
        private static readonly string[] Operators =
        [
            "**=", "//=", "<<=", ">>=", "...", "==", "!=", "<=", ">=", "**", "//", "<<", ">>",
            ":=", "+=", "-=", "*=", "/=", "%=", "@=", "&=", "|=", "^=", "->",
            "=", "+", "-", "*", "/", "%", "@", "&", "|", "^", "~", "<", ">", ":",
            ",", ";", ".", "(", ")", "[", "]", "{", "}"
        ];

        private readonly string _source;
        private readonly CancellationToken _cancellationToken;
        private readonly List<string> _diagnostics = [];
        private readonly List<LogicalLine> _lines = [];
        private int _index;
        private int _statementCount;
        private int _tokenCount;
        private bool _limitReached;

        public Parser(string source, CancellationToken cancellationToken)
        {
            _source = source;
            _cancellationToken = cancellationToken;
        }

        public ParseResult Parse()
        {
            Tokenize();
            List<Statement> statements = ParseBlock(0, 0);
            return new ParseResult(statements, _diagnostics, _lines.Count, _tokenCount, _limitReached);
        }

        private void Tokenize()
        {
            var indentation = new List<int> { 0 };
            var tokens = new List<Token>();
            int currentIndent = 0;
            int line = 1;
            int column = 0;
            int bracketDepth = 0;
            bool atLineStart = true;
            bool explicitContinuation = false;
            int sourceIndex = 0;

            while (sourceIndex < _source.Length)
            {
                if (_tokenCount > MaximumTokens)
                {
                    _limitReached = true;
                    break;
                }
                if ((_tokenCount & 1023) == 0)
                    _cancellationToken.ThrowIfCancellationRequested();

                if (atLineStart)
                {
                    if (bracketDepth == 0 && !explicitContinuation)
                    {
                        int indent = 0;
                        int indentStart = sourceIndex;
                        while (sourceIndex < _source.Length &&
                               (_source[sourceIndex] == ' ' || _source[sourceIndex] == '\t'))
                        {
                            indent = _source[sourceIndex] == '\t'
                                ? ((indent / 8) + 1) * 8
                                : indent + 1;
                            sourceIndex++;
                        }

                        column = sourceIndex - indentStart;
                        if (sourceIndex >= _source.Length)
                            break;
                        if (_source[sourceIndex] == '\r' || _source[sourceIndex] == '\n' || _source[sourceIndex] == '#')
                        {
                            SkipPhysicalLine(ref sourceIndex, ref line, ref column);
                            continue;
                        }

                        currentIndent = indent;
                        if (indent > indentation[^1])
                        {
                            indentation.Add(indent);
                        }
                        else if (indent < indentation[^1])
                        {
                            while (indentation.Count > 1 && indentation[^1] > indent)
                                indentation.RemoveAt(indentation.Count - 1);
                            if (indentation[^1] != indent)
                            {
                                AddDiagnostic($"Line {line}: indentation does not match an earlier suite level.");
                                currentIndent = indentation[^1];
                            }
                        }
                    }
                    else
                    {
                        while (sourceIndex < _source.Length &&
                               (_source[sourceIndex] == ' ' || _source[sourceIndex] == '\t'))
                        {
                            sourceIndex++;
                            column++;
                        }
                    }

                    atLineStart = false;
                    explicitContinuation = false;
                    if (sourceIndex >= _source.Length)
                        break;
                }

                char current = _source[sourceIndex];
                if (current == '\r' || current == '\n')
                {
                    if (current == '\r' && sourceIndex + 1 < _source.Length && _source[sourceIndex + 1] == '\n')
                        sourceIndex++;
                    sourceIndex++;
                    line++;
                    column = 0;
                    atLineStart = true;
                    if (bracketDepth == 0)
                        FinishLogicalLine(tokens, currentIndent);
                    continue;
                }

                if (current == ' ' || current == '\t' || current == '\f')
                {
                    sourceIndex++;
                    column++;
                    continue;
                }

                if (current == '#')
                {
                    while (sourceIndex < _source.Length && _source[sourceIndex] != '\r' && _source[sourceIndex] != '\n')
                    {
                        sourceIndex++;
                        column++;
                    }
                    continue;
                }

                if (current == '\\' && sourceIndex + 1 < _source.Length &&
                    (_source[sourceIndex + 1] == '\r' || _source[sourceIndex + 1] == '\n'))
                {
                    sourceIndex++;
                    if (sourceIndex < _source.Length && _source[sourceIndex] == '\r')
                        sourceIndex++;
                    if (sourceIndex < _source.Length && _source[sourceIndex] == '\n')
                        sourceIndex++;
                    line++;
                    column = 0;
                    atLineStart = true;
                    explicitContinuation = true;
                    continue;
                }

                int tokenLine = line;
                int tokenColumn = column;
                int tokenStart = sourceIndex;

                if (TryReadString(ref sourceIndex, ref line, ref column, out string stringText))
                {
                    AddToken(tokens, new Token(TokenKind.String, stringText, tokenLine, tokenColumn));
                    continue;
                }

                if (IsIdentifierStart(current))
                {
                    sourceIndex++;
                    column++;
                    while (sourceIndex < _source.Length && IsIdentifierPart(_source[sourceIndex]))
                    {
                        sourceIndex++;
                        column++;
                    }
                    AddToken(tokens, new Token(TokenKind.Identifier, _source[tokenStart..sourceIndex], tokenLine, tokenColumn));
                    continue;
                }

                if (char.IsDigit(current))
                {
                    sourceIndex++;
                    column++;
                    while (sourceIndex < _source.Length &&
                           (char.IsLetterOrDigit(_source[sourceIndex]) || _source[sourceIndex] is '_' or '.'))
                    {
                        sourceIndex++;
                        column++;
                    }
                    AddToken(tokens, new Token(TokenKind.Number, _source[tokenStart..sourceIndex], tokenLine, tokenColumn));
                    continue;
                }

                string? matchedOperator = Operators.FirstOrDefault(candidate =>
                    sourceIndex + candidate.Length <= _source.Length &&
                    _source.AsSpan(sourceIndex, candidate.Length).SequenceEqual(candidate.AsSpan()));
                if (matchedOperator is not null)
                {
                    AddToken(tokens, new Token(TokenKind.Operator, matchedOperator, tokenLine, tokenColumn));
                    sourceIndex += matchedOperator.Length;
                    column += matchedOperator.Length;
                    if (matchedOperator is "(" or "[" or "{") bracketDepth++;
                    else if (matchedOperator is ")" or "]" or "}")
                    {
                        bracketDepth--;
                        if (bracketDepth < 0)
                        {
                            AddDiagnostic($"Line {line}: unmatched closing delimiter.");
                            bracketDepth = 0;
                        }
                    }
                    continue;
                }

                AddDiagnostic($"Line {line}: unsupported character U+{(int)current:X4}.");
                AddToken(tokens, new Token(TokenKind.Operator, current.ToString(), tokenLine, tokenColumn));
                sourceIndex++;
                column++;
            }

            if (tokens.Count > 0)
                FinishLogicalLine(tokens, currentIndent);
            if (bracketDepth > 0)
                AddDiagnostic("Source ended with an unclosed bracket or parenthesis.");
            if (_lines.Count >= MaximumLogicalLines)
                _limitReached = true;
        }

        private bool TryReadString(
            ref int sourceIndex,
            ref int line,
            ref int column,
            out string text)
        {
            text = string.Empty;
            int start = sourceIndex;
            int quoteIndex = sourceIndex;
            if (IsIdentifierStart(_source[sourceIndex]))
            {
                int prefixLength = 0;
                while (prefixLength < 2 && start + prefixLength < _source.Length &&
                       "rRuUbBfF".IndexOf(_source[start + prefixLength]) >= 0)
                    prefixLength++;
                if (prefixLength == 0 || start + prefixLength >= _source.Length ||
                    _source[start + prefixLength] is not ('\'' or '"'))
                    return false;
                quoteIndex = start + prefixLength;
            }
            else if (_source[sourceIndex] is not ('\'' or '"'))
            {
                return false;
            }

            char quote = _source[quoteIndex];
            bool triple = quoteIndex + 2 < _source.Length &&
                _source[quoteIndex + 1] == quote && _source[quoteIndex + 2] == quote;
            int cursor = quoteIndex + (triple ? 3 : 1);
            bool escaped = false;
            bool closed = false;

            while (cursor < _source.Length)
            {
                char character = _source[cursor];
                if (character == '\r' || character == '\n')
                {
                    if (!triple)
                        break;
                    if (character == '\r' && cursor + 1 < _source.Length && _source[cursor + 1] == '\n')
                        cursor++;
                    line++;
                    column = 0;
                    escaped = false;
                    cursor++;
                    continue;
                }

                if (escaped)
                {
                    escaped = false;
                    cursor++;
                    column++;
                    continue;
                }
                if (character == '\\')
                {
                    escaped = true;
                    cursor++;
                    column++;
                    continue;
                }

                if (character == quote &&
                    (!triple || cursor + 2 < _source.Length &&
                        _source[cursor + 1] == quote && _source[cursor + 2] == quote))
                {
                    cursor += triple ? 3 : 1;
                    column += triple ? 3 : 1;
                    closed = true;
                    break;
                }

                cursor++;
                column++;
            }

            if (!closed)
                AddDiagnostic($"Line {line}: unterminated string literal.");
            text = _source[start..cursor];
            sourceIndex = cursor;
            return true;
        }

        private void SkipPhysicalLine(ref int sourceIndex, ref int line, ref int column)
        {
            while (sourceIndex < _source.Length && _source[sourceIndex] != '\r' && _source[sourceIndex] != '\n')
            {
                sourceIndex++;
                column++;
            }
            if (sourceIndex < _source.Length && _source[sourceIndex] == '\r')
                sourceIndex++;
            if (sourceIndex < _source.Length && _source[sourceIndex] == '\n')
                sourceIndex++;
            line++;
            column = 0;
        }

        private void AddToken(List<Token> tokens, Token token)
        {
            tokens.Add(token);
            _tokenCount++;
            if (_tokenCount == MaximumTokens + 1)
                AddDiagnostic("Python token limit reached; remaining source was not parsed.");
        }

        private void FinishLogicalLine(List<Token> tokens, int indent)
        {
            if (tokens.Count > 0 && _lines.Count < MaximumLogicalLines)
                _lines.Add(new LogicalLine(indent, tokens[0].Line, tokens.ToArray()));
            else if (_lines.Count >= MaximumLogicalLines)
                _limitReached = true;
            tokens.Clear();
        }

        private void AddDiagnostic(string value)
        {
            if (_diagnostics.Count < MaximumDiagnostics && !_diagnostics.Contains(value, StringComparer.Ordinal))
                _diagnostics.Add(value);
        }

        private List<Statement> ParseBlock(int indent, int depth)
        {
            var statements = new List<Statement>();
            if (depth > MaximumNesting)
            {
                _limitReached = true;
                AddDiagnostic("Python syntax nesting limit reached.");
                return statements;
            }

            while (_index < _lines.Count)
            {
                _cancellationToken.ThrowIfCancellationRequested();
                LogicalLine line = _lines[_index];
                if (line.Indent < indent)
                    break;
                if (line.Indent > indent)
                {
                    AddDiagnostic($"Line {line.Line}: unexpected indentation.");
                    _index++;
                    continue;
                }

                _index++;
                if (line.Tokens.Count == 0 || line.Tokens[0].Text == "@")
                    continue;

                Statement? statement = ParseStatement(line, depth);
                if (statement is not null)
                    statements.Add(statement);

                _statementCount++;
                if (_statementCount > MaximumStatements)
                {
                    _limitReached = true;
                    AddDiagnostic("Python statement limit reached.");
                    break;
                }
            }
            return statements;
        }

        private Statement? ParseStatement(LogicalLine line, int depth)
        {
            IReadOnlyList<Token> tokens = line.Tokens;
            int offset = tokens.Count > 1 && tokens[0].Text == "async" ? 1 : 0;
            string first = offset < tokens.Count ? tokens[offset].Text : string.Empty;

            if (first == "def")
                return ParseFunction(line, offset, depth);
            if (first == "class")
                return ParseClass(line, offset, depth);
            if (first == "if")
                return ParseIf(line, depth);
            if (first is "for" or "while")
                return ParseLoop(line, first, depth);
            if (first == "try")
                return ParseTry(line, depth);
            if (first == "with")
                return new MultiBlockStatement(line.Line, [ParseSuite(line, FindHeaderColon(tokens), depth)]);

            return ParseSimpleStatements(tokens, line.Line);
        }

        private Statement? ParseFunction(LogicalLine line, int offset, int depth)
        {
            IReadOnlyList<Token> tokens = line.Tokens;
            int colon = FindHeaderColon(tokens);
            if (colon < 0 || offset + 2 >= tokens.Count || tokens[offset + 1].Kind != TokenKind.Identifier)
            {
                AddDiagnostic($"Line {line.Line}: unsupported function definition.");
                return null;
            }

            string name = tokens[offset + 1].Text;
            int open = FindToken(tokens, "(", offset + 2, colon);
            int close = open >= 0 ? FindMatching(tokens, open, "(", ")") : -1;
            if (open < 0 || close < 0 || close > colon)
            {
                AddDiagnostic($"Line {line.Line}: function parameter list could not be parsed.");
                return null;
            }

            var parameters = new List<string>();
            foreach (IReadOnlyList<Token> part in SplitTopLevel(tokens.Skip(open + 1).Take(close - open - 1).ToArray(), ","))
            {
                Token[] candidates = part.Where(item => item.Kind == TokenKind.Identifier &&
                    item.Text is not ("positional" or "only" or "keyword")).Take(1).ToArray();
                if (candidates.Length > 0 && !parameters.Contains(candidates[0].Text, StringComparer.Ordinal))
                    parameters.Add(candidates[0].Text);
            }

            return new FunctionStatement(line.Line, name, parameters, ParseSuite(line, colon, depth));
        }

        private Statement? ParseClass(LogicalLine line, int offset, int depth)
        {
            int colon = FindHeaderColon(line.Tokens);
            if (colon < 0 || offset + 1 >= line.Tokens.Count ||
                line.Tokens[offset + 1].Kind != TokenKind.Identifier)
            {
                AddDiagnostic($"Line {line.Line}: unsupported class definition.");
                return null;
            }

            string name = line.Tokens[offset + 1].Text;
            return new ClassStatement(line.Line, name, ParseSuite(line, colon, depth));
        }

        private Statement ParseIf(LogicalLine line, int depth)
        {
            var branches = new List<Branch>();
            int colon = FindHeaderColon(line.Tokens);
            Expression condition = ParseExpression(line.Tokens.Skip(1).Take(Math.Max(0, colon - 1)).ToArray());
            branches.Add(new Branch(condition, ParseSuite(line, colon, depth)));
            IReadOnlyList<Statement>? elseBody = null;

            while (_index < _lines.Count && _lines[_index].Indent == line.Indent)
            {
                LogicalLine next = _lines[_index];
                string keyword = next.Tokens.FirstOrDefault().Text ?? string.Empty;
                if (keyword == "elif")
                {
                    _index++;
                    int elifColon = FindHeaderColon(next.Tokens);
                    Expression elifCondition = ParseExpression(next.Tokens.Skip(1).Take(Math.Max(0, elifColon - 1)).ToArray());
                    branches.Add(new Branch(elifCondition, ParseSuite(next, elifColon, depth)));
                    continue;
                }
                if (keyword == "else")
                {
                    _index++;
                    elseBody = ParseSuite(next, FindHeaderColon(next.Tokens), depth);
                }
                break;
            }

            return new IfStatement(line.Line, branches, elseBody);
        }

        private Statement ParseLoop(LogicalLine line, string kind, int depth)
        {
            int colon = FindHeaderColon(line.Tokens);
            if (kind == "while")
            {
                Expression condition = ParseExpression(line.Tokens.Skip(1).Take(Math.Max(0, colon - 1)).ToArray());
                IReadOnlyList<Statement> body = ParseSuite(line, colon, depth);
                return new LoopStatement(line.Line, null, condition, null, body, ParseOptionalElse(line, depth));
            }

            int inIndex = FindTopLevelKeyword(line.Tokens, "in", 1, colon);
            if (inIndex < 0)
            {
                AddDiagnostic($"Line {line.Line}: for statement has no iterable expression.");
                return new LoopStatement(line.Line, null, null, null, ParseSuite(line, colon, depth), null);
            }

            string target = FormatTokens(line.Tokens.Skip(1).Take(inIndex - 1).ToArray());
            Expression iterable = ParseExpression(line.Tokens.Skip(inIndex + 1).Take(Math.Max(0, colon - inIndex - 1)).ToArray());
            IReadOnlyList<Statement> forBody = ParseSuite(line, colon, depth);
            return new LoopStatement(line.Line, target, null, iterable, forBody, ParseOptionalElse(line, depth));
        }

        private IReadOnlyList<Statement>? ParseOptionalElse(LogicalLine line, int depth)
        {
            if (_index < _lines.Count && _lines[_index].Indent == line.Indent &&
                _lines[_index].Tokens.FirstOrDefault().Text == "else")
            {
                LogicalLine elseLine = _lines[_index++];
                return ParseSuite(elseLine, FindHeaderColon(elseLine.Tokens), depth);
            }
            return null;
        }

        private Statement ParseTry(LogicalLine line, int depth)
        {
            var blocks = new List<IReadOnlyList<Statement>>
            {
                ParseSuite(line, FindHeaderColon(line.Tokens), depth)
            };
            while (_index < _lines.Count && _lines[_index].Indent == line.Indent)
            {
                string keyword = _lines[_index].Tokens.FirstOrDefault().Text ?? string.Empty;
                if (keyword is not ("except" or "else" or "finally"))
                    break;
                LogicalLine clause = _lines[_index++];
                blocks.Add(ParseSuite(clause, FindHeaderColon(clause.Tokens), depth));
            }
            return new MultiBlockStatement(line.Line, blocks);
        }

        private IReadOnlyList<Statement> ParseSuite(LogicalLine header, int colon, int depth)
        {
            if (colon < 0)
            {
                AddDiagnostic($"Line {header.Line}: compound statement has no suite colon.");
                return [];
            }

            if (colon + 1 < header.Tokens.Count)
            {
                Statement? simple = ParseSimpleStatements(header.Tokens.Skip(colon + 1).ToArray(), header.Line);
                return simple is null ? [] : [simple];
            }

            if (_index >= _lines.Count || _lines[_index].Indent <= header.Indent)
            {
                AddDiagnostic($"Line {header.Line}: expected an indented suite.");
                return [];
            }

            return ParseBlock(_lines[_index].Indent, depth + 1);
        }

        private Statement? ParseSimpleStatements(IReadOnlyList<Token> tokens, int line)
        {
            var statements = new List<Statement>();
            foreach (IReadOnlyList<Token> part in SplitTopLevel(tokens, ";"))
            {
                if (part.Count == 0)
                    continue;
                Statement? statement = ParseSimpleStatement(part, line);
                if (statement is not null)
                    statements.Add(statement);
            }

            return statements.Count switch
            {
                0 => null,
                1 => statements[0],
                _ => new MultiBlockStatement(line, statements.Select(item => (IReadOnlyList<Statement>)[item]).ToArray())
            };
        }

        private Statement? ParseSimpleStatement(IReadOnlyList<Token> tokens, int line)
        {
            if (tokens.Count == 0)
                return null;

            string first = tokens[0].Text;
            if (first is "import" or "from")
                return ParseImport(tokens, line);

            if (first is "pass" or "break" or "continue" or "global" or "nonlocal" or "del")
                return null;
            if (first == "return" || first == "yield")
            {
                Expression? value = tokens.Count > 1 ? ParseExpression(tokens.Skip(1).ToArray()) : null;
                return new ReturnStatement(line, value);
            }
            if (first == "raise")
            {
                Expression? value = tokens.Count > 1 ? ParseExpression(tokens.Skip(1).ToArray()) : null;
                return value is null ? null : new ExpressionStatement(line, value);
            }

            int assignment = FindAssignment(tokens);
            if (assignment >= 0)
            {
                string op = tokens[assignment].Text;
                IReadOnlyList<string> targets = SplitTopLevel(tokens.Take(assignment).ToArray(), ",")
                    .Select(ParseTarget)
                    .Where(target => !string.IsNullOrWhiteSpace(target))
                    .ToArray();
                Expression value = ParseExpression(tokens.Skip(assignment + 1).ToArray());
                if (op == "=" && FindAssignment(tokens.Skip(assignment + 1).ToArray()) >= 0)
                    AddDiagnostic($"Line {line}: chained assignment is conservatively treated as a single target.");
                if (targets.Count == 0)
                    AddDiagnostic($"Line {line}: assignment target could not be represented.");
                return new AssignmentStatement(line, targets, value, op != "=");
            }

            return new ExpressionStatement(line, ParseExpression(tokens));
        }

        private static Statement? ParseImport(IReadOnlyList<Token> tokens, int line)
        {
            var imports = new List<ImportBinding>();
            if (tokens[0].Text == "import")
            {
                foreach (IReadOnlyList<Token> part in SplitTopLevel(tokens.Skip(1).ToArray(), ","))
                {
                    if (part.Count == 0) continue;
                    int asIndex = part.ToList().FindIndex(token => token.Text == "as");
                    string qualified = FormatTokens(asIndex >= 0 ? part.Take(asIndex).ToArray() : part.ToArray());
                    string local = asIndex >= 0 && asIndex + 1 < part.Count
                        ? part[asIndex + 1].Text
                        : qualified.Split('.')[0];
                    if (IsIdentifier(local) && IsDottedName(qualified))
                        imports.Add(new ImportBinding(local, qualified));
                }
            }
            else
            {
                int importIndex = FindTopLevelKeyword(tokens, "import", 1, tokens.Count);
                if (importIndex < 0)
                    return null;
                string module = FormatTokens(tokens.Skip(1).Take(importIndex - 1).ToArray());
                IReadOnlyList<Token> names = TrimOuterParentheses(tokens.Skip(importIndex + 1).ToArray());
                if (!IsDottedName(module))
                    return null;

                foreach (IReadOnlyList<Token> part in SplitTopLevel(names, ","))
                {
                    if (part.Count == 0 || part[0].Text == "*") continue;
                    int asIndex = part.ToList().FindIndex(token => token.Text == "as");
                    string importedName = FormatTokens(asIndex >= 0 ? part.Take(asIndex).ToArray() : part.ToArray());
                    string local = asIndex >= 0 && asIndex + 1 < part.Count
                        ? part[asIndex + 1].Text
                        : importedName.Split('.').LastOrDefault() ?? string.Empty;
                    if (IsIdentifier(local) && IsDottedName(importedName))
                    {
                        string qualified = module == "flask" && importedName == "request"
                            ? "request"
                            : module + "." + importedName;
                        imports.Add(new ImportBinding(local, qualified));
                    }
                }
            }

            return imports.Count == 0 ? null : new ImportStatement(line, imports);
        }

        private static bool IsIdentifier(string value) =>
            value.Length > 0 && (char.IsLetter(value[0]) || value[0] == '_') &&
            value.Skip(1).All(character => char.IsLetterOrDigit(character) || character == '_');

        private static bool IsDottedName(string value) =>
            value.Length > 0 && value.Split('.').All(IsIdentifier);

        private static string ParseTarget(IReadOnlyList<Token> tokens)
        {
            if (tokens.Count == 0)
                return string.Empty;
            if (tokens[0].Kind == TokenKind.Identifier && tokens.Count > 1 && tokens[1].Text == ":")
                return tokens[0].Text;
            return ParseExpression(tokens).Text;
        }

        private static int FindAssignment(IReadOnlyList<Token> tokens)
        {
            int depth = 0;
            for (int i = 0; i < tokens.Count; i++)
            {
                string value = tokens[i].Text;
                if (value is "(" or "[" or "{") depth++;
                else if (value is ")" or "]" or "}") depth--;
                else if (depth == 0 && value is "=" or "+=" or "-=" or "*=" or "/=" or "%=" or ":=")
                    return i;
            }
            return -1;
        }

        private static int FindHeaderColon(IReadOnlyList<Token> tokens)
        {
            int depth = 0;
            int found = -1;
            for (int i = 0; i < tokens.Count; i++)
            {
                string value = tokens[i].Text;
                if (value is "(" or "[" or "{") depth++;
                else if (value is ")" or "]" or "}") depth--;
                else if (depth == 0 && value == ":") found = i;
            }
            return found;
        }

        private static int FindTopLevelKeyword(IReadOnlyList<Token> tokens, string keyword, int start, int end)
        {
            int depth = 0;
            for (int i = start; i < end && i < tokens.Count; i++)
            {
                string value = tokens[i].Text;
                if (value is "(" or "[" or "{") depth++;
                else if (value is ")" or "]" or "}") depth--;
                else if (depth == 0 && value == keyword) return i;
            }
            return -1;
        }

        private static int FindToken(IReadOnlyList<Token> tokens, string value, int start, int end)
        {
            for (int i = start; i < end && i < tokens.Count; i++)
                if (tokens[i].Text == value) return i;
            return -1;
        }

        private static int FindMatching(IReadOnlyList<Token> tokens, int start, string open, string close)
        {
            int depth = 0;
            for (int i = start; i < tokens.Count; i++)
            {
                if (tokens[i].Text == open) depth++;
                else if (tokens[i].Text == close && --depth == 0) return i;
            }
            return -1;
        }

        private static IReadOnlyList<IReadOnlyList<Token>> SplitTopLevel(IReadOnlyList<Token> tokens, string delimiter)
        {
            var result = new List<IReadOnlyList<Token>>();
            int depth = 0;
            int start = 0;
            for (int i = 0; i < tokens.Count; i++)
            {
                string value = tokens[i].Text;
                if (value is "(" or "[" or "{") depth++;
                else if (value is ")" or "]" or "}") depth--;
                else if (depth == 0 && value == delimiter)
                {
                    result.Add(tokens.Skip(start).Take(i - start).ToArray());
                    start = i + 1;
                }
            }
            result.Add(tokens.Skip(start).ToArray());
            return result;
        }

        private static Expression ParseExpression(IReadOnlyList<Token> original)
        {
            IReadOnlyList<Token> tokens = TrimOuterParentheses(original);
            if (tokens.Count == 0)
                return new LiteralExpression(original.FirstOrDefault().Line, string.Empty);

            int line = tokens[0].Line;
            string text = FormatTokens(tokens);
            if (tokens.Count == 1)
            {
                Token token = tokens[0];
                if (token.Kind == TokenKind.Identifier)
                    return token.Text is "True" or "False" or "None"
                        ? new LiteralExpression(line, text)
                        : new NameExpression(line, text, token.Text);
                if (token.Kind is TokenKind.String or TokenKind.Number)
                    return new LiteralExpression(line, text, token.Kind == TokenKind.String &&
                        (token.Text.StartsWith("f", StringComparison.OrdinalIgnoreCase) ||
                         token.Text.StartsWith("fr", StringComparison.OrdinalIgnoreCase) ||
                         token.Text.StartsWith("rf", StringComparison.OrdinalIgnoreCase)));
            }

            int binary = FindBinaryOperator(tokens);
            if (binary > 0 && binary < tokens.Count - 1)
            {
                int operatorLength = (tokens[binary].Text is "is" or "not") &&
                    binary + 1 < tokens.Count && (tokens[binary + 1].Text is "not" or "in") ? 2 : 1;
                Expression left = ParseExpression(tokens.Take(binary).ToArray());
                Expression right = ParseExpression(tokens.Skip(binary + operatorLength).ToArray());
                return new BinaryExpression(line, text, left, right);
            }

            if (tokens[0].Text is "not" or "+" or "-" or "~")
                return new UnaryExpression(line, text, ParseExpression(tokens.Skip(1).ToArray()));

            if (TryParseCall(tokens, out Expression? callTarget, out IReadOnlyList<CallArgument>? arguments))
                return new CallExpression(line, text, callTarget!, arguments!);

            if (TryParseSubscript(tokens, out Expression? receiver, out Expression? index))
                return new SubscriptExpression(line, text, receiver!, index!);

            if (TryParseAttribute(tokens, out Expression? attributeReceiver, out string? attributeName))
                return new AttributeExpression(line, text, attributeReceiver!, attributeName!);

            if ((tokens[0].Text == "[" && tokens[^1].Text == "]") ||
                (tokens[0].Text == "(" && tokens[^1].Text == ")") ||
                (tokens[0].Text == "{" && tokens[^1].Text == "}"))
            {
                IReadOnlyList<Token> inner = tokens.Skip(1).Take(tokens.Count - 2).ToArray();
                var children = new List<Expression>();
                foreach (IReadOnlyList<Token> part in SplitTopLevel(inner, ","))
                {
                    if (part.Count == 0) continue;
                    if (tokens[0].Text == "{" )
                    {
                        int colon = FindHeaderColon(part);
                        children.Add(ParseExpression(colon >= 0 ? part.Skip(colon + 1).ToArray() : part));
                    }
                    else
                    {
                        children.Add(ParseExpression(part));
                    }
                }
                return new CollectionExpression(line, text, children);
            }

            var fallbackChildren = SplitTopLevel(tokens, ",")
                .Where(part => part.Count > 0 && part.Count < tokens.Count)
                .Select(ParseExpression)
                .ToArray();
            return new UnknownExpression(line, text, fallbackChildren);
        }

        public static Expression ParseExpressionFragment(string expression, int sourceLine)
        {
            var parser = new Parser(expression, CancellationToken.None);
            parser.Tokenize();
            Token[] tokens = parser._lines.SelectMany(item => item.Tokens)
                .Select(token => token with { Line = sourceLine })
                .ToArray();
            return ParseExpression(tokens);
        }

        private static IReadOnlyList<Token> TrimOuterParentheses(IReadOnlyList<Token> tokens)
        {
            while (tokens.Count >= 2 && tokens[0].Text == "(" &&
                   FindMatching(tokens, 0, "(", ")") == tokens.Count - 1)
                tokens = tokens.Skip(1).Take(tokens.Count - 2).ToArray();
            return tokens;
        }

        private static int FindBinaryOperator(IReadOnlyList<Token> tokens)
        {
            int selected = -1;
            int selectedPrecedence = int.MaxValue;
            int depth = 0;
            for (int i = 0; i < tokens.Count; i++)
            {
                string value = tokens[i].Text;
                if (value is "(" or "[" or "{") { depth++; continue; }
                if (value is ")" or "]" or "}") { depth--; continue; }
                if (depth != 0) continue;
                int precedence = GetPrecedence(value);
                if (precedence == 0 || i == 0 || i == tokens.Count - 1)
                    continue;
                if ((value is "+" or "-" or "*" or "/" or "//" or "%") &&
                    tokens[i - 1].Text is "(" or "[" or "{" or "," or ":" or "=" or "+=" or "-=" or "*=" or "/=" or "%" or "and" or "or" or "not")
                    continue;
                if (value == "not" && i + 1 < tokens.Count && tokens[i + 1].Text == "in")
                    continue;
                if (precedence <= selectedPrecedence)
                {
                    selected = i;
                    selectedPrecedence = precedence;
                }
            }
            return selected;
        }

        private static int GetPrecedence(string value) => value switch
        {
            "or" => 1,
            "and" => 2,
            "==" or "!=" or "<" or "<=" or ">" or ">=" or "in" or "is" or "not" => 3,
            "|" => 4,
            "^" => 5,
            "&" => 6,
            "<<" or ">>" => 7,
            "+" or "-" => 8,
            "*" or "/" or "//" or "%" or "@" => 9,
            "**" => 10,
            _ => 0
        };

        private static bool TryParseCall(
            IReadOnlyList<Token> tokens,
            out Expression? target,
            out IReadOnlyList<CallArgument>? arguments)
        {
            target = null;
            arguments = null;
            int depth = 0;
            for (int i = 0; i < tokens.Count; i++)
            {
                if (tokens[i].Text == "(" && depth == 0)
                {
                    int close = FindMatching(tokens, i, "(", ")");
                    if (close != tokens.Count - 1 || i == 0)
                        continue;

                    target = ParseExpression(tokens.Take(i).ToArray());
                    var parsedArguments = new List<CallArgument>();
                    foreach (IReadOnlyList<Token> part in SplitTopLevel(tokens.Skip(i + 1).Take(close - i - 1).ToArray(), ","))
                    {
                        if (part.Count == 0) continue;
                        int equals = FindAssignment(part);
                        if (equals > 0 && part[0].Kind == TokenKind.Identifier)
                            parsedArguments.Add(new CallArgument(ParseExpression(part.Skip(equals + 1).ToArray()), part[0].Text));
                        else if (part[0].Text is "*" or "**")
                            parsedArguments.Add(new CallArgument(ParseExpression(part.Skip(1).ToArray()), null));
                        else
                            parsedArguments.Add(new CallArgument(ParseExpression(part), null));
                    }
                    arguments = parsedArguments;
                    return true;
                }
                if (tokens[i].Text is "[" or "{") depth++;
                else if (tokens[i].Text is "]" or "}") depth--;
            }
            return false;
        }

        private static bool TryParseSubscript(
            IReadOnlyList<Token> tokens,
            out Expression? receiver,
            out Expression? index)
        {
            receiver = null;
            index = null;
            int depth = 0;
            for (int i = 0; i < tokens.Count; i++)
            {
                if (tokens[i].Text == "[" && depth == 0)
                {
                    int close = FindMatching(tokens, i, "[", "]");
                    if (close == tokens.Count - 1 && i > 0)
                    {
                        receiver = ParseExpression(tokens.Take(i).ToArray());
                        index = ParseExpression(tokens.Skip(i + 1).Take(close - i - 1).ToArray());
                        return true;
                    }
                    depth++;
                }
                else if (tokens[i].Text is "(" or "{") depth++;
                else if (tokens[i].Text is ")" or "}") depth--;
                else if (tokens[i].Text == "]" && depth > 0) depth--;
            }
            return false;
        }

        private static bool TryParseAttribute(
            IReadOnlyList<Token> tokens,
            out Expression? receiver,
            out string? name)
        {
            receiver = null;
            name = null;
            int depth = 0;
            for (int i = tokens.Count - 1; i >= 0; i--)
            {
                string value = tokens[i].Text;
                if (value is ")" or "]" or "}") depth++;
                else if (value is "(" or "[" or "{") depth--;
                else if (depth == 0 && value == "." && i > 0 && i + 1 < tokens.Count &&
                         tokens[i + 1].Kind == TokenKind.Identifier)
                {
                    receiver = ParseExpression(tokens.Take(i).ToArray());
                    name = tokens[i + 1].Text;
                    return true;
                }
            }
            return false;
        }

        private static string FormatTokens(IReadOnlyList<Token> tokens)
        {
            var builder = new StringBuilder();
            Token? previous = null;
            foreach (Token token in tokens)
            {
                bool needsSpace = previous is Token prior &&
                    (prior.Kind is TokenKind.Identifier or TokenKind.Number) &&
                    (token.Kind is TokenKind.Identifier or TokenKind.Number);
                if (needsSpace) builder.Append(' ');
                builder.Append(token.Text);
                previous = token;
            }
            return builder.ToString();
        }

        private static bool IsIdentifierStart(char value) => char.IsLetter(value) || value == '_';
        private static bool IsIdentifierPart(char value) => char.IsLetterOrDigit(value) || value == '_';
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
            CollectModuleImports(statements);
            CollectFunctions(statements);
            AnalyzeBlock(statements, new Dictionary<string, PythonTaint>(StringComparer.Ordinal), 0);

            foreach (List<FunctionStatement> candidates in _functions.Values)
            {
                if (candidates.Count != 1)
                    continue;
                AnalyzeFunction(candidates[0], [], null, 0);
                if (_findings.Count >= MaximumFindings)
                    break;
            }
            return _findings;
        }

        private void CollectModuleImports(IReadOnlyList<Statement> statements)
        {
            foreach (ImportStatement importStatement in statements.OfType<ImportStatement>())
            {
                foreach (ImportBinding binding in importStatement.Imports)
                    _imports[binding.LocalName] = binding.QualifiedName;
            }
        }

        private void CollectFunctions(IReadOnlyList<Statement> statements)
        {
            foreach (Statement statement in statements)
            {
                switch (statement)
                {
                    case FunctionStatement function:
                        if (!_functions.TryGetValue(function.Name, out List<FunctionStatement>? candidates))
                            _functions[function.Name] = candidates = [];
                        candidates.Add(function);
                        CollectFunctions(function.Body);
                        break;
                    case ClassStatement type:
                        CollectFunctions(type.Body);
                        break;
                    case IfStatement conditional:
                        foreach (Branch branch in conditional.Branches) CollectFunctions(branch.Body);
                        if (conditional.ElseBody is not null) CollectFunctions(conditional.ElseBody);
                        break;
                    case LoopStatement loop:
                        CollectFunctions(loop.Body);
                        if (loop.ElseBody is not null) CollectFunctions(loop.ElseBody);
                        break;
                    case MultiBlockStatement multi:
                        foreach (IReadOnlyList<Statement> block in multi.Blocks) CollectFunctions(block);
                        break;
                }
            }
        }

        private PythonTaint? AnalyzeBlock(
            IReadOnlyList<Statement> statements,
            Dictionary<string, PythonTaint> state,
            int depth)
        {
            PythonTaint? returned = null;
            foreach (Statement statement in statements)
            {
                if ((++_operations & 255) == 0)
                    _cancellationToken.ThrowIfCancellationRequested();
                if (_operations > 500_000)
                {
                    _limitReached = true;
                    if (_diagnostics.Count < MaximumDiagnostics)
                        _diagnostics.Add("Python analysis operation budget reached.");
                    break;
                }

                switch (statement)
                {
                    case AssignmentStatement assignment:
                    {
                        PythonTaint? value = Evaluate(assignment.Value, state, depth);
                        if (assignment.IsCompound && assignment.Targets.Count == 1 &&
                            state.TryGetValue(assignment.Targets[0], out PythonTaint? previous))
                            value ??= previous;
                        foreach (string target in assignment.Targets)
                        {
                            if (value is null)
                                state.Remove(target);
                            else
                                state[target] = value with
                                {
                                    Path = AppendPath(value.Path, $"{target} (line {assignment.Line})")
                                };
                        }
                        break;
                    }
                    case ExpressionStatement expression:
                        _ = Evaluate(expression.Value, state, depth);
                        break;
                    case ReturnStatement returnStatement:
                    {
                        PythonTaint? value = returnStatement.Value is null ? null : Evaluate(returnStatement.Value, state, depth);
                        returned = MergeTaint(returned, value, $"return at line {returnStatement.Line}");
                        return returned;
                    }
                    case IfStatement conditional:
                    {
                        var branchStates = new List<Dictionary<string, PythonTaint>>();
                        var branchReturns = new List<PythonTaint?>();
                        foreach (Branch branch in conditional.Branches)
                        {
                            _ = Evaluate(branch.Condition, state, depth);
                            var branchState = CloneState(state);
                            branchReturns.Add(AnalyzeBlock(branch.Body, branchState, depth));
                            branchStates.Add(branchState);
                        }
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
                        foreach (PythonTaint? item in branchReturns)
                            returned = MergeTaint(returned, item, $"branch return at line {statement.Line}");
                        break;
                    }
                    case LoopStatement loop:
                    {
                        PythonTaint? iterableTaint = loop.Iterable is null
                            ? loop.Condition is null ? null : Evaluate(loop.Condition, state, depth)
                            : Evaluate(loop.Iterable, state, depth);
                        var loopState = CloneState(state);
                        if (!string.IsNullOrWhiteSpace(loop.Target) && iterableTaint is not null)
                            loopState[loop.Target] = iterableTaint with
                            {
                                Path = AppendPath(iterableTaint.Path, $"{loop.Target} (loop target line {loop.Line})")
                            };
                        PythonTaint? bodyReturn = AnalyzeBlock(loop.Body, loopState, depth);
                        var states = new List<Dictionary<string, PythonTaint>> { CloneState(state), loopState };
                        if (loop.ElseBody is not null)
                        {
                            var elseState = CloneState(loopState);
                            bodyReturn = MergeTaint(bodyReturn, AnalyzeBlock(loop.ElseBody, elseState, depth),
                                $"loop else at line {loop.Line}");
                            states.Add(elseState);
                        }
                        MergeStates(state, states, loop.Line);
                        returned = MergeTaint(returned, bodyReturn, $"loop return at line {loop.Line}");
                        break;
                    }
                    case MultiBlockStatement multi:
                    {
                        var states = new List<Dictionary<string, PythonTaint>> { CloneState(state) };
                        foreach (IReadOnlyList<Statement> block in multi.Blocks)
                        {
                            var blockState = CloneState(state);
                            returned = MergeTaint(returned, AnalyzeBlock(block, blockState, depth),
                                $"exception/with branch at line {multi.Line}");
                            states.Add(blockState);
                        }
                        MergeStates(state, states, multi.Line);
                        break;
                    }
                    case FunctionStatement or ClassStatement:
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

        private PythonTaint? Evaluate(Expression expression, Dictionary<string, PythonTaint> state, int depth)
        {
            if (expression is NameExpression name)
                return state.TryGetValue(name.Name, out PythonTaint? named) ? named : null;

            if (expression is LiteralExpression { IsInterpolated: true } interpolated)
            {
                foreach (string fragment in ExtractInterpolatedExpressions(interpolated.Text))
                {
                    Expression embedded = Parser.ParseExpressionFragment(fragment, interpolated.Line);
                    PythonTaint? taint = Evaluate(embedded, state, depth);
                    if (taint is not null)
                        return taint with { Path = AppendPath(taint.Path, $"f-string at line {interpolated.Line}") };
                }
                return null;
            }

            if (expression is AttributeExpression attribute)
            {
                string qualified = GetQualifiedName(attribute);
                if (IsSourceAttribute(qualified))
                    return NewSource(attribute.Text, attribute.Line);
                if (state.TryGetValue(qualified, out PythonTaint? member))
                    return member;
                return Evaluate(attribute.Receiver, state, depth);
            }

            if (expression is SubscriptExpression subscript)
            {
                string qualifiedSubscript = GetQualifiedName(subscript);
                if (IsSourceSubscript(qualifiedSubscript))
                    return NewSource(subscript.Text, subscript.Line);
                if (state.TryGetValue(subscript.Text, out PythonTaint? indexed))
                    return indexed;
                return Evaluate(subscript.Receiver, state, depth);
            }

            if (expression is CallExpression call)
            {
                var argumentTaints = new List<(CallArgument Argument, PythonTaint? Taint)>();
                foreach (CallArgument argument in call.Arguments)
                    argumentTaints.Add((argument, Evaluate(argument.Value, state, depth)));

                string target = GetQualifiedName(call.Target);
                if (IsSourceCall(target))
                    return NewSource(call.Text, call.Line);

                if (call.Target is AttributeExpression transform &&
                    IsTaintPreservingTransform(transform.Name))
                {
                    PythonTaint? receiverTaint = Evaluate(transform.Receiver, state, depth);
                    if (receiverTaint is not null)
                        return receiverTaint with
                        {
                            Path = AppendPath(receiverTaint.Path, $"{call.Text} (line {call.Line})")
                        };
                }

                if (IsProcessSink(target))
                {
                    AddStaticFinding("UMV-SRC-001", "Medium", "Potential command execution",
                        call, "The Python AST contains a process-launch or command-execution API call. Review whether untrusted values reach its arguments.",
                        "Avoid shell command construction. Prefer fixed executable paths, argument arrays and strict allow-lists.");
                    PythonTaint? taint = argumentTaints.Select(item => item.Taint).FirstOrDefault(item => item is not null);
                    if (taint is not null)
                        AddFlowFinding("UMV-SRC-009", call, target, taint,
                            "Untrusted input reaches a Python process or command-execution sink",
                            "Validate and constrain untrusted input. Avoid shell execution; use fixed executable paths and argument arrays.");
                }
                else if (IsDynamicEvaluation(target))
                {
                    AddStaticFinding("UMV-SRC-002", "Medium", "Dynamic code evaluation",
                        call, "The Python AST contains a dynamic evaluation primitive. Risk depends on the origin of the evaluated content.",
                        "Do not evaluate untrusted strings. Replace dynamic evaluation with a constrained parser or explicit dispatch.");
                    PythonTaint? taint = argumentTaints.Select(item => item.Taint).FirstOrDefault(item => item is not null);
                    if (taint is not null)
                        AddFlowFinding("UMV-SRC-009", call, target, taint,
                            "Untrusted input reaches a Python dynamic-code execution sink",
                            "Do not evaluate untrusted strings; use a constrained parser or explicit dispatch.");
                }

                if (IsSqlSink(target))
                {
                    PythonTaint? taint = argumentTaints.Select(item => item.Taint).FirstOrDefault(item => item is not null);
                    if (taint is not null)
                        AddFlowFinding("UMV-SRC-010", call, target, taint,
                            "Untrusted input reaches a Python SQL execution sink",
                            "Use parameterized queries and bind untrusted values as parameters. Do not concatenate request data into SQL text.");
                }

                if (call.Target is NameExpression functionName &&
                    _functions.TryGetValue(functionName.Name, out List<FunctionStatement>? functions) &&
                    functions.Count == 1)
                {
                    PythonTaint? returned = AnalyzeFunction(functions[0], argumentTaints, call, depth + 1);
                    if (returned is not null)
                        return returned;
                }

                return argumentTaints.Select(item => item.Taint).FirstOrDefault(item => item is not null);
            }

            if (expression is BinaryExpression binary)
            {
                PythonTaint? left = Evaluate(binary.Left, state, depth);
                PythonTaint? right = Evaluate(binary.Right, state, depth);
                return left ?? right;
            }
            if (expression is UnaryExpression unary)
                return Evaluate(unary.Operand, state, depth);
            if (expression is CollectionExpression collection)
            {
                foreach (Expression child in collection.Items)
                {
                    PythonTaint? item = Evaluate(child, state, depth);
                    if (item is not null) return item;
                }
            }
            if (expression is UnknownExpression unknown)
            {
                foreach (Expression child in unknown.Children)
                {
                    PythonTaint? item = Evaluate(child, state, depth);
                    if (item is not null) return item;
                }
            }
            return state.TryGetValue(expression.Text, out PythonTaint? exact) ? exact : null;
        }

        private PythonTaint? AnalyzeFunction(
            FunctionStatement function,
            IReadOnlyList<(CallArgument Argument, PythonTaint? Taint)> evaluatedArguments,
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
                var state = new Dictionary<string, PythonTaint>(StringComparer.Ordinal);
                for (int index = 0; index < function.Parameters.Count; index++)
                {
                    string parameter = function.Parameters[index];
                    PythonTaint? taint = index < evaluatedArguments.Count &&
                        evaluatedArguments[index].Argument.Name is null
                            ? evaluatedArguments[index].Taint
                            : null;
                    if (taint is null)
                    {
                        foreach (var item in evaluatedArguments)
                        {
                            if (string.Equals(item.Argument.Name, parameter, StringComparison.Ordinal))
                            {
                                taint = item.Taint;
                                break;
                            }
                        }
                    }
                    if (taint is not null)
                    {
                        string edge = callSite is null
                            ? $"{function.Name}({parameter})"
                            : $"{callSite.Text} -> {function.Name}({parameter}) at line {callSite.Line}";
                        state[parameter] = taint with { Path = AppendPath(taint.Path, edge) };
                    }
                }
                return AnalyzeBlock(function.Body, state, depth);
            }
            finally
            {
                _activeFunctions.Remove(function.Name);
            }
        }

        private static IEnumerable<string> ExtractInterpolatedExpressions(string literal)
        {
            int quoteIndex = literal.IndexOfAny(['\'', '"']);
            if (quoteIndex < 0) yield break;
            char quote = literal[quoteIndex];
            bool triple = quoteIndex + 2 < literal.Length &&
                literal[quoteIndex + 1] == quote && literal[quoteIndex + 2] == quote;
            int start = quoteIndex + (triple ? 3 : 1);
            int end = literal.Length - (triple ? 3 : 1);
            for (int i = start; i < end; i++)
            {
                if (literal[i] != '{') continue;
                if (i + 1 < end && literal[i + 1] == '{')
                {
                    i++;
                    continue;
                }

                int depth = 1;
                char innerQuote = '\0';
                bool escaped = false;
                int expressionStart = i + 1;
                int cursor = expressionStart;
                for (; cursor < end; cursor++)
                {
                    char current = literal[cursor];
                    if (innerQuote != '\0')
                    {
                        if (escaped) escaped = false;
                        else if (current == '\\') escaped = true;
                        else if (current == innerQuote) innerQuote = '\0';
                        continue;
                    }
                    if (current is '\'' or '"')
                    {
                        innerQuote = current;
                        continue;
                    }
                    if (current == '{') depth++;
                    else if (current == '}' && --depth == 0) break;
                }

                if (cursor >= end) yield break;
                string expression = literal[expressionStart..cursor];
                int format = expression.IndexOfAny(['!', ':']);
                if (format >= 0) expression = expression[..format];
                expression = expression.Trim();
                if (expression.Length > 0)
                    yield return expression;
                i = cursor;
            }
        }

        private static bool IsTaintPreservingTransform(string method) =>
            method is "strip" or "lstrip" or "rstrip" or "lower" or "upper" or "casefold" or
                "capitalize" or "title" or "swapcase" or "replace" or "removeprefix" or
                "removesuffix" or "encode" or "decode" or "format" or "format_map";

        private static bool IsSourceCall(string target) =>
            target is "input" or "builtins.input" or "getpass.getpass" or "os.getenv" or
                "os.environ.get" or "sys.stdin.readline" or "request.get_json" or "request.get_data" or
                "request.args.get" or "request.form.get" or "request.values.get" or
                "request.query_params.get" or "request.path_params.get" or "request.headers.get" or
                "request.cookies.get";

        private static bool IsSourceAttribute(string target) =>
            target is "request.args" or "request.form" or "request.values" or "request.query_params" or
                "request.path_params" or "request.headers" or "request.cookies" or "request.data" or
                "request.json" or "sys.argv" or "os.environ";

        private static bool IsSourceSubscript(string qualified) =>
            qualified is "request.args[]" or "request.form[]" or "request.query_params[]" or
                "request.path_params[]" or "os.environ[]" or "sys.argv[]";

        private static bool IsProcessSink(string target) =>
            target is "subprocess.run" or "subprocess.Popen" or "subprocess.call" or
                "subprocess.check_call" or "subprocess.check_output" or "os.system" or "os.popen" or
                "os.execv" or "os.execve" or "os.execvp" or "os.execvpe" or "os.execl" or
                "os.execle" or "os.execlp" or "os.execlpe" or "os.spawnv" or "os.spawnve" or
                "os.spawnvp" or "os.spawnvpe" or "os.spawnl" or "os.spawnle" or "os.spawnlp" or
                "os.spawnlpe" or "asyncio.create_subprocess_shell" or "asyncio.create_subprocess_exec";

        private static bool IsDynamicEvaluation(string target) =>
            target is "eval" or "exec" or "execfile" or "builtins.eval" or "builtins.exec" or "compile";

        private static bool IsSqlSink(string target)
        {
            if (target is "execute_query" or "execute_update" or "executemany")
                return true;
            if (!target.EndsWith(".execute", StringComparison.Ordinal) &&
                !target.EndsWith(".executemany", StringComparison.Ordinal) &&
                !target.EndsWith(".executescript", StringComparison.Ordinal))
                return false;
            int separator = target.LastIndexOf('.');
            string receiver = separator > 0 ? target[..separator] : string.Empty;
            return receiver is "cursor" or "conn" or "connection" or "db" or "session" or "engine";
        }

        private void AddStaticFinding(
            string ruleId, string severity, string title, CallExpression call,
            string description, string recommendation)
        {
            if (_findings.Count >= MaximumFindings || !_findingKeys.Add((ruleId, call.Line)))
                return;
            _findings.Add(new SourceFinding(ruleId, severity, title, call.Line,
                TrimEvidence(call.Text), description, recommendation, "Medium"));
        }

        private void AddFlowFinding(
            string ruleId, CallExpression call, string target, PythonTaint taint,
            string title, string recommendation)
        {
            if (_findings.Count >= MaximumFindings || !_findingKeys.Add((ruleId, call.Line)))
                return;
            string description =
                $"Python AST data-flow: {taint.Path} -> {TrimEvidence(call.Text)} (resolved as {target}) at line {call.Line}. " +
                $"Tracked source: {taint.Origin} at line {taint.SourceLine}.";
            _findings.Add(new SourceFinding(ruleId, "High", title, call.Line,
                TrimEvidence(call.Text), description, recommendation, "Medium"));
        }

        private void MergeStates(
            Dictionary<string, PythonTaint> destination,
            IReadOnlyList<Dictionary<string, PythonTaint>> branches,
            int line)
        {
            var keys = new HashSet<string>(branches.SelectMany(branch => branch.Keys), StringComparer.Ordinal);
            destination.Clear();
            foreach (string key in keys)
            {
                PythonTaint? merged = null;
                foreach (Dictionary<string, PythonTaint> branch in branches)
                {
                    if (branch.TryGetValue(key, out PythonTaint? taint))
                        merged = MergeTaint(merged, taint, $"branch merge at line {line}");
                }
                if (merged is not null)
                    destination[key] = merged;
            }
        }

        private static PythonTaint? MergeTaint(PythonTaint? left, PythonTaint? right, string edge)
        {
            if (left is null)
                return right is null ? null : right with { Path = AppendPath(right.Path, edge) };
            if (right is null)
                return left;
            if (string.Equals(left.Path, right.Path, StringComparison.Ordinal))
                return left;
            return left with { Path = AppendPath(left.Path, edge) };
        }

        private static Dictionary<string, PythonTaint> CloneState(Dictionary<string, PythonTaint> state) =>
            new(state, StringComparer.Ordinal);

        private static PythonTaint NewSource(string origin, int line) =>
            new(origin, line, $"{origin} (line {line})");

        private string GetQualifiedName(Expression expression)
        {
            string raw = expression switch
            {
                NameExpression name => name.Name,
                AttributeExpression attribute => $"{GetQualifiedName(attribute.Receiver)}.{attribute.Name}",
                SubscriptExpression subscript => $"{GetQualifiedName(subscript.Receiver)}[]",
                _ => expression.Text
            };
            int separator = raw.IndexOf('.');
            string root = separator >= 0 ? raw[..separator] : raw;
            return _imports.TryGetValue(root, out string? imported)
                ? imported + raw[root.Length..]
                : raw;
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
    }
}

internal sealed record PythonSourceAnalysisResult(
    IReadOnlyList<SourceFinding> Findings,
    string Note,
    bool LimitReached);
