using System.Text;
using System.Text.RegularExpressions;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Bounded, conservative source-to-sink data-flow checks for common source languages.
/// This is a local assignment/alias analysis, not a complete AST or interprocedural taint engine.
/// </summary>
internal static class SourceFlowAnalyzer
{
    private const int MaximumFindings = 200;
    private const int MaximumLineLength = 32 * 1024;
    private const int MaximumPathLength = 900;

    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(100);

    private static readonly Regex SourcePattern = CreateRegex(
        @"\b(?:request|req)\s*\.\s*(?:args|query|form|values|body|params|headers)\b" +
        @"|\brequest\s*\.\s*getParameter\s*\(" +
        @"|\bRequest\s*\.\s*(?:Query|Form|Headers)\b" +
        @"|\bHttpContext\s*\.\s*Current\s*\.\s*Request\b" +
        @"|\bConsole\s*\.\s*ReadLine\s*\(" +
        @"|\b(?:input|readline)\s*\(" +
        @"|\bRead-Host\b|\$args\b" +
        @"|\b[A-Za-z_]\w*\s*\.\s*(?:FormValue|PostForm)\b" +
        @"|\bsys\s*\.\s*argv\b|\bprocess\s*\.\s*argv\b|\bos\s*\.\s*Args\b" +
        @"|\$_(?:GET|POST|REQUEST|COOKIE)\b");

    private static readonly Regex ProcessSinkPattern = CreateRegex(
        @"(?<sink>\bProcess\s*\.\s*Start" +
        @"|\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec" +
        @"|\bsubprocess\s*\.\s*(?:run|Popen|call|check_output)" +
        @"|\bos\s*\.\s*system" +
        @"|\bchild_process\s*\.\s*(?:exec|execSync)" +
        @"|\bexec\s*\.\s*Command" +
        @"|\b(?:eval|exec|system))\s*\(" +
        @"|(?<sink>\b(?:Invoke-Expression|iex|Start-Process)\b)(?=\s|$)");

    private static readonly Regex SqlSinkPattern = CreateRegex(
        @"(?<sink>\b(?:ExecuteNonQuery|ExecuteReader|ExecuteScalar|executeQuery|executeUpdate)\s*\(" +
        @"|\b[A-Za-z_]\w*\s*\.\s*execute\s*\()");

    private static readonly Regex AssignmentPattern = CreateRegex(
        @"^\s*(?:(?:const|let|var|final|val|string|String|int|long|double|float|char|bool|boolean|byte|short|object|dynamic|auto)\s+)*" +
        @"(?<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?<operator>\+=|:=|=)\s*(?<rhs>.+?)\s*;?\s*$");

    private static readonly Regex IdentifierPattern = CreateRegex(@"(?<![A-Za-z0-9_])\$?[A-Za-z_]\w*");
    private static readonly Regex PythonFunctionPattern = CreateRegex(@"^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(");
    private static readonly HashSet<string> ControlKeywords = new(StringComparer.Ordinal)
    {
        "if", "for", "foreach", "while", "switch", "catch", "using", "return",
        "new", "throw", "lock", "sizeof", "typeof", "nameof", "when"
    };

    private sealed record Taint(string Origin, int SourceLine, string Path);

    public static IReadOnlyList<SourceFinding> Analyze(
        string source,
        string extension,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(extension);

        if (!SupportsFlowAnalysis(extension) || source.Length == 0)
            return Array.Empty<SourceFinding>();

        var findings = new List<SourceFinding>();
        var taintedVariables = new Dictionary<string, Taint>(StringComparer.Ordinal);
        bool inBlockComment = false;
        char activeQuote = '\0';
        bool activeTripleQuote = false;
        bool escaped = false;
        int braceDepth = 0;
        int? activeMethodDepth = null;
        bool pendingMethodBody = false;
        int? pythonMethodIndent = null;

        using var reader = new StringReader(source);
        string? originalLine;
        int lineNumber = 0;

        while ((originalLine = reader.ReadLine()) is not null)
        {
            lineNumber++;
            if ((lineNumber & 31) == 0)
                cancellationToken.ThrowIfCancellationRequested();
            if (originalLine.Length > MaximumLineLength)
                continue;

            try
            {
                string code = MaskCommentsAndStrings(
                    originalLine, ref inBlockComment, ref activeQuote, ref activeTripleQuote, ref escaped);
                string trimmed = code.Trim();

            if (extension.Equals(".py", StringComparison.OrdinalIgnoreCase))
            {
                int indentation = CountIndentation(code);
                if (PythonFunctionPattern.IsMatch(code))
                {
                    taintedVariables.Clear();
                    pythonMethodIndent = indentation;
                }
                else if (pythonMethodIndent is int methodIndent &&
                         trimmed.Length > 0 && indentation <= methodIndent)
                {
                    taintedVariables.Clear();
                    pythonMethodIndent = null;
                }
            }
            else
            {
                if (IsLikelyFunctionDeclaration(code))
                {
                    taintedVariables.Clear();
                    pendingMethodBody = true;
                }
            }

            // Track simple assignments and aliases. Reassignment to an untainted value
            // clears the variable to avoid carrying stale taint indefinitely.
            Match assignment = AssignmentPattern.Match(code);
            if (assignment.Success)
            {
                string variable = assignment.Groups["name"].Value;
                string rhs = assignment.Groups["rhs"].Value;
                bool compound = assignment.Groups["operator"].Value == "+=";

                Taint? valueTaint = null;
                if (compound && taintedVariables.TryGetValue(variable, out Taint? previous))
                    valueTaint = previous;

                valueTaint ??= FindTaint(rhs, taintedVariables, lineNumber);
                if (valueTaint is null)
                {
                    taintedVariables.Remove(variable);
                }
                else
                {
                    string path = AppendPath(valueTaint.Path, $"{variable} (line {lineNumber})");
                    taintedVariables[variable] = valueTaint with { Path = path };
                }
            }

            AddSinkFindings(code, originalLine, lineNumber, ProcessSinkPattern,
                "UMV-SRC-009", "High", "Untrusted input reaches a command or code-execution sink",
                "A value originating from a request or interactive input reaches a process-launch or dynamic-evaluation call through a tracked assignment or alias.",
                "Validate and constrain the input at the trust boundary. Avoid shell execution and dynamic evaluation; use fixed executable paths and argument arrays with strict allow-lists.",
                "Medium", taintedVariables, findings);

            AddSinkFindings(code, originalLine, lineNumber, SqlSinkPattern,
                "UMV-SRC-010", "High", "Untrusted input reaches a SQL execution sink",
                "A value originating from a request or interactive input reaches a database execution call through a tracked assignment or alias.",
                "Use parameterized queries and bind untrusted values as parameters. Do not concatenate request data into SQL text.",
                "Medium", taintedVariables, findings);

            int opens = CountCharacter(code, '{');
            int closes = CountCharacter(code, '}');
            if (pendingMethodBody && opens > 0)
            {
                activeMethodDepth = braceDepth + opens - closes;
                pendingMethodBody = false;
            }
            braceDepth = Math.Max(0, braceDepth + opens - closes);
            if (activeMethodDepth is int methodDepth && braceDepth < methodDepth)
            {
                taintedVariables.Clear();
                activeMethodDepth = null;
            }

            }
            catch (RegexMatchTimeoutException)
            {
                // A pathological line is skipped; it must not abort the complete source scan.
                continue;
            }

            if (findings.Count >= MaximumFindings)
                break;
        }

        cancellationToken.ThrowIfCancellationRequested();
        return findings;
    }

    private static void AddSinkFindings(
        string code,
        string originalLine,
        int lineNumber,
        Regex sinkPattern,
        string ruleId,
        string severity,
        string title,
        string description,
        string recommendation,
        string confidence,
        IReadOnlyDictionary<string, Taint> taintedVariables,
        List<SourceFinding> findings)
    {
        foreach (Match sink in sinkPattern.Matches(code))
        {
            if (findings.Count >= MaximumFindings)
                return;

            int afterSink = sink.Index + sink.Length;
            while (afterSink < code.Length && char.IsWhiteSpace(code[afterSink]))
                afterSink++;
            string arguments = afterSink < code.Length && code[afterSink] == '('
                ? ExtractCallArguments(code, afterSink)
                : code[afterSink..];
            Taint? taint = FindTaint(arguments, taintedVariables, lineNumber);
            if (taint is null)
                continue;

            string evidence = $"Flow: {taint.Path} -> {sink.Groups["sink"].Value.Trim()}(...) at line {lineNumber}.";
            findings.Add(new SourceFinding(
                ruleId, severity, title, lineNumber, TrimEvidence(originalLine),
                $"{description} Tracked origin: {taint.Origin} at line {taint.SourceLine}. {evidence}",
                recommendation, confidence));
        }
    }

    private static Taint? FindTaint(
        string expression,
        IReadOnlyDictionary<string, Taint> taintedVariables,
        int currentLine)
    {
        Match source = SourcePattern.Match(expression);
        if (source.Success)
        {
            string origin = source.Value.Trim();
            return new Taint(origin, currentLine, $"{origin} (line {currentLine})");
        }

        foreach (Match identifier in IdentifierPattern.Matches(expression))
        {
            if (taintedVariables.TryGetValue(identifier.Value, out Taint? taint))
                return taint;
        }

        return null;
    }

    private static string ExtractCallArguments(string code, int openingParenthesis)
    {
        if (openingParenthesis < 0 || openingParenthesis >= code.Length || code[openingParenthesis] != '(')
            return string.Empty;

        int depth = 1;
        for (int index = openingParenthesis + 1; index < code.Length; index++)
        {
            if (code[index] == '(')
                depth++;
            else if (code[index] == ')' && --depth == 0)
                return code[(openingParenthesis + 1)..index];
        }

        return code[(openingParenthesis + 1)..];
    }

    private static string MaskCommentsAndStrings(
        string line,
        ref bool inBlockComment,
        ref char activeQuote,
        ref bool activeTripleQuote,
        ref bool escaped)
    {
        var output = new StringBuilder(line.Length);
        for (int index = 0; index < line.Length; index++)
        {
            char current = line[index];
            char next = index + 1 < line.Length ? line[index + 1] : '\0';

            if (inBlockComment)
            {
                output.Append(' ');
                if (current == '*' && next == '/')
                {
                    output.Append(' ');
                    index++;
                    inBlockComment = false;
                }
                continue;
            }

            if (activeQuote != '\0')
            {
                output.Append(' ');
                if (activeTripleQuote)
                {
                    if (current == activeQuote && index + 2 < line.Length &&
                        line[index + 1] == activeQuote && line[index + 2] == activeQuote)
                    {
                        output.Append("  ");
                        index += 2;
                        activeQuote = '\0';
                        activeTripleQuote = false;
                    }
                }
                else if (escaped)
                {
                    escaped = false;
                }
                else if (current == '\\')
                {
                    escaped = true;
                }
                else if (current == activeQuote)
                {
                    activeQuote = '\0';
                }
                continue;
            }

            if (current == '/' && next == '/')
            {
                output.Append(' ', line.Length - index);
                break;
            }
            if (current == '/' && next == '*')
            {
                output.Append("  ");
                index++;
                inBlockComment = true;
                continue;
            }
            if (current == '#')
            {
                output.Append(' ', line.Length - index);
                break;
            }
            if (current == '\'' || current == '"' || current == (char)96)
            {
                bool triple = current != (char)96 && index + 2 < line.Length &&
                    line[index + 1] == current && line[index + 2] == current;
                output.Append(triple ? "   " : " ");
                if (triple)
                    index += 2;
                activeQuote = current;
                activeTripleQuote = triple;
                escaped = false;
                continue;
            }

            output.Append(current);
        }

        return output.ToString();
    }

    private static bool IsLikelyFunctionDeclaration(string code)
    {
        ReadOnlySpan<char> line = code.AsSpan().Trim();
        if (line.Length == 0 || !(line[^1] == '{' || line.EndsWith("=>", StringComparison.Ordinal)))
            return false;

        int open = line.IndexOf('(');
        int close = line.LastIndexOf(')');
        if (open <= 0 || close < open)
            return false;

        ReadOnlySpan<char> prefix = line[..open].TrimEnd();
        int nameStart = prefix.Length;
        while (nameStart > 0 &&
               (char.IsLetterOrDigit(prefix[nameStart - 1]) || prefix[nameStart - 1] is '_' or '        extension.Equals(".cs", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".java", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".kt", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".py", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".js", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".mjs", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".cjs", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".ts", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".php", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".go", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".ps1", StringComparison.OrdinalIgnoreCase);

    private static Regex CreateRegex(string pattern) =>
        new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, MatchTimeout);

    private static int CountIndentation(string value)
    {
        int count = 0;
        foreach (char character in value)
        {
            if (character == ' ')
                count++;
            else if (character == '\t')
                count += 4;
            else
                break;
        }
        return count;
    }

    private static int CountCharacter(string value, char target)
    {
        int count = 0;
        foreach (char character in value)
            if (character == target)
                count++;
        return count;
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
        string compact = Regex.Replace(value.Trim(), @"\s+", " ");
        return compact.Length <= 180 ? compact : compact[..179] + "…";
    }
}
))
        {
            nameStart--;
        }

        if (nameStart == prefix.Length)
            return false;

        ReadOnlySpan<char> name = prefix[nameStart..];
        if (ControlKeywords.Contains(name.ToString()))
            return false;

        // A declaration needs a return type/modifier or an explicit function keyword.
        ReadOnlySpan<char> beforeName = prefix[..nameStart].TrimEnd();
        return beforeName.Length > 0 ||
               prefix.StartsWith("function ", StringComparison.Ordinal);
    }

    private static bool SupportsFlowAnalysis(string extension) =>
        extension.Equals(".cs", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".java", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".kt", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".py", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".js", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".mjs", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".cjs", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".ts", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".php", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".go", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".ps1", StringComparison.OrdinalIgnoreCase);

    private static Regex CreateRegex(string pattern) =>
        new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, MatchTimeout);

    private static int CountIndentation(string value)
    {
        int count = 0;
        foreach (char character in value)
        {
            if (character == ' ')
                count++;
            else if (character == '\t')
                count += 4;
            else
                break;
        }
        return count;
    }

    private static int CountCharacter(string value, char target)
    {
        int count = 0;
        foreach (char character in value)
            if (character == target)
                count++;
        return count;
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
        string compact = Regex.Replace(value.Trim(), @"\s+", " ");
        return compact.Length <= 180 ? compact : compact[..179] + "…";
    }
}
