using System.Text;
using System.Text.RegularExpressions;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Conservative, evidence-based source heuristics. Results are review signals,
/// not proof of an exploitable vulnerability.
/// </summary>
public sealed class SourceCodeAnalyzer
{
    private const long MaximumSourceBytes = 8L * 1024 * 1024;
    private const int MaximumFindings = 2000;
    private const int MaximumSourceLines = 250_000;
    private const int MaximumEvidenceLength = 180;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private const string SecretAssignmentPattern =
        @"\b(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|[A-Za-z_]*token|secret)\b\s*[:=]\s*(?<quote>[""'])(?<value>[^""']{6,})\k<quote>";
    private static readonly Regex SecretAssignmentRegex = new(
        SecretAssignmentPattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private sealed record Rule(
        string Id,
        string Severity,
        string Title,
        string Pattern,
        string Description,
        string Recommendation,
        string Confidence = "Medium",
        string[]? Extensions = null);

    private static readonly HashSet<string> SupportedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".java", ".kt", ".py", ".js", ".mjs", ".cjs", ".ts",
        ".go", ".rs", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp",
        ".ps1", ".php", ".rb", ".swift", ".sql", ".sh", ".bat", ".cmd"
    };

    private static readonly Rule[] Rules =
    [
        new("UMV-SRC-001", "Medium", "Potential command execution",
            @"\b(?:Process\s*\.\s*Start|Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec|subprocess\s*\.\s*(?:run|Popen|call)|os\s*\.\s*system|child_process\s*\.\s*(?:exec|execSync)|system)\s*\(",
            "The source contains an API that can start a process or pass input to a command interpreter. Review whether untrusted input can reach the call.",
            "Avoid shell command construction. Use argument arrays, strict allow-lists, and explicit validation.",
            "Medium", [".java", ".kt", ".js", ".mjs", ".cjs", ".ts", ".go", ".rs", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".ps1", ".php", ".rb", ".swift", ".sql", ".sh", ".bat", ".cmd"]),
        new("UMV-SRC-002", "Medium", "Dynamic code evaluation",
            @"\b(?:eval|exec)\s*\(|\bInvoke-Expression\b|\biex\b(?:\s|$)",
            "The source contains a dynamic evaluation primitive. Its risk depends on the origin and validation of the evaluated content.",
            "Do not evaluate untrusted strings. Replace dynamic evaluation with a constrained parser or explicit dispatch.",
            "Low", [".js", ".mjs", ".cjs", ".ts", ".php", ".rb", ".ps1"]),
        new("UMV-SRC-003", "High", "Potentially unsafe deserialization",
            @"\b(?:BinaryFormatter\s*\(\s*\)\s*\.\s*Deserialize|new\s+BinaryFormatter|pickle\s*\.\s*loads?\s*\(|ObjectInputStream|yaml\s*\.\s*load\s*\()",
            "The source references a deserialization API that can instantiate objects from serialized data. Untrusted input may create code-execution or object-injection risks.",
            "Use a safe data-only format, constrain allowed types, and never deserialize untrusted input with unrestricted object constructors.",
            "Medium"),
        new("UMV-SRC-004", "High", "TLS certificate validation may be disabled",
            @"(?:verify\s*=\s*False|CERT_NONE|rejectUnauthorized\s*:\s*false|ServerCertificateValidationCallback\s*=\s*[^;]*=>\s*true)",
            "The source appears to disable peer certificate validation, which can make encrypted connections vulnerable to interception.",
            "Enable normal certificate-chain and hostname validation. Add narrowly scoped trust exceptions only when strictly required.",
            "Medium"),
        new("UMV-SRC-005", "Medium", "Possible hard-coded secret",
            SecretAssignmentPattern,
            "A string literal assigned to a credential-like variable may contain a hard-coded secret. Some matches are test values or placeholders.",
            "Move secrets to a managed secret store or protected environment configuration. Rotate any real credential committed to source control.",
            "Low"),
        new("UMV-SRC-006", "Low", "Weak or legacy cryptographic primitive",
            @"\b(?:MD5|SHA1|DES|RC2|RC4|TripleDES)\b",
            "The source references a legacy cryptographic primitive. This may be acceptable for compatibility or non-security checks, but should be reviewed.",
            "Prefer modern authenticated encryption and a modern hash such as SHA-256 or SHA-3 where appropriate.",
            "Low"),
        new("UMV-SRC-007", "Medium", "Possible SQL built by string concatenation",
            @"\b(?:ExecuteNonQuery|ExecuteReader|ExecuteScalar|executeQuery|executeUpdate|cursor\s*\.\s*execute)\s*\(\s*(?:\$|f[""']|[""'][^""']*[""']\s*\+|[A-Za-z_]\w*\s*\+)",
            "A SQL execution call appears to receive a dynamically constructed string. The complete query flow is not evaluated by this scanner.",
            "Use parameterized queries and bind user-controlled values as parameters.",
            "Low"),
        new("UMV-SRC-008", "High", "Unsafe native string or buffer function",
            @"\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(",
            "The source references a C/C++ function that does not provide sufficient destination-buffer bounds.",
            "Use bounded APIs and validate lengths. Prefer safer string abstractions where possible.",
            "Medium", [".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"])
    ];

    public SourceScanResult Analyze(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string extension = Path.GetExtension(path);
        if (!SupportedExtensions.Contains(extension))
            return new SourceScanResult(null, Array.Empty<SourceFinding>(), null);

        var fileInfo = new FileInfo(path);
        if (!fileInfo.Exists)
            return new SourceScanResult(null, Array.Empty<SourceFinding>(), "The source file no longer exists.");

        if (fileInfo.Length == 0)
            return new SourceScanResult(DescribeLanguage(extension), Array.Empty<SourceFinding>(), "The source file is empty.");

        if (fileInfo.Length > MaximumSourceBytes)
            return new SourceScanResult(DescribeLanguage(extension), Array.Empty<SourceFinding>(),
                $"Source scan skipped: file exceeds the {MaximumSourceBytes / 1024 / 1024} MiB limit.");

        string source;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > MaximumSourceBytes)
            {
                return new SourceScanResult(DescribeLanguage(extension), Array.Empty<SourceFinding>(),
                    $"Source scan skipped: file exceeds the {MaximumSourceBytes / 1024 / 1024} MiB limit.");
            }

            using var reader = new StreamReader(stream, StrictUtf8, detectEncodingFromByteOrderMarks: true);
            source = reader.ReadToEnd();
            cancellationToken.ThrowIfCancellationRequested();
        }
        catch (DecoderFallbackException exception)
        {
            return new SourceScanResult(DescribeLanguage(extension), Array.Empty<SourceFinding>(),
                $"Source scan skipped: text encoding could not be decoded ({exception.Message}).");
        }
        catch (IOException exception)
        {
            return new SourceScanResult(DescribeLanguage(extension), Array.Empty<SourceFinding>(),
                $"Source scan could not read the file ({exception.Message}).");
        }

        if (source.IndexOf('\0') >= 0)
            return new SourceScanResult(DescribeLanguage(extension), Array.Empty<SourceFinding>(),
                "Source scan skipped: binary data was detected.");

        var findings = new List<SourceFinding>();
        int lineIndex = 0;
        bool lineLimitReached = false;
        using (var lineReader = new StringReader(source))
        {
            string? line;
            while ((line = lineReader.ReadLine()) is not null)
            {
                if (lineIndex >= MaximumSourceLines)
                {
                    lineLimitReached = true;
                    break;
                }

                if ((lineIndex & 63) == 0)
                    cancellationToken.ThrowIfCancellationRequested();

                if (!string.IsNullOrWhiteSpace(line))
                {
                    foreach (Rule rule in Rules)
                    {
                        if (rule.Extensions is not null &&
                            !rule.Extensions.Contains(extension, StringComparer.OrdinalIgnoreCase))
                            continue;

                        bool matched;
                        try
                        {
                            matched = Regex.IsMatch(line, rule.Pattern,
                                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                                TimeSpan.FromMilliseconds(40));
                        }
                        catch (RegexMatchTimeoutException)
                        {
                            // A pathological line must not prevent the rest of the file from being reviewed.
                            continue;
                        }

                        if (!matched)
                            continue;

                        if (rule.Id == "UMV-SRC-005" && IsSecretPlaceholder(line))
                            continue;

                        findings.Add(new SourceFinding(
                            rule.Id,
                            rule.Severity,
                            rule.Title,
                            lineIndex + 1,
                            TrimEvidence(line),
                            rule.Description,
                            rule.Recommendation,
                            rule.Confidence));

                        if (findings.Count >= MaximumFindings)
                            break;
                    }
                }

                if (findings.Count >= MaximumFindings)
                    break;

                lineIndex++;
            }
        }

        PythonSourceAnalysisResult? pythonAstResult = null;
        if (findings.Count < MaximumFindings &&
            extension.Equals(".py", StringComparison.OrdinalIgnoreCase))
        {
            pythonAstResult = PythonSourceAstAnalyzer.Analyze(source, cancellationToken);
        }

        JavaScriptSourceAnalysisResult? javaScriptAstResult = null;
        if (findings.Count < MaximumFindings &&
            (extension.Equals(".js", StringComparison.OrdinalIgnoreCase) ||
             extension.Equals(".mjs", StringComparison.OrdinalIgnoreCase) ||
             extension.Equals(".cjs", StringComparison.OrdinalIgnoreCase) ||
             extension.Equals(".ts", StringComparison.OrdinalIgnoreCase)))
        {
            javaScriptAstResult = JavaScriptSourceAstAnalyzer.Analyze(source, cancellationToken);
        }

        if (findings.Count < MaximumFindings)
        {
            IReadOnlyList<SourceFinding> flowFindings =
                extension.Equals(".cs", StringComparison.OrdinalIgnoreCase)
                    ? CSharpAstFlowAnalyzer.Analyze(source, cancellationToken)
                        .Concat(CSharpInterproceduralFlowAnalyzer.Analyze(source, cancellationToken))
                        .GroupBy(finding => (finding.RuleId, finding.LineNumber))
                        .Select(group => group
                            .OrderByDescending(finding => finding.Description.Contains(
                                "interprocedural AST flow trace", StringComparison.Ordinal))
                            .First())
                        .ToArray()
                    : pythonAstResult is not null
                        ? pythonAstResult.Findings
                        : javaScriptAstResult is not null
                            ? javaScriptAstResult.Findings
                            : SourceFlowAnalyzer.Analyze(source, extension, cancellationToken);
            foreach (SourceFinding finding in flowFindings)
            {
                if (findings.Count >= MaximumFindings)
                    break;
                findings.Add(finding);
            }
        }

        string note = lineLimitReached
            ? $"Line limit reached ({MaximumSourceLines}); remaining source lines were not inspected."
            : findings.Count == MaximumFindings
                ? $"Finding limit reached ({MaximumFindings}); additional matches were omitted."
                : "Heuristic and bounded local data-flow scan completed. Findings require manual review and are not confirmed vulnerabilities.";

        if (pythonAstResult is not null)
            note += " " + pythonAstResult.Note;
        if (javaScriptAstResult is not null)
            note += " " + javaScriptAstResult.Note;

        bool isCSharp = extension.Equals(".cs", StringComparison.OrdinalIgnoreCase);
        if (isCSharp)
        {
            note += " C# CFG output is bounded to 512 method/accessor bodies and 8,192 blocks per file. Interprocedural flow uses Roslyn semantic binding to resolve calls to uniquely declared methods in the analyzed source file, including overload selection, named arguments, typed receivers and using-static imports. When a host-framework type is missing and Roslyn reports exactly one same-file method candidate, a narrow positional/by-value fallback is allowed only for exact argument count and methods without optional/params parameters; such findings are marked Low confidence. Multiple candidates, dynamic binding, virtual/abstract/override dispatch, extension-method reduction and ref/out/in arguments are skipped. Only methods declared in this source file are followed by this file-based Analyze(path) taint pass; project-wide cross-file resolution is available separately through CSharpProjectSourceAnalyzer, which accepts an explicitly supplied source set and transfers tainted by-value positional/named arguments and returned values through compiler-bound direct non-virtual calls. It does not crawl directories or evaluate .csproj files. Explicit this.Member field/property state is propagated across same-type calls on this or a bounded local alias chain initialized from this within the same callable and lexical scope. General object/heap alias analysis, arbitrary alias assignments, parameter aliases, field/property-held object references, general sanitizer modeling and complete virtual/abstract/override dispatch are not implemented. Console.ReadLine and Environment.GetCommandLineArgs are input sources only when those identifiers are not shadowed by a parameter, local, member or using alias.";
        }

        IReadOnlyList<CSharpControlFlowGraphInfo> controlFlowGraphs =
            isCSharp
                ? CSharpControlFlowGraphInspector.Inspect(source, cancellationToken)
                : Array.Empty<CSharpControlFlowGraphInfo>();

        return new SourceScanResult(DescribeLanguage(extension), findings, note, controlFlowGraphs);
    }

    private static bool IsSecretPlaceholder(string line)
    {
        Match match;
        try
        {
            match = SecretAssignmentRegex.Match(line);
        }
        catch (RegexMatchTimeoutException)
        {
            // On timeout, do not suppress the possible-secret finding.
            return false;
        }

        if (!match.Success)
            return false;

        string value = match.Groups["value"].Value.Trim();
        return value.Equals("changeme", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("change-me", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("example", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("dummy", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("sample", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("test", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("xxxxx", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("not-a-secret", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("your_", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("your-", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("placeholder", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("example-", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("example_", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("dummy-", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("sample-", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("test-", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("test_", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("xxxxx", StringComparison.OrdinalIgnoreCase);
    }

    private static string TrimEvidence(string line)
    {
        string compact = Regex.Replace(line.Trim(), @"\s+", " ");
        return compact.Length <= MaximumEvidenceLength
            ? compact
            : compact[..(MaximumEvidenceLength - 1)] + "…";
    }

    private static string DescribeLanguage(string extension) => extension.ToLowerInvariant() switch
    {
        ".cs" => "C#",
        ".java" => "Java",
        ".kt" => "Kotlin",
        ".py" => "Python",
        ".js" or ".mjs" or ".cjs" => "JavaScript",
        ".ts" => "TypeScript",
        ".go" => "Go",
        ".rs" => "Rust",
        ".c" or ".h" or ".cc" or ".cpp" or ".cxx" or ".hpp" => "C/C++",
        ".ps1" => "PowerShell",
        ".php" => "PHP",
        ".rb" => "Ruby",
        ".swift" => "Swift",
        ".sql" => "SQL",
        ".sh" => "Shell",
        ".bat" or ".cmd" => "Windows batch",
        _ => "Source"
    };
}

public sealed record SourceScanResult(
    string? Language,
    IReadOnlyList<SourceFinding> Findings,
    string? Note,
    IReadOnlyList<CSharpControlFlowGraphInfo>? ControlFlowGraphs = null);
