using System.Security.Cryptography;
using System.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

public sealed class FileAnalyzer
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly SourceCodeAnalyzer _sourceAnalyzer = new();
    private readonly ArchiveInspector _archiveInspector = new();

    public async Task<AnalysisResult> AnalyzeAsync(
        string path,
        CancellationToken cancellationToken = default,
        IProgress<AnalysisProgress>? progress = null)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("File path was not specified.", nameof(path));

        string fullPath = Path.GetFullPath(path);
        var fileInfo = new FileInfo(fullPath);

        if (!fileInfo.Exists)
            throw new FileNotFoundException("File was not found.", fullPath);

        if ((fileInfo.Attributes & FileAttributes.Directory) != 0)
            throw new ArgumentException("The selected path is a directory, not a file.", nameof(path));

        await using var stream = new FileStream(
            fullPath, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 128 * 1024,
            options: FileOptions.Asynchronous | FileOptions.SequentialScan);

        long size = stream.Length;
        DateTime lastWriteUtc = fileInfo.LastWriteTimeUtc;

        string sha256 = await ComputeSha256WithProgressAsync(stream, size, cancellationToken, progress);
        cancellationToken.ThrowIfCancellationRequested();

        stream.Position = 0;
        int headerLength = (int)Math.Min(4096, stream.Length);
        byte[] header = new byte[headerLength];
        if (headerLength > 0)
            await stream.ReadExactlyAsync(header.AsMemory(), cancellationToken);

        string extension = Path.GetExtension(fullPath);
        string format = DetectFormat(header, extension);
        string confidence = format.StartsWith("Unknown", StringComparison.Ordinal) ? "Low" : "High";

        PeInspection? pe = null;
        if (format.StartsWith("Windows PE", StringComparison.Ordinal))
        {
            stream.Position = 0;
            pe = PeInspector.TryInspect(stream);
            if (pe is null)
            {
                format = "Windows PE candidate (MZ; headers are incomplete or damaged)";
                confidence = "Medium";
            }
            else
            {
                format = "Windows Portable Executable (PE)";
            }
        }

        ElfMetadata? elf = null;
        if (format.StartsWith("ELF", StringComparison.Ordinal))
        {
            stream.Position = 0;
            elf = ElfInspector.TryInspect(stream, size);
            if (elf is null)
            {
                format = "ELF candidate (unsupported, incomplete or damaged header)";
                confidence = "Medium";
            }
            else
            {
                format = $"{elf.Class} {elf.FileType}";
            }
        }

        MachOMetadata? machO = null;
        if (format.StartsWith("Mach-O", StringComparison.Ordinal))
        {
            stream.Position = 0;
            machO = MachOInspector.TryInspect(stream, size);
            if (machO is null)
            {
                format = "Mach-O candidate (unsupported, incomplete or damaged header)";
                confidence = "Medium";
            }
            else
            {
                format = machO.IsUniversal ? "Mach-O Universal Binary" : $"Mach-O {machO.FileType}";
            }
        }

        JavaClassMetadata? javaClass = null;
        if (format.StartsWith("Java class", StringComparison.Ordinal))
        {
            stream.Position = 0;
            javaClass = JavaClassInspector.TryInspect(stream, size);
            if (javaClass is null)
            {
                format = "Java class candidate (incomplete, unsupported or damaged structure)";
                confidence = "Medium";
            }
            else
            {
                format = $"Java Class File (major {javaClass.MajorVersion}, minor {javaClass.MinorVersion})";
            }
        }

        PythonBytecodeMetadata? pythonBytecode = null;
        PythonCodeInspection? pythonCode = null;
        if (format.StartsWith("Python bytecode", StringComparison.Ordinal))
        {
            stream.Position = 0;
            pythonBytecode = PythonBytecodeInspector.TryInspect(stream, size);
            if (pythonBytecode is null)
            {
                format = "Python bytecode candidate (unsupported, incomplete or damaged PEP 552 header)";
                confidence = "Medium";
            }
            else
            {
                format = $"CPython bytecode (.pyc) — {pythonBytecode.PythonVersion}";
                stream.Position = PythonBytecodeInspector.HeaderSize;
                pythonCode = PythonMarshalInspector.TryInspect(stream, size, pythonBytecode.MagicNumber);
                if (pythonCode is null)
                {
                    string detail = pythonBytecode.MagicNumber is 3495 or 3531 or 3571
                        ? "The marshal payload is truncated, malformed, too large or uses an unsupported marshal type; only the PEP 552 header was retained."
                        : "Detailed marshal code-object inspection is not implemented for this CPython version; this file was retained as a valid header-level result.";
                    pythonBytecode = pythonBytecode with { Notes = pythonBytecode.Notes.Append(detail).ToArray() };
                }
                else
                {
                    pythonBytecode = pythonBytecode with
                    {
                        Notes = pythonBytecode.Notes.Append(
                            $"Marshal inspection decoded {pythonCode.CodeObjects.Count} code object(s) and {pythonCode.Instructions.Count} instruction record(s) without execution.").ToArray()
                    };
                }
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        BinaryStringScanInfo? binaryStrings = pe is not null || elf is not null || machO is not null ||
            javaClass is not null || pythonBytecode is not null ||
            format.StartsWith("Mach-O", StringComparison.Ordinal) ||
            format.StartsWith("Java class", StringComparison.Ordinal) ||
            format.StartsWith("Python bytecode", StringComparison.Ordinal)
            ? BinaryStringExtractor.Extract(fullPath, cancellationToken, progress)
            : null;

        cancellationToken.ThrowIfCancellationRequested();
        IReadOnlyList<PeApiIndicator> apiIndicators = pe is null
            ? Array.Empty<PeApiIndicator>()
            : new PeApiAnalyzer().Analyze(pe.Imports);
        IReadOnlyList<PeSecurityFinding> peSecurityFindings = pe is null
            ? Array.Empty<PeSecurityFinding>()
            : PeSecurityAnalyzer.Analyze(pe, size);

        cancellationToken.ThrowIfCancellationRequested();
        SourceScanResult sourceScan = _sourceAnalyzer.Analyze(fullPath, cancellationToken);
        IReadOnlyList<ArchiveEntryInfo> archiveEntries = Array.Empty<ArchiveEntryInfo>();
        IReadOnlyList<ArchiveClassInfo> archiveClasses = Array.Empty<ArchiveClassInfo>();
        IReadOnlyList<ArchiveJavaCallEdge> archiveJavaCallGraph = Array.Empty<ArchiveJavaCallEdge>();
        string? archiveNote = null;

        if (format.Contains("ZIP", StringComparison.Ordinal))
        {
            ArchiveInspection archive = _archiveInspector.Inspect(fullPath, cancellationToken);
            format = archive.ContainerKind;
            archiveEntries = archive.Entries;
            archiveClasses = archive.JavaClasses;
            archiveJavaCallGraph = archive.JavaCallGraph ?? Array.Empty<ArchiveJavaCallEdge>();
            archiveNote = archive.Note;
        }

        cancellationToken.ThrowIfCancellationRequested();
        var notes = new List<string>
        {
            "The file was not executed. Initial analysis was performed in read-only mode.",
            $"Extension: {(string.IsNullOrEmpty(extension) ? "(none)" : extension)}"
        };

        if (pe is not null)
        {
            notes.Add($"Architecture: {pe.Architecture}.");
            notes.Add(pe.IsManaged
                ? "A file-backed CLR header and a bounded .NET metadata root (BSJB) were validated. The original source language cannot be determined from this alone."
                : "No structurally valid, file-backed CLR header and .NET metadata root were confirmed. The native source language cannot be determined from this alone.");
            notes.Add($"PE sections read: {pe.Sections.Count}.");
            notes.Add($"PE imports read: {pe.Imports.Count}.");
            notes.Add($"PE exports read: {pe.Exports.Count}.");
            notes.Add($"API indicators for manual review: {apiIndicators.Count}.");
            notes.Add($"PE structural review signals: {peSecurityFindings.Count}.");
        }

        if (elf is not null)
            notes.AddRange(elf.Notes);

        if (machO is not null)
            notes.AddRange(machO.Notes);

        if (javaClass is not null)
        {
            notes.AddRange(javaClass.Notes);
            notes.Add($"Java class: {javaClass.ClassName}; superclass: {javaClass.SuperClassName ?? "(none)"}; fields: {javaClass.Fields.Count}; methods: {javaClass.Methods.Count}.");
            notes.Add($"JVM constant-pool entries: {javaClass.ConstantPoolTagCounts.Sum(item => item.Count)}; class attributes: {javaClass.Attributes.Count}.");
        }

        if (pythonBytecode is not null)
        {
            notes.AddRange(pythonBytecode.Notes);
            notes.Add($"CPython magic number: {pythonBytecode.MagicNumber}; cache mode: {pythonBytecode.CacheMode}; marshal root: {pythonBytecode.MarshalRootType}.");
        }

        if (pythonCode is not null)
        {
            notes.AddRange(pythonCode.Notes);
            notes.Add($"Python root code object: {pythonCode.RootQualifiedName} in {pythonCode.RootFileName}, first line {pythonCode.RootFirstLine}.");
        }

        if (binaryStrings is not null)
        {
            notes.Add($"Embedded printable strings extracted: {binaryStrings.Strings.Count} using {binaryStrings.Engine}.");
            if (binaryStrings.ContentProfile is { } profile)
                notes.Add($"Binary content profile: Shannon entropy {profile.ShannonEntropyBits:F3} bits per byte; printable ASCII {profile.PrintablePercent:F1}%; zero bytes {profile.ZeroBytePercent:F1}%. These metrics are descriptive and do not prove packing or maliciousness.");
            if (binaryStrings.Truncated)
                notes.Add($"String extraction was bounded to {binaryStrings.ScannedBytes:N0} bytes or the result limit; the complete file may contain more strings.");
        }

        if (sourceScan.Language is not null)
        {
            notes.Add($"Source language inferred from extension: {sourceScan.Language}.");
            notes.Add($"Source review findings: {sourceScan.Findings.Count}.");
        }
        if (!string.IsNullOrWhiteSpace(sourceScan.Note))
            notes.Add(sourceScan.Note);

        if (archiveEntries.Count > 0 || archiveNote is not null)
        {
            notes.Add($"Archive entries listed: {archiveEntries.Count}.");
            if (!string.IsNullOrWhiteSpace(archiveNote))
                notes.Add(archiveNote);
            if (archiveEntries.Any(entry => entry.IsUnsafePath))
                notes.Add("One or more archive entries contain path traversal or rooted paths. No files were extracted.");
            if (archiveEntries.Any(entry => entry.IsSuspiciousCompression))
                notes.Add("One or more archive entries have unusually high compression ratios. Review for archive-bomb behavior.");
            notes.Add($"Java class files parsed from archive entries: {archiveClasses.Count}.");
            if (archiveClasses.Count > 0)
                notes.Add($"Archive Java classes include {archiveClasses.Select(item => item.ClassName).Distinct(StringComparer.Ordinal).Count()} distinct class name(s).");
        }

        if (format.StartsWith("Unknown", StringComparison.Ordinal))
            notes.Add("The format could not be identified from the initial byte signature.");

        string? runtimeOrLanguage = pe?.RuntimeOrLanguage ??
            (elf is not null ? $"{elf.Class} · {elf.Endianness} · {elf.OsAbi}" :
                (machO is not null ? $"{machO.Class} · {machO.Endianness}" :
                    (javaClass is not null ? $"Java Virtual Machine · class version {javaClass.MajorVersion}.{javaClass.MinorVersion}" :
                        (pythonBytecode is not null ? pythonBytecode.PythonVersion : sourceScan.Language))));
        if (runtimeOrLanguage is null && format.StartsWith("Text", StringComparison.Ordinal))
            runtimeOrLanguage = GuessContainerLanguage(extension);

        string? entryPointDisplay = pe is not null
            ? $"0x{pe.EntryPointRva:X8}"
            : elf?.EntryPoint ?? machO?.EntryPoint;

        progress?.Report(new AnalysisProgress("ProgressFinalizing", size, size));
        cancellationToken.ThrowIfCancellationRequested();

        return new AnalysisResult(
            Path.GetFileName(fullPath), fullPath, size, lastWriteUtc, sha256, format, confidence,
            pe?.Architecture ?? elf?.Architecture ?? machO?.Architecture,
            runtimeOrLanguage,
            pe?.Subsystem ?? elf?.FileType ?? machO?.FileType,
            pe?.IsManaged,
            pe?.EntryPointRva,
            notes,
            pe?.Sections ?? Array.Empty<PeSectionInfo>(),
            pe?.Imports ?? Array.Empty<PeImportInfo>(),
            pe?.Exports ?? Array.Empty<PeExportInfo>(),
            apiIndicators,
            sourceScan.Findings,
            archiveEntries,
            peSecurityFindings,
            entryPointDisplay,
            elf,
            binaryStrings,
            machO,
            javaClass,
            pythonBytecode,
            pythonCode,
            archiveClasses,
            archiveJavaCallGraph,
            sourceScan.ControlFlowGraphs);
    }

    private static async Task<string> ComputeSha256WithProgressAsync(
        Stream stream, long totalBytes, CancellationToken cancellationToken,
        IProgress<AnalysisProgress>? progress)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[1024 * 1024];
        long processed = 0;
        long nextReport = 4L * 1024 * 1024;
        progress?.Report(new AnalysisProgress("ProgressHashing", 0, totalBytes));
        while (true)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(), cancellationToken);
            if (read == 0) break;
            hash.AppendData(buffer, 0, read);
            processed += read;
            if (processed >= nextReport || processed == totalBytes)
            {
                progress?.Report(new AnalysisProgress("ProgressHashing", processed, totalBytes));
                nextReport = processed + 4L * 1024 * 1024;
            }
        }
        cancellationToken.ThrowIfCancellationRequested();
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    private static string DetectFormat(ReadOnlySpan<byte> header, string extension)
    {
        if (header.Length == 0) return "Empty file";
        if (header.Length >= 2 && header[0] == (byte)'M' && header[1] == (byte)'Z')
            return "Windows PE candidate (MZ)";
        if (header.Length >= 4 && header[0] == 0x7F && header[1] == (byte)'E' &&
            header[2] == (byte)'L' && header[3] == (byte)'F')
            return "ELF executable / shared object";
        if (MachOInspector.LooksLikeMachO(header))
            return "Mach-O / Universal binary";
        if (header.Length >= 4 && header[..4].SequenceEqual(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE }))
            return "Java class bytecode";
        if (PythonBytecodeInspector.LooksLikePyc(header) ||
            extension.Equals(".pyc", StringComparison.OrdinalIgnoreCase))
            return "Python bytecode candidate";
        if (header.Length >= 4 && header[0] == (byte)'P' && header[1] == (byte)'K' &&
            (header[2] == 0x03 || header[2] == 0x05 || header[2] == 0x07))
            return "ZIP container";
        if (header.Length >= 5 && header[..5].SequenceEqual("%PDF-"u8))
            return "PDF document";
        if (header.Length >= 8 && header[0] == 0x89 && header[1] == 0x50 &&
            header[2] == 0x4E && header[3] == 0x47 && header[4] == 0x0D &&
            header[5] == 0x0A && header[6] == 0x1A && header[7] == 0x0A)
            return "PNG image";
        if (header.Length >= 3 && header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF)
            return "JPEG image";
        if (header.Length >= 6 && (header[..6].SequenceEqual("GIF87a"u8) || header[..6].SequenceEqual("GIF89a"u8)))
            return "GIF image";
        if (LooksLikeText(header))
            return "Text / source / configuration file";
        return "Unknown binary format";
    }

    private static bool LooksLikeText(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0 || data.IndexOf((byte)0) >= 0)
            return false;
        try
        {
            _ = StrictUtf8.GetString(data);
            foreach (byte value in data)
                if (value is not (9 or 10 or 13) && value < 32)
                    return false;
            return true;
        }
        catch (DecoderFallbackException) { return false; }
    }

    private static string? GuessContainerLanguage(string extension) =>
        extension.ToLowerInvariant() switch
        {
            ".cs" => "C# source text (inferred from extension; content parsing is required)",
            ".java" => "Java source text (inferred from extension; content parsing is required)",
            ".kt" => "Kotlin source text (inferred from extension; content parsing is required)",
            ".py" => "Python source text (inferred from extension; content parsing is required)",
            ".js" or ".mjs" or ".cjs" => "JavaScript source text (inferred from extension; content parsing is required)",
            ".ts" => "TypeScript source text (inferred from extension; content parsing is required)",
            ".go" => "Go source text (inferred from extension; content parsing is required)",
            ".rs" => "Rust source text (inferred from extension; content parsing is required)",
            ".cpp" or ".cc" or ".cxx" or ".c" or ".h" or ".hpp" => "C/C++ source text (inferred from extension; content parsing is required)",
            ".ps1" => "PowerShell source text (inferred from extension; content parsing is required)",
            _ => null
        };
}
