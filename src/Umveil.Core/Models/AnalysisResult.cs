namespace Umveil.Core.Models;

public sealed record AnalysisResult(
    string FileName,
    string FullPath,
    long SizeBytes,
    DateTime LastWriteTimeUtc,
    string Sha256,
    string DetectedFormat,
    string FormatConfidence,
    string? Architecture,
    string? RuntimeOrLanguage,
    string? Subsystem,
    bool? IsManaged,
    uint? EntryPointRva,
    IReadOnlyList<string> Notes,
    IReadOnlyList<PeSectionInfo> Sections,
    IReadOnlyList<PeImportInfo> Imports,
    IReadOnlyList<PeExportInfo> Exports,
    IReadOnlyList<PeApiIndicator> ApiIndicators,
    IReadOnlyList<SourceFinding> SourceFindings,
    IReadOnlyList<ArchiveEntryInfo> ArchiveEntries,
    IReadOnlyList<PeSecurityFinding> PeSecurityFindings);

public sealed record PeSectionInfo(
    string Name,
    uint VirtualAddress,
    uint VirtualSize,
    uint RawSize,
    string Characteristics);

public sealed record PeImportInfo(string Library, string Function, string Resolution, uint IatRva);

public sealed record PeExportInfo(string Name, uint Ordinal, uint AddressRva, string? Forwarder);

public sealed record PeApiIndicator(
    string Signal,
    string Category,
    string Library,
    string Function,
    string Explanation);

public sealed record PeSecurityFinding(
    string RuleId, string Severity, string Title, string Evidence,
    string Description, string Recommendation, string Confidence);


public sealed record SourceFinding(
    string RuleId,
    string Severity,
    string Title,
    int LineNumber,
    string Evidence,
    string Description,
    string Recommendation,
    string Confidence);

public sealed record ArchiveEntryInfo(
    string Path,
    long UncompressedBytes,
    long CompressedBytes,
    string CompressionRatio,
    bool IsDirectory,
    bool IsUnsafePath,
    bool IsSuspiciousCompression);
