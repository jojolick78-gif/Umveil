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
    IReadOnlyList<PeSecurityFinding> PeSecurityFindings,
    string? EntryPointDisplay = null,
    ElfMetadata? Elf = null,
    BinaryStringScanInfo? BinaryStrings = null);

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

public sealed record ElfMetadata(
    string Class,
    string Endianness,
    string OsAbi,
    string FileType,
    string Architecture,
    string EntryPoint,
    uint Flags,
    ulong DeclaredSectionCount,
    ulong DeclaredProgramHeaderCount,
    IReadOnlyList<ElfSectionInfo> Sections,
    IReadOnlyList<ElfProgramHeaderInfo> ProgramHeaders,
    IReadOnlyList<ElfSecurityFinding> SecurityFindings,
    IReadOnlyList<string> Notes,
    IReadOnlyList<string> Dependencies,
    IReadOnlyList<ElfDynamicSymbolInfo> DynamicSymbols);

public sealed record ElfDynamicSymbolInfo(
    string Name, string Binding, string Type, string Visibility,
    string Section, string Value, string Size);

public sealed record ElfSectionInfo(
    string Name,
    string Type,
    string Address,
    string Offset,
    string Size,
    string Flags);

public sealed record ElfProgramHeaderInfo(
    string Type,
    string Offset,
    string VirtualAddress,
    string FileSize,
    string MemorySize,
    string Permissions);

public sealed record ElfSecurityFinding(
    string RuleId,
    string Severity,
    string Title,
    string Evidence,
    string Description,
    string Recommendation,
    string Confidence);

public sealed record BinaryStringScanInfo(
    string Engine,
    long ScannedBytes,
    bool Truncated,
    IReadOnlyList<BinaryStringInfo> Strings,
    BinaryContentProfile? ContentProfile = null);

public sealed record BinaryStringInfo(long Offset, string Encoding, string Value);

public sealed record BinaryContentProfile(
    long SampledBytes,
    double ShannonEntropyBits,
    double PrintablePercent,
    double ZeroBytePercent);

public sealed record AnalysisProgress(string Stage, long CompletedBytes, long TotalBytes)
{
    public double Percentage => TotalBytes <= 0 ? 0 :
        Math.Clamp(CompletedBytes * 100d / TotalBytes, 0d, 100d);
}
