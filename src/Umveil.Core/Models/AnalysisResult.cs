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
    IReadOnlyList<PeSectionInfo> Sections);

public sealed record PeSectionInfo(
    string Name,
    uint VirtualAddress,
    uint VirtualSize,
    uint RawSize,
    string Characteristics);
