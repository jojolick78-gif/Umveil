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
    BinaryStringScanInfo? BinaryStrings = null,
    MachOMetadata? MachO = null,
    JavaClassMetadata? JavaClass = null,
    PythonBytecodeMetadata? PythonBytecode = null,
    PythonCodeInspection? PythonCode = null,
    IReadOnlyList<ArchiveClassInfo>? ArchiveClasses = null,
    IReadOnlyList<ArchiveJavaCallEdge>? ArchiveJavaCallGraph = null,
    IReadOnlyList<CSharpControlFlowGraphInfo>? CSharpControlFlowGraphs = null);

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


public sealed record CSharpControlFlowGraphInfo(
    string MemberName,
    int BlockCount,
    IReadOnlyList<CSharpControlFlowBlockInfo> Blocks);

public sealed record CSharpControlFlowBlockInfo(
    int Ordinal,
    string Kind,
    int StartLine,
    int EndLine,
    string? FallThroughSuccessor,
    string? ConditionalSuccessor,
    string? BranchValue);

public sealed record SourceFinding(
    string RuleId,
    string Severity,
    string Title,
    int LineNumber,
    string Evidence,
    string Description,
    string Recommendation,
    string Confidence,
    string? SourceFile = null);

public sealed record ArchiveEntryInfo(
    string Path,
    long UncompressedBytes,
    long CompressedBytes,
    string CompressionRatio,
    bool IsDirectory,
    bool IsUnsafePath,
    bool IsSuspiciousCompression);

public sealed record ArchiveClassInfo(
    string EntryPath,
    string ClassName,
    string? SuperClassName,
    string Version,
    int FieldCount,
    int MethodCount,
    string? SourceFile);

public sealed record ArchiveJavaCallEdge(
    string CallerEntryPath, string CallerClassName, string CallerMethodName, string CallerMethodDescriptor,
    string TargetEntryPath, string TargetClassName, string TargetMethodName, string TargetMethodDescriptor,
    int Offset, string Opcode, string Resolution);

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
    IReadOnlyList<ElfDynamicSymbolInfo> DynamicSymbols,
    IReadOnlyList<ElfRelocationInfo> Relocations);

public sealed record ElfDynamicSymbolInfo(
    string Name, string Binding, string Type, string Visibility,
    string Section, string Value, string Size);

public sealed record ElfRelocationInfo(
    string RelocationSection,
    string TargetSection,
    string Format,
    string Offset,
    string Type,
    string Symbol,
    string Addend);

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


public sealed record MachOMetadata(
    bool IsUniversal,
    string Class,
    string Endianness,
    string FileType,
    string Architecture,
    string EntryPoint,
    uint Flags,
    IReadOnlyList<MachOSliceInfo> Slices,
    IReadOnlyList<MachOLoadCommandInfo> LoadCommands,
    IReadOnlyList<MachOSegmentInfo> Segments,
    IReadOnlyList<MachOSectionInfo> Sections,
    IReadOnlyList<MachOSymbolInfo> Symbols,
    IReadOnlyList<string> Notes);

public sealed record MachOSliceInfo(
    string Architecture,
    string CpuType,
    string CpuSubtype,
    string Class,
    string Endianness,
    string FileType,
    ulong FileOffset,
    ulong FileSize,
    uint LoadCommandCount,
    int SegmentCount,
    int SectionCount,
    string EntryPoint);

public sealed record MachOLoadCommandInfo(
    string Command,
    uint Size,
    string Summary);

public sealed record MachOSegmentInfo(
    string Name,
    string VirtualAddress,
    string VirtualSize,
    string FileOffset,
    string FileSize,
    string MaximumProtection,
    string InitialProtection,
    uint SectionCount);

public sealed record MachOSectionInfo(
    string Segment,
    string Name,
    string Address,
    string Size,
    string FileOffset,
    uint Flags);

public sealed record MachOSymbolInfo(
    string Name,
    string Type,
    string Binding,
    string Section,
    string Description,
    string Value);


public sealed record JavaClassMetadata(
    ushort MinorVersion,
    ushort MajorVersion,
    string AccessFlags,
    string ClassName,
    string? SuperClassName,
    IReadOnlyList<string> Interfaces,
    IReadOnlyList<JavaMemberInfo> Fields,
    IReadOnlyList<JavaMemberInfo> Methods,
    IReadOnlyList<JavaConstantPoolTagCount> ConstantPoolTagCounts,
    IReadOnlyList<JavaConstantPoolInfo> ConstantPool,
    IReadOnlyList<JavaAttributeInfo> Attributes,
    string? SourceFile,
    IReadOnlyList<string> Notes,
    IReadOnlyList<JavaInstructionInfo> Instructions,
    IReadOnlyList<JavaBasicBlockInfo> BasicBlocks,
    IReadOnlyList<JavaCallSiteInfo> CallSites,
    IReadOnlyList<JavaExceptionHandlerInfo> ExceptionHandlers,
    IReadOnlyList<JavaResolvedCallInfo> ResolvedCallGraph);

public sealed record JavaInstructionInfo(
    string MethodName,
    string MethodDescriptor,
    int Offset,
    int Size,
    string Opcode,
    string Operand,
    string BranchTargets);

public sealed record JavaBasicBlockInfo(
    string MethodName,
    string MethodDescriptor,
    int BlockIndex,
    int StartOffset,
    int EndOffset,
    string Terminator,
    string Successors,
    bool IsReachable = true);

public sealed record JavaCallSiteInfo(
    string MethodName,
    string MethodDescriptor,
    int Offset,
    string Opcode,
    string Target,
    string Evidence);

public sealed record JavaExceptionHandlerInfo(
    string MethodName,
    string MethodDescriptor,
    int StartOffset,
    int EndOffset,
    int HandlerOffset,
    string CatchType);

public sealed record JavaResolvedCallInfo(
    string CallerName,
    string CallerDescriptor,
    string TargetOwner,
    string TargetName,
    string TargetDescriptor,
    int Offset,
    string Opcode,
    string Resolution);

public sealed record JavaCodeFlowResult(
    int InstructionCount,
    IReadOnlyList<JavaInstructionInfo> Instructions,
    IReadOnlyList<JavaBasicBlockInfo> BasicBlocks,
    IReadOnlyList<JavaCallSiteInfo> CallSites,
    IReadOnlyList<string> Notes);

public sealed record JavaMemberInfo(
    string Name,
    string Descriptor,
    string AccessFlags,
    int AttributeCount,
    int? CodeLength,
    int? MaxStack,
    int? MaxLocals,
    int? InstructionCount,
    string? PseudoCode = null);

public sealed record JavaConstantPoolTagCount(string Tag, int Count);

public sealed record JavaConstantPoolInfo(int Index, string Tag, string Value);

public sealed record JavaAttributeInfo(string Scope, string Name, uint Length);


public sealed record PythonBytecodeMetadata(
    ushort MagicNumber,
    string PythonVersion,
    uint Flags,
    bool IsHashBased,
    bool CheckSource,
    string CacheMode,
    string? SourceHash,
    uint? SourceTimestamp,
    uint? SourceSize,
    byte MarshalRootTag,
    string MarshalRootType,
    long MarshalPayloadBytes,
    IReadOnlyList<string> Notes);


public sealed record PythonCodeInspection(
    string RootName,
    string RootQualifiedName,
    string RootFileName,
    int RootFirstLine,
    IReadOnlyList<PythonCodeObjectInfo> CodeObjects,
    IReadOnlyList<PythonInstructionInfo> Instructions,
    IReadOnlyList<PythonBasicBlockInfo> BasicBlocks,
    IReadOnlyList<PythonCallSiteInfo> CallSites,
    IReadOnlyList<PythonExceptionHandlerInfo> ExceptionHandlers,
    int MarshalObjectsRead,
    IReadOnlyList<string> Notes);

public sealed record PythonCodeObjectInfo(
    string ParentName,
    string Name,
    string QualifiedName,
    string FileName,
    int FirstLine,
    int ArgCount,
    int PosOnlyArgCount,
    int KwOnlyArgCount,
    int StackSize,
    int Flags,
    int CodeBytes,
    int ConstantCount,
    int NameCount,
    int LocalNameCount,
    IReadOnlyList<PythonBasicBlockInfo> BasicBlocks,
    IReadOnlyList<PythonInstructionInfo> Instructions,
    string? PseudoCode = null);

public sealed record PythonInstructionInfo(
    string CodeObjectName,
    int Offset,
    string Opcode,
    int? Argument,
    string Operand,
    int? JumpTarget = null);

public sealed record PythonBasicBlockInfo(
    string CodeObjectName,
    int BlockIndex,
    int StartOffset,
    int EndOffset,
    string Terminator,
    string Successors,
    bool? IsReachable = null);

public sealed record PythonExceptionHandlerInfo(
    string CodeObjectName,
    int StartOffset,
    int EndOffset,
    int TargetOffset,
    int StackDepth,
    bool PushLastInstruction);

public sealed record PythonCallSiteInfo(
    string CodeObjectName,
    int Offset,
    string Opcode,
    int? Argument,
    string TargetHint,
    string Evidence);
