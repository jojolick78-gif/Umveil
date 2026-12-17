using System.Buffers.Binary;
using System.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Bounded, read-only ELF header, program-header and section-header inspection.
/// It does not load or execute the inspected image.
/// </summary>
internal static class ElfInspector
{
    private const int MaximumProgramHeaders = 1024;
    private const int MaximumSections = 4096;
    private const int MaximumEntrySize = 4096;
    private const int MaximumStringTableBytes = 4 * 1024 * 1024;
    private const int MaximumDynamicEntries = 4096;
    private const int MaximumDynamicSymbols = 4096;
    private const int MaximumRelocations = 8192;
    private const int MaximumHashTraversal = 65536;
    private const uint PtLoad = 1;
    private const uint PtDynamic = 2;
    private const uint PtGnuStack = 0x6474E551;
    private const ulong DtNull = 0;
    private const ulong DtNeeded = 1;
    private const ulong DtPltRelSz = 2;
    private const ulong DtHash = 4;
    private const ulong DtStrTab = 5;
    private const ulong DtSymTab = 6;
    private const ulong DtStrSz = 10;
    private const ulong DtSymEnt = 11;
    private const ulong DtRel = 17;
    private const ulong DtRelSz = 18;
    private const ulong DtRelEnt = 19;
    private const ulong DtPltRel = 20;
    private const ulong DtJmpRel = 23;
    private const ulong DtRela = 7;
    private const ulong DtRelaSz = 8;
    private const ulong DtRelaEnt = 9;
    private const ulong DtGnuHash = 0x6FFFFEF5;
    private const uint PfExecute = 1;
    private const uint PfWrite = 2;
    private const uint ShfWrite = 1;
    private const uint ShfExecute = 4;
    private const uint ShtSymTab = 2;
    private const uint ShtStrTab = 3;
    private const uint ShtRela = 4;
    private const uint ShtNoBits = 8;
    private const uint ShtRel = 9;
    private const uint ShtDynSym = 11;

    private sealed record RawSection(
        uint NameOffset, uint Type, ulong Flags, ulong Address,
        ulong Offset, ulong Size, uint Link, uint Info, ulong Alignment, ulong EntrySize);

    private sealed record RawProgramHeader(
        uint Type, uint Flags, ulong Offset, ulong VirtualAddress,
        ulong FileSize, ulong MemorySize, ulong Alignment);

    private sealed record DynamicTableInfo(
        IReadOnlyList<ulong> NeededOffsets,
        ulong StringTableAddress, ulong StringTableSize,
        ulong SymbolTableAddress, ulong SymbolEntrySize,
        ulong SysvHashAddress, ulong GnuHashAddress,
        ulong RelAddress, ulong RelSize, ulong RelEntrySize,
        ulong RelaAddress, ulong RelaSize, ulong RelaEntrySize,
        ulong JumpRelAddress, ulong JumpRelSize, ulong PltRelType);

    public static ElfMetadata? TryInspect(Stream stream, long fileLength)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead || !stream.CanSeek || fileLength < 16 || stream.Length < fileLength)
            return null;

        if (!TryReadAt(stream, 0, 16, out byte[] ident) ||
            ident[0] != 0x7F || ident[1] != (byte)'E' ||
            ident[2] != (byte)'L' || ident[3] != (byte)'F')
        {
            return null;
        }

        int elfClass = ident[4];
        int dataEncoding = ident[5];
        if (elfClass is not (1 or 2) || dataEncoding is not (1 or 2) || ident[6] != 1)
            return null;

        bool is64Bit = elfClass == 2;
        bool bigEndian = dataEncoding == 2;
        int headerSize = is64Bit ? 64 : 52;
        int minProgramHeaderSize = is64Bit ? 56 : 32;
        int minSectionHeaderSize = is64Bit ? 64 : 40;

        if (fileLength < headerSize || !TryReadAt(stream, 0, headerSize, out byte[] header))
            return null;

        ushort fileType = U16(header, 16, bigEndian);
        ushort machine = U16(header, 18, bigEndian);
        uint version = U32(header, 20, bigEndian);
        ulong entryPoint = is64Bit ? U64(header, 24, bigEndian) : U32(header, 24, bigEndian);
        ulong programHeaderOffset = is64Bit ? U64(header, 32, bigEndian) : U32(header, 28, bigEndian);
        ulong sectionHeaderOffset = is64Bit ? U64(header, 40, bigEndian) : U32(header, 32, bigEndian);
        uint flags = U32(header, is64Bit ? 48 : 36, bigEndian);
        ushort declaredHeaderSize = U16(header, is64Bit ? 52 : 40, bigEndian);
        ushort programHeaderEntrySize = U16(header, is64Bit ? 54 : 42, bigEndian);
        ushort rawProgramHeaderCount = U16(header, is64Bit ? 56 : 44, bigEndian);
        ushort sectionHeaderEntrySize = U16(header, is64Bit ? 58 : 46, bigEndian);
        ushort rawSectionHeaderCount = U16(header, is64Bit ? 60 : 48, bigEndian);
        ushort rawSectionNameTableIndex = U16(header, is64Bit ? 62 : 50, bigEndian);

        if (declaredHeaderSize < headerSize || declaredHeaderSize > fileLength)
            return null;

        string architecture = GetArchitecture(machine, is64Bit);
        string endianName = bigEndian ? "Big-endian" : "Little-endian";
        string osAbi = GetOsAbi(ident[7]);
        string typeName = GetFileType(fileType);
        var notes = new List<string>();
        var findings = new List<ElfSecurityFinding>();

        void Add(
            string id, string severity, string title, string evidence,
            string description, string recommendation, string confidence)
        {
            if (findings.Count < 128)
                findings.Add(new ElfSecurityFinding(
                    id, severity, title, evidence, description, recommendation, confidence));
        }

        if (version != 1)
            notes.Add($"ELF header version is {version}; the standard current value is 1.");

        if (declaredHeaderSize > headerSize)
            notes.Add($"ELF header declares {declaredHeaderSize} bytes; the known base header is {headerSize} bytes.");

        ulong programHeaderCount = rawProgramHeaderCount;
        ulong sectionHeaderCount = rawSectionHeaderCount;
        ulong sectionNameTableIndex = rawSectionNameTableIndex;

        bool needsExtendedNumbering =
            (rawSectionHeaderCount == 0 && sectionHeaderOffset != 0) ||
            rawProgramHeaderCount == ushort.MaxValue ||
            rawSectionNameTableIndex == ushort.MaxValue;

        if (needsExtendedNumbering)
        {
            byte[] sectionZeroData = Array.Empty<byte>();
            bool sectionZeroAvailable =
                sectionHeaderOffset != 0 &&
                sectionHeaderEntrySize >= minSectionHeaderSize &&
                sectionHeaderEntrySize <= MaximumEntrySize &&
                TableFits(sectionHeaderOffset, sectionHeaderEntrySize, 1, (ulong)fileLength) &&
                TryReadAt(stream, sectionHeaderOffset, minSectionHeaderSize, out sectionZeroData);

            if (!sectionZeroAvailable)
            {
                notes.Add("ELF extended numbering was requested, but section header zero could not be read safely.");

                if (rawProgramHeaderCount == ushort.MaxValue)
                    Add("UMV-ELF-002", "High", "Extended program-header count cannot be resolved",
                        "e_phnum uses PN_XNUM, but section header zero is unavailable.",
                        "The actual program-header count is stored in sh_info of section header zero.",
                        "Treat the program-header count as unresolved and verify the section-header table.", "High");

                if ((rawSectionHeaderCount == 0 && sectionHeaderOffset != 0) ||
                    rawSectionNameTableIndex == ushort.MaxValue)
                    Add("UMV-ELF-006", "High", "Extended section metadata cannot be resolved",
                        "The ELF header uses extended section numbering, but section header zero is unavailable.",
                        "The actual section count and extended section-name-table index are stored in section header zero.",
                        "Treat section metadata as incomplete until section header zero can be read.", "High");
            }
            else
            {
                RawSection sectionZero = ParseSectionHeader(sectionZeroData, is64Bit, bigEndian);

                if (rawSectionHeaderCount == 0 && sectionHeaderOffset != 0)
                {
                    sectionHeaderCount = sectionZero.Size;
                    notes.Add($"Extended ELF section count resolved to {sectionHeaderCount}.");
                    if (sectionHeaderCount < 0xFF00)
                        Add("UMV-ELF-006", "High", "Extended section count is below the reserved threshold",
                            $"Section header zero reports {sectionHeaderCount} sections.",
                            "The extended e_shnum encoding is reserved for section counts at or above SHN_LORESERVE.",
                            "Verify the ELF section count and section-header-zero fields.", "High");
                    if (sectionHeaderCount == 0)
                        Add("UMV-ELF-006", "High", "Extended section count resolves to zero",
                            "The ELF header has a nonzero section-table offset, but section header zero reports no sections.",
                            "A nonzero section-table offset with an empty resolved table is inconsistent.",
                            "Verify the ELF section-header table layout.", "High");
                }

                if (rawProgramHeaderCount == ushort.MaxValue)
                {
                    programHeaderCount = sectionZero.Info;
                    notes.Add($"Extended ELF program-header count resolved to {programHeaderCount}.");
                    if (programHeaderCount < ushort.MaxValue)
                        Add("UMV-ELF-002", "High", "Extended program-header count is below PN_XNUM",
                            $"Section header zero reports {programHeaderCount} program headers.",
                            "The PN_XNUM encoding is reserved for program-header counts at or above 0xFFFF.",
                            "Verify e_phnum and section header zero's sh_info field.", "High");
                }

                if (rawSectionNameTableIndex == ushort.MaxValue)
                {
                    sectionNameTableIndex = sectionZero.Link;
                    notes.Add($"Extended ELF section-name-table index resolved to {sectionNameTableIndex}.");
                    if (sectionNameTableIndex < 0xFF00 ||
                        sectionNameTableIndex >= sectionHeaderCount)
                        Add("UMV-ELF-006", "High", "Extended section-name-table index is invalid",
                            $"Section header zero reports section-name-table index {sectionNameTableIndex} for {sectionHeaderCount} sections.",
                            "The SHN_XINDEX encoding requires a reserved-range index that points inside the section table.",
                            "Verify section header zero's sh_link field and the declared section count.", "High");
                }
            }
        }

        var rawProgramHeaders = new List<RawProgramHeader>();
        if (programHeaderCount > 0)
        {
            if (programHeaderOffset == 0 || programHeaderEntrySize < minProgramHeaderSize ||
                programHeaderEntrySize > MaximumEntrySize)
            {
                Add("UMV-ELF-002", "High", "Program-header table has invalid layout",
                    $"Offset 0x{programHeaderOffset:X}, entry size {programHeaderEntrySize}, count {programHeaderCount}.",
                    "The ELF program-header table does not have a plausible offset or entry size.",
                    "Treat the segment map as incomplete and compare the header with a trusted ELF parser.", "High");
            }
            else
            {
                int count = (int)Math.Min(programHeaderCount, (ulong)MaximumProgramHeaders);
                if (programHeaderCount > MaximumProgramHeaders)
                    notes.Add($"Program-header list capped at {MaximumProgramHeaders} of {programHeaderCount} entries.");

                if (!TableFits(programHeaderOffset, programHeaderEntrySize, programHeaderCount, (ulong)fileLength))
                {
                    Add("UMV-ELF-002", "High", "Program-header table exceeds end of file",
                        $"Offset 0x{programHeaderOffset:X}, entry size {programHeaderEntrySize}, declared count {programHeaderCount}, parsed cap {count}, file size 0x{fileLength:X}.",
                        "The declared program-header table is not fully contained in the file.",
                        "Treat the segment map as malformed until its offsets and counts have been verified.", "High");
                }
                else
                {
                    for (int index = 0; index < count; index++)
                    {
                        ulong offset = programHeaderOffset + (ulong)index * programHeaderEntrySize;
                        if (!TryReadAt(stream, offset, minProgramHeaderSize, out byte[] item))
                            break;

                        RawProgramHeader program = ParseProgramHeader(item, is64Bit, bigEndian);
                        rawProgramHeaders.Add(program);

                        if (program.FileSize > 0 &&
                            !RangeInsideFile(program.Offset, program.FileSize, (ulong)fileLength))
                        {
                            Add("UMV-ELF-003", "High", "Segment extends beyond end of file",
                                $"Program header {index}: offset 0x{program.Offset:X}, file size 0x{program.FileSize:X}, file size 0x{fileLength:X}.",
                                "A segment's declared file-backed bytes are not contained in the inspected file.",
                                "Treat the image as truncated or malformed and verify the segment table.", "High");
                        }

                        if (program.Type == PtLoad && program.FileSize > program.MemorySize)
                        {
                            Add("UMV-ELF-004", "High", "Load segment file size exceeds memory size",
                                $"Program header {index}: file size 0x{program.FileSize:X}, memory size 0x{program.MemorySize:X}.",
                                "A load segment declares more file-backed bytes than its total in-memory size.",
                                "Verify the load segment sizes and offsets with an independent ELF parser.", "High");
                        }

                        if (program.Type == PtLoad &&
                            (program.Flags & (PfWrite | PfExecute)) == (PfWrite | PfExecute))
                        {
                            Add("UMV-ELF-001", "Medium", "Loadable segment is writable and executable",
                                $"Program header {index}: flags {FormatPermissions(program.Flags)}.",
                                "A writable and executable load segment can permit code modification followed by execution. Some specialized runtimes legitimately use this layout.",
                                "Review why the segment needs both permissions; separate writable data from executable code where possible.", "High");
                        }

                        if (program.Type == PtGnuStack && (program.Flags & PfExecute) != 0)
                        {
                            Add("UMV-ELF-005", "Medium", "Executable stack is requested",
                                $"PT_GNU_STACK flags {FormatPermissions(program.Flags)}.",
                                "The GNU stack program header requests executable stack memory. This increases the impact of some memory-corruption flaws but is not proof of exploitability.",
                                "Remove executable-stack requirements unless the program demonstrably needs them.", "High");
                        }
                    }
                }
            }
        }

        var rawSections = new List<RawSection>();
        bool sectionTableComplete = false;
        bool sectionTableUsable = sectionHeaderCount > 0 &&
            sectionHeaderOffset != 0 &&
            sectionHeaderEntrySize >= minSectionHeaderSize &&
            sectionHeaderEntrySize <= MaximumEntrySize;

        if (sectionHeaderCount > 0 && !sectionTableUsable)
        {
            Add("UMV-ELF-006", "High", "Section-header table has invalid layout",
                $"Offset 0x{sectionHeaderOffset:X}, entry size {sectionHeaderEntrySize}, count {sectionHeaderCount}.",
                "The ELF section-header table does not have a plausible offset or entry size.",
                "Treat section metadata as incomplete and compare the file with a trusted ELF parser.", "High");
        }
        else if (sectionTableUsable)
        {
            int count = (int)Math.Min(sectionHeaderCount, (ulong)MaximumSections);
            if (sectionHeaderCount > MaximumSections)
                notes.Add($"Section list capped at {MaximumSections} of {sectionHeaderCount} entries.");

            if (!TableFits(sectionHeaderOffset, sectionHeaderEntrySize, sectionHeaderCount, (ulong)fileLength))
            {
                Add("UMV-ELF-006", "High", "Section-header table exceeds end of file",
                    $"Offset 0x{sectionHeaderOffset:X}, entry size {sectionHeaderEntrySize}, declared count {sectionHeaderCount}, parsed cap {count}, file size 0x{fileLength:X}.",
                    "The declared section-header table is not fully contained in the file.",
                    "Treat the section map as malformed until its offsets and counts have been verified.", "High");
            }
            else
            {
                sectionTableComplete = true;
                for (int index = 0; index < count; index++)
                {
                    ulong offset = sectionHeaderOffset + (ulong)index * sectionHeaderEntrySize;
                    if (!TryReadAt(stream, offset, minSectionHeaderSize, out byte[] item))
                        break;

                    RawSection section = ParseSectionHeader(item, is64Bit, bigEndian);
                    rawSections.Add(section);

                    if (section.Type != ShtNoBits && section.Size > 0 &&
                        !RangeInsideFile(section.Offset, section.Size, (ulong)fileLength))
                    {
                        Add("UMV-ELF-007", "High", "Section data extends beyond end of file",
                            $"Section {index}: offset 0x{section.Offset:X}, size 0x{section.Size:X}, file size 0x{fileLength:X}.",
                            "A file-backed section range is not contained in the inspected file.",
                            "Treat the section table as malformed and verify the image with an independent parser.", "High");
                    }

                    if ((section.Flags & (ShfWrite | ShfExecute)) == (ShfWrite | ShfExecute))
                    {
                        Add("UMV-ELF-008", "Medium", "Section is both writable and executable",
                            $"Section {index}: flags 0x{section.Flags:X}.",
                            "A writable and executable section can allow code bytes to be modified and executed. Linkers and specialized runtimes may have legitimate reasons for this layout.",
                            "Review the section's purpose and separate writable data from executable code where practical.", "High");
                    }
                }
            }
        }

        byte[]? sectionNames = null;
        if (sectionNameTableIndex != 0 && sectionNameTableIndex >= sectionHeaderCount)
        {
            Add("UMV-ELF-006", "High", "Section-name-table index exceeds declared section count",
                $"Section-name-table index {sectionNameTableIndex}, declared section count {sectionHeaderCount}.",
                "The ELF header points to a section-name string table outside the declared section table.",
                "Verify e_shstrndx and the declared section count.", "High");
        }
        else if (sectionNameTableIndex != 0)
        {
            RawSection? names = null;
            if (sectionNameTableIndex < (ulong)rawSections.Count)
            {
                names = rawSections[(int)sectionNameTableIndex];
            }
            else if (sectionTableComplete)
            {
                // The display list is capped, but the string-table header can still
                // be read directly when it lies beyond that cap.
                ulong nameHeaderOffset = sectionHeaderOffset +
                    sectionNameTableIndex * sectionHeaderEntrySize;
                if (TryReadAt(stream, nameHeaderOffset, minSectionHeaderSize, out byte[] nameHeader))
                    names = ParseSectionHeader(nameHeader, is64Bit, bigEndian);
            }

            if (names is { Type: 3 } &&
                names.Size <= MaximumStringTableBytes &&
                RangeInsideFile(names.Offset, names.Size, (ulong)fileLength) &&
                TryReadAt(stream, names.Offset, (int)names.Size, out byte[] nameBytes))
            {
                sectionNames = nameBytes;
            }
            else
            {
                notes.Add("ELF section names could not be read safely; generic section labels are shown.");
            }
        }

        DynamicTableInfo dynamicInfo = ReadDynamicTableInfo(stream, fileLength, is64Bit, bigEndian, rawProgramHeaders, notes);
        byte[]? dynamicStrings = TryReadDynamicStringTable(stream, fileLength, rawProgramHeaders, dynamicInfo, notes);
        IReadOnlyList<string> dependencies = ReadDynamicDependencies(dynamicStrings, dynamicInfo, notes);
        List<ElfDynamicSymbolInfo> dynamicSymbols = ReadDynamicSymbolsFromSections(
            stream, fileLength, is64Bit, bigEndian, rawSections, sectionTableComplete,
            sectionHeaderOffset, sectionHeaderEntrySize, sectionHeaderCount, notes);
        if (dynamicSymbols.Count == 0)
            dynamicSymbols = ReadDynamicSymbolsFromProgramHeaders(stream, fileLength, is64Bit, bigEndian,
                rawProgramHeaders, dynamicInfo, dynamicStrings, notes);
        if (dependencies.Count > 0)
            notes.Add($"ELF dynamic dependencies parsed: {dependencies.Count}.");
        if (dynamicSymbols.Count > 0)
            notes.Add($"ELF dynamic symbols parsed: {dynamicSymbols.Count}.");

        List<ElfRelocationInfo> relocations = ReadRelocationsFromSections(
            stream, fileLength, is64Bit, bigEndian, machine,
            rawSections, sectionTableComplete, sectionHeaderOffset,
            sectionHeaderEntrySize, sectionHeaderCount, sectionNames, notes);
        List<ElfRelocationInfo> dynamicRelocations = ReadDynamicRelocations(
            stream, fileLength, is64Bit, bigEndian, machine,
            rawProgramHeaders, dynamicInfo, dynamicStrings, notes);
        foreach (ElfRelocationInfo relocation in dynamicRelocations)
        {
            if (!relocations.Any(existing =>
                existing.Format == relocation.Format &&
                existing.Offset == relocation.Offset &&
                existing.Type == relocation.Type &&
                existing.Symbol == relocation.Symbol))
                relocations.Add(relocation);
            if (relocations.Count >= MaximumRelocations) break;
        }
        if (relocations.Count > 0)
            notes.Add($"ELF relocation entries parsed: {relocations.Count}.");

        var sections = new List<ElfSectionInfo>(rawSections.Count);
        for (int index = 0; index < rawSections.Count; index++)
        {
            RawSection section = rawSections[index];
            string name = ReadSectionName(sectionNames, section.NameOffset);
            if (string.IsNullOrWhiteSpace(name))
                name = index == 0 ? "(null)" : $"section[{index}]";

            sections.Add(new ElfSectionInfo(
                name,
                GetSectionType(section.Type),
                FormatAddress(section.Address, is64Bit),
                FormatAddress(section.Offset, is64Bit),
                FormatAddress(section.Size, is64Bit),
                FormatSectionFlags(section.Flags)));
        }

        bool entryPointInExecutableSegment = rawProgramHeaders.Any(program =>
            program.Type == PtLoad &&
            (program.Flags & PfExecute) != 0 &&
            program.MemorySize > 0 &&
            !AddOverflows(program.VirtualAddress, program.MemorySize) &&
            entryPoint >= program.VirtualAddress &&
            entryPoint < program.VirtualAddress + program.MemorySize);

        if (entryPoint != 0 && fileType is 2 or 3 && !entryPointInExecutableSegment)
        {
            Add("UMV-ELF-009", "Medium", "Entry point is outside executable load segments",
                $"Entry point 0x{entryPoint:X}.",
                "The declared entry point does not fall inside a parsed executable PT_LOAD segment.",
                "Verify the entry point and segment flags. This can also occur when the program-header table is incomplete.", "Medium");
        }

        var programHeaders = rawProgramHeaders.Select(program => new ElfProgramHeaderInfo(
            GetProgramHeaderType(program.Type),
            FormatAddress(program.Offset, is64Bit),
            FormatAddress(program.VirtualAddress, is64Bit),
            FormatAddress(program.FileSize, is64Bit),
            FormatAddress(program.MemorySize, is64Bit),
            FormatPermissions(program.Flags))).ToArray();

        notes.Add($"ELF class: {(is64Bit ? "ELF64" : "ELF32")}; byte order: {endianName}; OS ABI: {osAbi}.");
        notes.Add($"ELF sections parsed: {sections.Count}; program headers parsed: {programHeaders.Length}.");
        notes.Add($"ELF structural review signals: {findings.Count}.");

        return new ElfMetadata(
            is64Bit ? "ELF64" : "ELF32",
            endianName,
            osAbi,
            typeName,
            architecture,
            FormatAddress(entryPoint, is64Bit),
            flags,
            sectionHeaderCount,
            programHeaderCount,
            sections,
            programHeaders,
            findings,
            notes,
            dependencies,
            dynamicSymbols,
            relocations);
    }

    private static RawProgramHeader ParseProgramHeader(byte[] data, bool is64Bit, bool bigEndian)
    {
        if (is64Bit)
        {
            return new RawProgramHeader(
                U32(data, 0, bigEndian),
                U32(data, 4, bigEndian),
                U64(data, 8, bigEndian),
                U64(data, 16, bigEndian),
                U64(data, 32, bigEndian),
                U64(data, 40, bigEndian),
                U64(data, 48, bigEndian));
        }

        return new RawProgramHeader(
            U32(data, 0, bigEndian),
            U32(data, 24, bigEndian),
            U32(data, 4, bigEndian),
            U32(data, 8, bigEndian),
            U32(data, 16, bigEndian),
            U32(data, 20, bigEndian),
            U32(data, 28, bigEndian));
    }

    private static RawSection ParseSectionHeader(byte[] data, bool is64Bit, bool bigEndian)
    {
        if (is64Bit)
        {
            return new RawSection(
                U32(data, 0, bigEndian),
                U32(data, 4, bigEndian),
                U64(data, 8, bigEndian),
                U64(data, 16, bigEndian),
                U64(data, 24, bigEndian),
                U64(data, 32, bigEndian),
                U32(data, 40, bigEndian),
                U32(data, 44, bigEndian),
                U64(data, 48, bigEndian),
                U64(data, 56, bigEndian));
        }

        return new RawSection(
            U32(data, 0, bigEndian),
            U32(data, 4, bigEndian),
            U32(data, 8, bigEndian),
            U32(data, 12, bigEndian),
            U32(data, 16, bigEndian),
            U32(data, 20, bigEndian),
            U32(data, 24, bigEndian),
            U32(data, 28, bigEndian),
            U32(data, 32, bigEndian),
            U32(data, 36, bigEndian));
    }

    private static bool TryReadAt(Stream stream, ulong offset, int length, out byte[] data)
    {
        data = Array.Empty<byte>();
        if (length < 0 || offset > (ulong)stream.Length ||
            (ulong)length > (ulong)stream.Length - offset ||
            offset > long.MaxValue)
        {
            return false;
        }

        stream.Position = (long)offset;
        byte[] buffer = new byte[length];
        int total = 0;
        while (total < length)
        {
            int read = stream.Read(buffer, total, length - total);
            if (read == 0)
                return false;
            total += read;
        }

        data = buffer;
        return true;
    }

    private static bool TableFits(ulong offset, ushort entrySize, ulong count, ulong fileLength)
    {
        if (entrySize == 0 || count > (ulong.MaxValue - offset) / entrySize)
            return false;
        ulong end = offset + count * entrySize;
        return end <= fileLength;
    }

    private static bool RangeInsideFile(ulong offset, ulong size, ulong fileLength) =>
        offset <= fileLength && size <= fileLength - offset;

    private static bool AddOverflows(ulong value, ulong size) => size > ulong.MaxValue - value;

    private static ushort U16(byte[] data, int offset, bool bigEndian) =>
        bigEndian
            ? BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset, 2))
            : BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(offset, 2));

    private static uint U32(byte[] data, int offset, bool bigEndian) =>
        bigEndian
            ? BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(offset, 4))
            : BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset, 4));

    private static ulong U64(byte[] data, int offset, bool bigEndian) =>
        bigEndian
            ? BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(offset, 8))
            : BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(offset, 8));

    private static DynamicTableInfo ReadDynamicTableInfo(
        Stream stream, long fileLength, bool is64Bit, bool bigEndian,
        IReadOnlyList<RawProgramHeader> programHeaders, List<string> notes)
    {
        var needed = new List<ulong>();
        ulong stringTableAddress = 0, stringTableSize = 0;
        ulong symbolTableAddress = 0, symbolEntrySize = 0;
        ulong sysvHashAddress = 0, gnuHashAddress = 0;
        ulong relAddress = 0, relSize = 0, relEntrySize = 0;
        ulong relaAddress = 0, relaSize = 0, relaEntrySize = 0;
        ulong jumpRelAddress = 0, jumpRelSize = 0, pltRelType = 0;
        bool foundDynamicSegment = false;
        int entrySize = is64Bit ? 16 : 8;

        foreach (RawProgramHeader dynamic in programHeaders.Where(item => item.Type == PtDynamic))
        {
            foundDynamicSegment = true;
            if (!RangeInsideFile(dynamic.Offset, dynamic.FileSize, (ulong)fileLength))
            {
                notes.Add("ELF PT_DYNAMIC range is outside the file; dynamic metadata was skipped.");
                continue;
            }

            ulong declaredCount = dynamic.FileSize / (ulong)entrySize;
            ulong count = Math.Min(declaredCount, (ulong)MaximumDynamicEntries);
            if (declaredCount > (ulong)MaximumDynamicEntries)
                notes.Add($"ELF dynamic-entry parsing capped at {MaximumDynamicEntries} entries.");

            bool terminated = false;
            for (ulong index = 0; index < count; index++)
            {
                ulong offset = dynamic.Offset + index * (ulong)entrySize;
                if (!TryReadAt(stream, offset, entrySize, out byte[] entry))
                    break;

                ulong tag = is64Bit ? U64(entry, 0, bigEndian) : U32(entry, 0, bigEndian);
                ulong value = is64Bit ? U64(entry, 8, bigEndian) : U32(entry, 4, bigEndian);
                if (tag == DtNull) { terminated = true; break; }

                switch (tag)
                {
                    case DtNeeded:
                        if (needed.Count < 256) needed.Add(value);
                        break;
                    case DtPltRelSz: jumpRelSize = value; break;
                    case DtHash: sysvHashAddress = value; break;
                    case DtStrTab: stringTableAddress = value; break;
                    case DtSymTab: symbolTableAddress = value; break;
                    case DtStrSz: stringTableSize = value; break;
                    case DtSymEnt: symbolEntrySize = value; break;
                    case DtRel: relAddress = value; break;
                    case DtRelSz: relSize = value; break;
                    case DtRelEnt: relEntrySize = value; break;
                    case DtRela: relaAddress = value; break;
                    case DtRelaSz: relaSize = value; break;
                    case DtRelaEnt: relaEntrySize = value; break;
                    case DtJmpRel: jumpRelAddress = value; break;
                    case DtPltRel: pltRelType = value; break;
                    case DtGnuHash: gnuHashAddress = value; break;
                }
            }

            if (!terminated && declaredCount > 0)
                notes.Add("ELF PT_DYNAMIC has no readable DT_NULL terminator within the bounded entry range.");
            if (dynamic.FileSize % (ulong)entrySize != 0)
                notes.Add("ELF PT_DYNAMIC size is not a multiple of the entry width.");
        }

        if (!foundDynamicSegment)
            notes.Add("ELF PT_DYNAMIC was not present; shared-library dependencies and dynamic symbols may be unavailable.");

        return new DynamicTableInfo(needed, stringTableAddress, stringTableSize,
            symbolTableAddress, symbolEntrySize, sysvHashAddress, gnuHashAddress,
            relAddress, relSize, relEntrySize, relaAddress, relaSize, relaEntrySize,
            jumpRelAddress, jumpRelSize, pltRelType);
    }

    private static byte[]? TryReadDynamicStringTable(
        Stream stream, long fileLength, IReadOnlyList<RawProgramHeader> programHeaders,
        DynamicTableInfo dynamicInfo, List<string> notes)
    {
        if (dynamicInfo.StringTableAddress == 0 || dynamicInfo.StringTableSize == 0)
            return null;
        if (dynamicInfo.StringTableSize > MaximumStringTableBytes || dynamicInfo.StringTableSize > int.MaxValue)
        {
            notes.Add("ELF dynamic string table exceeds the 4 MiB parsing limit.");
            return null;
        }

        if (!TryMapVirtualRange(dynamicInfo.StringTableAddress, dynamicInfo.StringTableSize,
                programHeaders, (ulong)fileLength, out ulong offset) ||
            !TryReadAt(stream, offset, (int)dynamicInfo.StringTableSize, out byte[] strings))
        {
            notes.Add("ELF dynamic string table could not be mapped to file-backed PT_LOAD bytes.");
            return null;
        }
        return strings;
    }

    private static IReadOnlyList<string> ReadDynamicDependencies(
        byte[]? dynamicStrings, DynamicTableInfo dynamicInfo, List<string> notes)
    {
        if (dynamicInfo.NeededOffsets.Count == 0) return Array.Empty<string>();
        if (dynamicStrings is null)
        {
            notes.Add("ELF DT_NEEDED entries were found, but their dynamic string table was unavailable.");
            return Array.Empty<string>();
        }

        var dependencies = new List<string>();
        foreach (ulong nameOffset in dynamicInfo.NeededOffsets)
        {
            string name = ReadDynamicString(dynamicStrings, nameOffset);
            if (string.IsNullOrWhiteSpace(name))
            {
                notes.Add($"ELF DT_NEEDED string offset 0x{nameOffset:X} is outside the dynamic string table or is empty.");
                continue;
            }
            if (!dependencies.Contains(name, StringComparer.Ordinal)) dependencies.Add(name);
        }
        return dependencies;
    }

    private static List<ElfDynamicSymbolInfo> ReadDynamicSymbolsFromSections(
        Stream stream, long fileLength, bool is64Bit, bool bigEndian,
        IReadOnlyList<RawSection> sections, bool sectionTableComplete,
        ulong sectionHeaderOffset, ushort sectionHeaderEntrySize, ulong declaredSectionCount,
        List<string> notes)
    {
        foreach (RawSection symbolTable in sections)
        {
            if (symbolTable.Type != 11) continue; // SHT_DYNSYM
            if (!TryReadSectionByIndex(stream, symbolTable.Link, is64Bit, bigEndian, sections,
                    sectionTableComplete, sectionHeaderOffset, sectionHeaderEntrySize,
                    declaredSectionCount, out RawSection stringSection))
            {
                notes.Add("ELF SHT_DYNSYM references a string-table section that could not be read safely.");
                continue;
            }

            if (stringSection.Type != 3 || stringSection.Size == 0 ||
                stringSection.Size > MaximumStringTableBytes ||
                !RangeInsideFile(stringSection.Offset, stringSection.Size, (ulong)fileLength) ||
                !TryReadAt(stream, stringSection.Offset, (int)stringSection.Size, out byte[] strings))
            {
                notes.Add("ELF SHT_DYNSYM string table is invalid or exceeds the 4 MiB limit.");
                continue;
            }

            List<ElfDynamicSymbolInfo> symbols = ReadSymbolEntries(
                stream, fileLength, is64Bit, bigEndian, symbolTable.Offset,
                symbolTable.Size, symbolTable.EntrySize, strings, notes);
            if (symbols.Count > 0) return symbols;
        }
        return new List<ElfDynamicSymbolInfo>();
    }

    private static List<ElfRelocationInfo> ReadRelocationsFromSections(
        Stream stream,
        long fileLength,
        bool is64Bit,
        bool bigEndian,
        ushort machine,
        IReadOnlyList<RawSection> sections,
        bool sectionTableComplete,
        ulong sectionHeaderOffset,
        ushort sectionHeaderEntrySize,
        ulong declaredSectionCount,
        byte[]? sectionNames,
        List<string> notes)
    {
        var relocations = new List<ElfRelocationInfo>();
        if (!sectionTableComplete || sections.Count == 0)
            return relocations;

        bool symbolTableWarningAdded = false;
        bool invalidSymbolIndexWarningAdded = false;

        for (int sectionIndex = 0; sectionIndex < sections.Count; sectionIndex++)
        {
            RawSection relocationSection = sections[sectionIndex];
            bool isRela = relocationSection.Type == ShtRela;
            if (relocationSection.Type is not (ShtRel or ShtRela))
                continue;

            ulong minimumEntrySize = is64Bit
                ? (isRela ? 24UL : 16UL)
                : (isRela ? 12UL : 8UL);
            if (relocationSection.EntrySize < minimumEntrySize ||
                relocationSection.EntrySize > MaximumEntrySize)
            {
                notes.Add($"ELF relocation section {sectionIndex} has an invalid entry size ({relocationSection.EntrySize}).");
                continue;
            }
            if (relocationSection.Size == 0)
                continue;
            if (!RangeInsideFile(relocationSection.Offset, relocationSection.Size, (ulong)fileLength))
            {
                notes.Add($"ELF relocation section {sectionIndex} extends beyond the file.");
                continue;
            }
            if (relocationSection.Size % relocationSection.EntrySize != 0)
                notes.Add($"ELF relocation section {sectionIndex} size is not a multiple of its entry size.");

            ulong declaredRelocationCount = relocationSection.Size / relocationSection.EntrySize;
            int availableDisplay = MaximumRelocations - relocations.Count;
            if (availableDisplay <= 0)
            {
                notes.Add($"ELF relocation display capped at {MaximumRelocations} entries.");
                break;
            }

            int displayCount = (int)Math.Min(declaredRelocationCount, (ulong)availableDisplay);
            if (declaredRelocationCount > (ulong)displayCount)
                notes.Add($"ELF relocation section {sectionIndex} display capped at {displayCount} of {declaredRelocationCount} entries.");

            byte[]? symbolStrings = null;
            RawSection symbolTable = default!;
            ulong symbolCount = 0;
            ulong symbolEntrySize = 0;
            bool symbolTableUsable =
                TryReadSectionByIndex(stream, relocationSection.Link, is64Bit, bigEndian, sections,
                    sectionTableComplete, sectionHeaderOffset, sectionHeaderEntrySize,
                    declaredSectionCount, out symbolTable) &&
                (symbolTable.Type is ShtSymTab or ShtDynSym);

            if (symbolTableUsable)
            {
                ulong minimumSymbolSize = is64Bit ? 24UL : 16UL;
                symbolEntrySize = symbolTable.EntrySize;
                symbolCount = symbolEntrySize == 0 ? 0 : symbolTable.Size / symbolEntrySize;
                symbolTableUsable =
                    symbolEntrySize >= minimumSymbolSize &&
                    symbolEntrySize <= MaximumEntrySize &&
                    symbolTable.Size % symbolEntrySize == 0 &&
                    RangeInsideFile(symbolTable.Offset, symbolTable.Size, (ulong)fileLength);

                if (symbolTableUsable &&
                    TryReadSectionByIndex(stream, symbolTable.Link, is64Bit, bigEndian, sections,
                        sectionTableComplete, sectionHeaderOffset, sectionHeaderEntrySize,
                        declaredSectionCount, out RawSection stringsSection) &&
                    stringsSection.Type == ShtStrTab &&
                    stringsSection.Size <= MaximumStringTableBytes &&
                    RangeInsideFile(stringsSection.Offset, stringsSection.Size, (ulong)fileLength) &&
                    TryReadAt(stream, stringsSection.Offset, checked((int)stringsSection.Size), out byte[] loadedSymbolStrings))
                {
                    symbolStrings = loadedSymbolStrings;
                }
                else
                {
                    symbolTableUsable = false;
                }
            }

            if (!symbolTableUsable && !symbolTableWarningAdded)
            {
                notes.Add("At least one ELF relocation section could not resolve its linked symbol/string tables; relocation rows are retained with unresolved symbol names.");
                symbolTableWarningAdded = true;
            }

            string relocationName = ReadSectionName(sectionNames, relocationSection.NameOffset);
            if (string.IsNullOrWhiteSpace(relocationName))
                relocationName = $"section[{sectionIndex}]";

            string targetName = "—";
            if (relocationSection.Info != 0)
            {
                if (TryReadSectionByIndex(stream, relocationSection.Info, is64Bit, bigEndian, sections,
                        sectionTableComplete, sectionHeaderOffset, sectionHeaderEntrySize,
                        declaredSectionCount, out RawSection targetSection))
                {
                    targetName = ReadSectionName(sectionNames, targetSection.NameOffset);
                    if (string.IsNullOrWhiteSpace(targetName))
                        targetName = $"section[{relocationSection.Info}]";
                }
                else
                {
                    targetName = $"invalid section #{relocationSection.Info}";
                    notes.Add($"ELF relocation section {sectionIndex} references an invalid target section index ({relocationSection.Info}).");
                }
            }

            for (int relocationIndex = 0; relocationIndex < displayCount; relocationIndex++)
            {
                ulong entryOffset = relocationSection.Offset +
                    (ulong)relocationIndex * relocationSection.EntrySize;
                int fixedSize = (int)minimumEntrySize;
                if (!TryReadAt(stream, entryOffset, fixedSize, out byte[] entry))
                {
                    notes.Add($"ELF relocation section {sectionIndex} could not be read completely.");
                    break;
                }

                ulong offset;
                ulong symbolIndex;
                uint type;
                string addend;
                if (is64Bit)
                {
                    offset = U64(entry, 0, bigEndian);
                    ulong info = U64(entry, 8, bigEndian);
                    symbolIndex = info >> 32;
                    type = (uint)info;
                    addend = isRela
                        ? unchecked((long)U64(entry, 16, bigEndian)).ToString(System.Globalization.CultureInfo.InvariantCulture)
                        : "In-place";
                }
                else
                {
                    offset = U32(entry, 0, bigEndian);
                    uint info = U32(entry, 4, bigEndian);
                    symbolIndex = info >> 8;
                    type = info & 0xFF;
                    addend = isRela
                        ? unchecked((int)U32(entry, 8, bigEndian)).ToString(System.Globalization.CultureInfo.InvariantCulture)
                        : "In-place";
                }

                string symbolName = "—";
                if (symbolIndex != 0)
                {
                    if (!symbolTableUsable || symbolStrings is null)
                    {
                        symbolName = $"<unresolved symbol #{symbolIndex}>";
                    }
                    else if (symbolIndex >= symbolCount ||
                             symbolIndex > (ulong.MaxValue - symbolTable.Offset) / symbolEntrySize)
                    {
                        symbolName = $"<invalid symbol #{symbolIndex}>";
                        if (!invalidSymbolIndexWarningAdded)
                        {
                            notes.Add("At least one ELF relocation references a symbol index outside its linked symbol table.");
                            invalidSymbolIndexWarningAdded = true;
                        }
                    }
                    else
                    {
                        ulong symbolOffset = symbolTable.Offset + symbolIndex * symbolEntrySize;
                        int symbolRecordSize = is64Bit ? 24 : 16;
                        if (TryReadAt(stream, symbolOffset, symbolRecordSize, out byte[] symbolEntry))
                        {
                            uint nameOffset = U32(symbolEntry, 0, bigEndian);
                            symbolName = ReadDynamicString(symbolStrings, nameOffset);
                            if (string.IsNullOrEmpty(symbolName))
                                symbolName = $"<anonymous symbol #{symbolIndex}>";
                        }
                        else
                        {
                            symbolName = $"<unreadable symbol #{symbolIndex}>";
                        }
                    }
                }

                relocations.Add(new ElfRelocationInfo(
                    relocationName,
                    targetName,
                    isRela ? "RELA" : "REL",
                    FormatAddress(offset, is64Bit),
                    GetRelocationTypeName(machine, type),
                    symbolName,
                    addend));
            }
        }

        return relocations;
    }

    private static List<ElfRelocationInfo> ReadDynamicRelocations(
        Stream stream, long fileLength, bool is64Bit, bool bigEndian, ushort machine,
        IReadOnlyList<RawProgramHeader> programHeaders, DynamicTableInfo dynamicInfo,
        byte[]? dynamicStrings, List<string> notes)
    {
        var result = new List<ElfRelocationInfo>();

        void ReadTable(ulong address, ulong size, ulong declaredEntrySize, bool isRela, string tableName)
        {
            if (address == 0 || size == 0) return;
            ulong minimumEntrySize = (ulong)(is64Bit ? (isRela ? 24 : 16) : (isRela ? 12 : 8));
            ulong entrySize = declaredEntrySize == 0 ? minimumEntrySize : declaredEntrySize;
            if (entrySize < minimumEntrySize || entrySize > MaximumEntrySize || size % entrySize != 0)
            {
                notes.Add($"ELF dynamic relocation table {tableName} has an invalid entry width or size.");
                return;
            }
            if (!TryMapVirtualRange(address, size, programHeaders, (ulong)fileLength, out ulong fileOffset))
            {
                notes.Add($"ELF dynamic relocation table {tableName} cannot be mapped to file-backed PT_LOAD bytes.");
                return;
            }

            ulong declaredCount = size / entrySize;
            int available = MaximumRelocations - result.Count;
            if (available <= 0) return;
            int count = (int)Math.Min(declaredCount, (ulong)available);
            if ((ulong)count < declaredCount)
                notes.Add($"ELF dynamic relocation table {tableName} display capped at {count} of {declaredCount} entries.");

            for (int index = 0; index < count; index++)
            {
                ulong currentOffset = fileOffset + (ulong)index * entrySize;
                if (!TryReadAt(stream, currentOffset, (int)minimumEntrySize, out byte[] entry))
                {
                    notes.Add($"ELF dynamic relocation table {tableName} could not be read completely.");
                    break;
                }

                ulong relocationOffset;
                ulong symbolIndex;
                uint relocationType;
                string addend;
                if (is64Bit)
                {
                    relocationOffset = U64(entry, 0, bigEndian);
                    ulong info = U64(entry, 8, bigEndian);
                    symbolIndex = info >> 32;
                    relocationType = (uint)info;
                    addend = isRela
                        ? unchecked((long)U64(entry, 16, bigEndian)).ToString(System.Globalization.CultureInfo.InvariantCulture)
                        : "In-place";
                }
                else
                {
                    relocationOffset = U32(entry, 0, bigEndian);
                    uint info = U32(entry, 4, bigEndian);
                    symbolIndex = info >> 8;
                    relocationType = info & 0xFF;
                    addend = isRela
                        ? unchecked((int)U32(entry, 8, bigEndian)).ToString(System.Globalization.CultureInfo.InvariantCulture)
                        : "In-place";
                }

                string symbolName = "—";
                if (symbolIndex != 0)
                {
                    ulong symbolSize = (ulong)(is64Bit ? 24 : 16);
                    if (dynamicStrings is null || dynamicInfo.SymbolTableAddress == 0 ||
                        dynamicInfo.SymbolEntrySize < symbolSize ||
                        dynamicInfo.SymbolEntrySize > MaximumEntrySize ||
                        symbolIndex > (ulong.MaxValue - dynamicInfo.SymbolTableAddress) / dynamicInfo.SymbolEntrySize ||
                        !TryMapVirtualRange(dynamicInfo.SymbolTableAddress + symbolIndex * dynamicInfo.SymbolEntrySize,
                            symbolSize, programHeaders, (ulong)fileLength, out ulong symbolFileOffset) ||
                        !TryReadAt(stream, symbolFileOffset, (int)symbolSize, out byte[] symbolEntry))
                    {
                        symbolName = $"<unresolved symbol #{symbolIndex}>";
                    }
                    else
                    {
                        uint nameOffset = U32(symbolEntry, 0, bigEndian);
                        symbolName = ReadDynamicString(dynamicStrings, nameOffset);
                        if (string.IsNullOrEmpty(symbolName))
                            symbolName = $"<anonymous symbol #{symbolIndex}>";
                    }
                }

                result.Add(new ElfRelocationInfo(
                    tableName, "—", isRela ? "RELA" : "REL",
                    FormatAddress(relocationOffset, is64Bit),
                    GetRelocationTypeName(machine, relocationType), symbolName, addend));
            }
        }

        ReadTable(dynamicInfo.RelAddress, dynamicInfo.RelSize, dynamicInfo.RelEntrySize, false, "DT_REL");
        ReadTable(dynamicInfo.RelaAddress, dynamicInfo.RelaSize, dynamicInfo.RelaEntrySize, true, "DT_RELA");
        if (dynamicInfo.JumpRelAddress != 0 && dynamicInfo.JumpRelSize != 0)
        {
            if (dynamicInfo.PltRelType == DtRel)
                ReadTable(dynamicInfo.JumpRelAddress, dynamicInfo.JumpRelSize, dynamicInfo.RelEntrySize, false, "DT_JMPREL");
            else if (dynamicInfo.PltRelType == DtRela)
                ReadTable(dynamicInfo.JumpRelAddress, dynamicInfo.JumpRelSize, dynamicInfo.RelaEntrySize, true, "DT_JMPREL");
            else
                notes.Add("ELF DT_JMPREL was present, but DT_PLTREL did not identify REL or RELA; PLT relocations were skipped.");
        }
        return result;
    }

    private static string GetRelocationTypeName(ushort machine, uint type)
    {
        string? name = machine switch
        {
            3 => type switch
            {
                0 => "R_386_NONE", 1 => "R_386_32", 2 => "R_386_PC32",
                3 => "R_386_GOT32", 4 => "R_386_PLT32", 5 => "R_386_COPY",
                6 => "R_386_GLOB_DAT", 7 => "R_386_JMP_SLOT", 8 => "R_386_RELATIVE",
                9 => "R_386_GOTOFF", 10 => "R_386_GOTPC", 14 => "R_386_16",
                15 => "R_386_PC16", 20 => "R_386_8", 21 => "R_386_PC8",
                _ => null
            },
            62 => type switch
            {
                0 => "R_X86_64_NONE", 1 => "R_X86_64_64", 2 => "R_X86_64_PC32",
                3 => "R_X86_64_GOT32", 4 => "R_X86_64_PLT32", 5 => "R_X86_64_COPY",
                6 => "R_X86_64_GLOB_DAT", 7 => "R_X86_64_JUMP_SLOT", 8 => "R_X86_64_RELATIVE",
                9 => "R_X86_64_GOTPCREL", 10 => "R_X86_64_32", 11 => "R_X86_64_32S",
                12 => "R_X86_64_16", 13 => "R_X86_64_PC16", 14 => "R_X86_64_8",
                15 => "R_X86_64_PC8", 16 => "R_X86_64_DTPMOD64", 17 => "R_X86_64_DTPOFF64",
                18 => "R_X86_64_TPOFF64", 24 => "R_X86_64_PC64",
                41 => "R_X86_64_GOTPCRELX", 42 => "R_X86_64_REX_GOTPCRELX",
                _ => null
            },
            40 => type switch
            {
                0 => "R_ARM_NONE", 2 => "R_ARM_ABS32", 3 => "R_ARM_REL32",
                10 => "R_ARM_THM_CALL", 21 => "R_ARM_GLOB_DAT",
                22 => "R_ARM_JUMP_SLOT", 23 => "R_ARM_RELATIVE",
                28 => "R_ARM_CALL", 29 => "R_ARM_JUMP24", 30 => "R_ARM_THM_JUMP24",
                _ => null
            },
            183 => type switch
            {
                0 => "R_AARCH64_NONE", 257 => "R_AARCH64_ABS64", 258 => "R_AARCH64_ABS32",
                259 => "R_AARCH64_ABS16", 260 => "R_AARCH64_PREL64", 261 => "R_AARCH64_PREL32",
                262 => "R_AARCH64_PREL16", 275 => "R_AARCH64_ADR_PREL_PG_HI21",
                277 => "R_AARCH64_ADD_ABS_LO12_NC", 282 => "R_AARCH64_JUMP26",
                283 => "R_AARCH64_CALL26", 1024 => "R_AARCH64_COPY",
                1025 => "R_AARCH64_GLOB_DAT", 1026 => "R_AARCH64_JUMP_SLOT",
                1027 => "R_AARCH64_RELATIVE", _ => null
            },
            243 => type switch
            {
                0 => "R_RISCV_NONE", 1 => "R_RISCV_32", 2 => "R_RISCV_64",
                3 => "R_RISCV_RELATIVE", 16 => "R_RISCV_BRANCH", 17 => "R_RISCV_JAL",
                18 => "R_RISCV_CALL", 19 => "R_RISCV_CALL_PLT",
                20 => "R_RISCV_GOT_HI20", 21 => "R_RISCV_TLS_GOT_HI20",
                _ => null
            },
            _ => null
        };
        return name ?? $"TYPE_{type} (0x{type:X})";
    }

    private static bool TryReadSectionByIndex(
        Stream stream, uint index, bool is64Bit, bool bigEndian,
        IReadOnlyList<RawSection> parsedSections, bool sectionTableComplete,
        ulong sectionHeaderOffset, ushort sectionHeaderEntrySize, ulong declaredSectionCount,
        out RawSection section)
    {
        section = default!;
        if (index >= declaredSectionCount) return false;
        if (index < parsedSections.Count)
        {
            section = parsedSections[(int)index];
            return true;
        }
        if (!sectionTableComplete || sectionHeaderEntrySize == 0 ||
            index > (ulong.MaxValue - sectionHeaderOffset) / sectionHeaderEntrySize)
            return false;

        ulong offset = sectionHeaderOffset + (ulong)index * sectionHeaderEntrySize;
        int minimumSize = is64Bit ? 64 : 40;
        if (!TryReadAt(stream, offset, minimumSize, out byte[] data)) return false;
        section = ParseSectionHeader(data, is64Bit, bigEndian);
        return true;
    }

    private static List<ElfDynamicSymbolInfo> ReadDynamicSymbolsFromProgramHeaders(
        Stream stream, long fileLength, bool is64Bit, bool bigEndian,
        IReadOnlyList<RawProgramHeader> programHeaders, DynamicTableInfo dynamicInfo,
        byte[]? dynamicStrings, List<string> notes)
    {
        if (dynamicInfo.SymbolTableAddress == 0 || dynamicInfo.SymbolEntrySize == 0)
            return new List<ElfDynamicSymbolInfo>();
        if (dynamicStrings is null)
        {
            notes.Add("ELF dynamic symbols could not be decoded because DT_STRTAB was unavailable.");
            return new List<ElfDynamicSymbolInfo>();
        }

        ulong minimumSymbolSize = (ulong)(is64Bit ? 24 : 16);
        if (dynamicInfo.SymbolEntrySize < minimumSymbolSize || dynamicInfo.SymbolEntrySize > MaximumEntrySize)
        {
            notes.Add("ELF DT_SYMENT has an invalid entry size; dynamic symbols were skipped.");
            return new List<ElfDynamicSymbolInfo>();
        }

        ulong symbolCount = 0;
        if (dynamicInfo.SysvHashAddress != 0 &&
            TryMapVirtualRange(dynamicInfo.SysvHashAddress, 8, programHeaders, (ulong)fileLength, out ulong hashOffset) &&
            TryReadAt(stream, hashOffset, 8, out byte[] hashHeader))
        {
            symbolCount = U32(hashHeader, 4, bigEndian); // SysV DT_HASH nchain.
        }
        else if (dynamicInfo.GnuHashAddress != 0)
        {
            _ = TryGetGnuHashSymbolCount(stream, fileLength, is64Bit, bigEndian,
                programHeaders, dynamicInfo.GnuHashAddress, out symbolCount);
        }

        if (symbolCount == 0)
        {
            notes.Add("ELF dynamic symbol table was found, but its symbol count could not be established from DT_HASH or DT_GNU_HASH.");
            return new List<ElfDynamicSymbolInfo>();
        }
        if (symbolCount > MaximumHashTraversal)
        {
            notes.Add($"ELF dynamic symbol count {symbolCount} exceeds the bounded hash traversal limit.");
            symbolCount = MaximumHashTraversal;
        }

        ulong displayCount = Math.Min(symbolCount, (ulong)MaximumDynamicSymbols);
        ulong tableBytes = displayCount * dynamicInfo.SymbolEntrySize;
        if (!TryMapVirtualRange(dynamicInfo.SymbolTableAddress, tableBytes,
                programHeaders, (ulong)fileLength, out ulong symbolOffset))
        {
            notes.Add("ELF dynamic symbol table could not be mapped to file-backed PT_LOAD bytes.");
            return new List<ElfDynamicSymbolInfo>();
        }
        if (symbolCount > (ulong)MaximumDynamicSymbols)
            notes.Add($"ELF dynamic symbols capped at {MaximumDynamicSymbols} of {symbolCount} entries.");

        return ReadSymbolEntries(stream, fileLength, is64Bit, bigEndian, symbolOffset,
            tableBytes, dynamicInfo.SymbolEntrySize, dynamicStrings, notes);
    }

    private static bool TryGetGnuHashSymbolCount(
        Stream stream, long fileLength, bool is64Bit, bool bigEndian,
        IReadOnlyList<RawProgramHeader> programHeaders, ulong hashAddress, out ulong symbolCount)
    {
        symbolCount = 0;
        if (!TryMapVirtualRange(hashAddress, 16, programHeaders, (ulong)fileLength, out ulong headerOffset) ||
            !TryReadAt(stream, headerOffset, 16, out byte[] header))
            return false;

        uint bucketCount = U32(header, 0, bigEndian);
        uint firstHashedSymbol = U32(header, 4, bigEndian);
        uint bloomCount = U32(header, 8, bigEndian);
        if (bucketCount > MaximumHashTraversal || bloomCount > MaximumHashTraversal) return false;

        if (AddOverflows(hashAddress, 16)) return false;
        ulong bloomBytes = (ulong)bloomCount * (ulong)(is64Bit ? 8 : 4);
        ulong bucketAddress = hashAddress + 16;
        if (AddOverflows(bucketAddress, bloomBytes)) return false;
        bucketAddress += bloomBytes;
        ulong bucketBytes = (ulong)bucketCount * 4;
        if (AddOverflows(bucketAddress, bucketBytes)) return false;
        ulong chainAddress = bucketAddress + bucketBytes;

        uint maximumSymbol = firstHashedSymbol;
        bool hasBucketSymbol = false;
        int chainReads = 0;
        for (uint bucketIndex = 0; bucketIndex < bucketCount; bucketIndex++)
        {
            ulong bucketEntryAddress = bucketAddress + (ulong)bucketIndex * 4;
            if (!TryMapVirtualRange(bucketEntryAddress, 4, programHeaders, (ulong)fileLength, out ulong bucketOffset) ||
                !TryReadAt(stream, bucketOffset, 4, out byte[] bucketData))
                return false;

            uint symbolIndex = U32(bucketData, 0, bigEndian);
            if (symbolIndex < firstHashedSymbol) continue;
            hasBucketSymbol = true;
            while (chainReads < MaximumHashTraversal)
            {
                ulong chainIndex = (ulong)(symbolIndex - firstHashedSymbol);
                if (chainIndex > (ulong.MaxValue - chainAddress) / 4) return false;
                ulong chainEntryAddress = chainAddress + chainIndex * 4;
                if (!TryMapVirtualRange(chainEntryAddress, 4, programHeaders, (ulong)fileLength, out ulong chainOffset) ||
                    !TryReadAt(stream, chainOffset, 4, out byte[] chainData))
                    return false;

                chainReads++;
                maximumSymbol = Math.Max(maximumSymbol, symbolIndex);
                uint chainValue = U32(chainData, 0, bigEndian);
                if ((chainValue & 1) != 0) break;
                if (symbolIndex == uint.MaxValue) return false;
                symbolIndex++;
            }
            if (chainReads >= MaximumHashTraversal) return false;
        }

        symbolCount = hasBucketSymbol ? (ulong)maximumSymbol + 1 : firstHashedSymbol;
        return symbolCount > 0;
    }

    private static List<ElfDynamicSymbolInfo> ReadSymbolEntries(
        Stream stream, long fileLength, bool is64Bit, bool bigEndian,
        ulong tableOffset, ulong tableSize, ulong entrySize, byte[] strings, List<string> notes)
    {
        var symbols = new List<ElfDynamicSymbolInfo>();
        int minimumSize = is64Bit ? 24 : 16;
        if (entrySize < (ulong)minimumSize || entrySize > MaximumEntrySize ||
            tableSize == 0 || !RangeInsideFile(tableOffset, tableSize, (ulong)fileLength))
        {
            notes.Add("ELF dynamic symbol table has invalid bounds or entry width.");
            return symbols;
        }

        ulong declaredCount = tableSize / entrySize;
        if (tableSize % entrySize != 0)
            notes.Add("ELF dynamic symbol table size is not a multiple of its entry width.");
        ulong count = Math.Min(declaredCount, (ulong)MaximumDynamicSymbols);
        if (declaredCount > (ulong)MaximumDynamicSymbols)
            notes.Add($"ELF dynamic symbols capped at {MaximumDynamicSymbols} of {declaredCount} entries.");

        for (ulong index = 0; index < count; index++)
        {
            ulong offset = tableOffset + index * entrySize;
            if (!TryReadAt(stream, offset, minimumSize, out byte[] entry)) break;

            uint nameOffset = U32(entry, 0, bigEndian);
            byte info, other;
            ushort sectionIndex;
            ulong value, size;
            if (is64Bit)
            {
                info = entry[4]; other = entry[5]; sectionIndex = U16(entry, 6, bigEndian);
                value = U64(entry, 8, bigEndian); size = U64(entry, 16, bigEndian);
            }
            else
            {
                value = U32(entry, 4, bigEndian); size = U32(entry, 8, bigEndian);
                info = entry[12]; other = entry[13]; sectionIndex = U16(entry, 14, bigEndian);
            }

            string name = ReadDynamicString(strings, nameOffset);
            if (string.IsNullOrEmpty(name)) continue;
            symbols.Add(new ElfDynamicSymbolInfo(name, GetSymbolBinding((byte)(info >> 4)),
                GetSymbolType((byte)(info & 0x0F)), GetSymbolVisibility((byte)(other & 0x03)),
                GetSymbolSection(sectionIndex), FormatAddress(value, is64Bit), FormatAddress(size, is64Bit)));
        }
        return symbols;
    }

    private static bool TryMapVirtualRange(
        ulong address, ulong size, IReadOnlyList<RawProgramHeader> programHeaders,
        ulong fileLength, out ulong fileOffset)
    {
        fileOffset = 0;
        foreach (RawProgramHeader segment in programHeaders)
        {
            if (segment.Type != PtLoad || address < segment.VirtualAddress) continue;
            ulong delta = address - segment.VirtualAddress;
            if (delta > segment.FileSize || size > segment.FileSize - delta ||
                AddOverflows(segment.Offset, delta)) continue;
            ulong candidate = segment.Offset + delta;
            if (!RangeInsideFile(candidate, size, fileLength)) continue;
            fileOffset = candidate;
            return true;
        }
        return false;
    }

    private static string ReadDynamicString(byte[] table, ulong offset)
    {
        if (offset >= (ulong)table.Length) return string.Empty;
        int start = (int)offset, end = (int)offset;
        int maximumEnd = Math.Min(table.Length, start + 512);
        while (end < maximumEnd && table[end] != 0) end++;
        return Encoding.UTF8.GetString(table, start, end - start);
    }

    private static string GetSymbolBinding(byte binding) => binding switch
    {
        0 => "LOCAL", 1 => "GLOBAL", 2 => "WEAK", 10 => "GNU_UNIQUE",
        _ => $"BIND_{binding}"
    };

    private static string GetSymbolType(byte type) => type switch
    {
        0 => "NOTYPE", 1 => "OBJECT", 2 => "FUNC", 3 => "SECTION", 4 => "FILE",
        5 => "COMMON", 6 => "TLS", 10 => "GNU_IFUNC", _ => $"TYPE_{type}"
    };

    private static string GetSymbolVisibility(byte visibility) => visibility switch
    {
        0 => "DEFAULT", 1 => "INTERNAL", 2 => "HIDDEN", 3 => "PROTECTED",
        _ => $"VIS_{visibility}"
    };

    private static string GetSymbolSection(ushort sectionIndex) => sectionIndex switch
    {
        0 => "UND", 0xFFF1 => "ABS", 0xFFF2 => "COMMON",
        >= 0xFF00 => $"SPECIAL_{sectionIndex:X4}",
        _ => sectionIndex.ToString(System.Globalization.CultureInfo.InvariantCulture)
    };

    private static string ReadSectionName(byte[]? table, uint offset)
    {
        if (table is null || offset >= table.Length)
            return string.Empty;

        int start = (int)offset;
        int end = start;
        int maxEnd = Math.Min(table.Length, start + 512);
        while (end < maxEnd && table[end] != 0)
            end++;
        return Encoding.UTF8.GetString(table, start, end - start);
    }

    private static string GetArchitecture(ushort machine, bool is64Bit) => machine switch
    {
        3 => "x86 (32-bit)",
        8 => "MIPS (32-bit)",
        20 => "PowerPC (32-bit)",
        21 => "PowerPC64 (64-bit)",
        22 => "s390 (32-bit)",
        40 => "ARM (32-bit)",
        43 => "SPARC v9 (64-bit)",
        62 => "x64 (64-bit)",
        183 => "AArch64 (64-bit)",
        243 => "RISC-V",
        _ => $"ELF machine {machine} ({(is64Bit ? "64-bit" : "32-bit")})"
    };

    private static string GetOsAbi(byte value) => value switch
    {
        0 => "System V",
        3 => "Linux",
        6 => "Solaris",
        9 => "FreeBSD",
        12 => "OpenBSD",
        _ => $"OS ABI {value}"
    };

    private static string GetFileType(ushort value) => value switch
    {
        0 => "Unknown (ET_NONE)",
        1 => "Relocatable object (ET_REL)",
        2 => "Executable (ET_EXEC)",
        3 => "Shared object / PIE (ET_DYN)",
        4 => "Core dump (ET_CORE)",
        _ => $"ELF type {value}"
    };

    private static string GetSectionType(uint value) => value switch
    {
        0 => "NULL",
        1 => "PROGBITS",
        2 => "SYMTAB",
        3 => "STRTAB",
        4 => "RELA",
        5 => "HASH",
        6 => "DYNAMIC",
        7 => "NOTE",
        8 => "NOBITS",
        9 => "REL",
        11 => "DYNSYM",
        14 => "INIT_ARRAY",
        15 => "FINI_ARRAY",
        16 => "PREINIT_ARRAY",
        17 => "GROUP",
        18 => "SYMTAB_SHNDX",
        _ => $"TYPE_{value}"
    };

    private static string GetProgramHeaderType(uint value) => value switch
    {
        0 => "NULL",
        1 => "LOAD",
        2 => "DYNAMIC",
        3 => "INTERP",
        4 => "NOTE",
        5 => "SHLIB",
        6 => "PHDR",
        7 => "TLS",
        0x6474E550 => "GNU_EH_FRAME",
        0x6474E551 => "GNU_STACK",
        0x6474E552 => "GNU_RELRO",
        _ => $"TYPE_{value}"
    };

    private static string FormatSectionFlags(ulong flags)
    {
        var parts = new List<string>();
        if ((flags & ShfWrite) != 0) parts.Add("W");
        if ((flags & 0x2) != 0) parts.Add("A");
        if ((flags & ShfExecute) != 0) parts.Add("X");
        if ((flags & 0x10) != 0) parts.Add("M");
        if ((flags & 0x20) != 0) parts.Add("S");
        return parts.Count == 0 ? "—" : string.Join(" ", parts);
    }

    private static string FormatPermissions(uint flags)
    {
        var parts = new List<string>();
        if ((flags & 4) != 0) parts.Add("R");
        if ((flags & PfWrite) != 0) parts.Add("W");
        if ((flags & PfExecute) != 0) parts.Add("X");
        return parts.Count == 0 ? "—" : string.Join(" ", parts);
    }

    private static string FormatAddress(ulong value, bool is64Bit) =>
        is64Bit ? $"0x{value:X16}" : $"0x{value:X8}";
}
