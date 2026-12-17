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
    private const uint PtLoad = 1;
    private const uint PtGnuStack = 0x6474E551;
    private const uint PfExecute = 1;
    private const uint PfWrite = 2;
    private const uint ShfWrite = 1;
    private const uint ShfExecute = 4;
    private const uint ShtNoBits = 8;

    private sealed record RawSection(
        uint NameOffset, uint Type, ulong Flags, ulong Address,
        ulong Offset, ulong Size, uint Link, uint Info, ulong Alignment, ulong EntrySize);

    private sealed record RawProgramHeader(
        uint Type, uint Flags, ulong Offset, ulong VirtualAddress,
        ulong FileSize, ulong MemorySize, ulong Alignment);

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
            notes);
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
