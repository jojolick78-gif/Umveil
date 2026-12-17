using System.Buffers.Binary;
using System.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Bounded, read-only parser for thin and fat Mach-O images.
/// The parser reads metadata only; it never loads or executes the inspected image.
/// </summary>
internal static class MachOInspector
{
    private const int MaximumUniversalSlices = 32;
    private const int MaximumLoadCommands = 8192;
    private const int MaximumLoadCommandBytes = 16 * 1024 * 1024;
    private const int MaximumSingleCommandBytes = 1024 * 1024;
    private const int MaximumSegments = 1024;
    private const int MaximumSections = 8192;
    private const int MaximumSymbols = 8192;
    private const int MaximumSymbolStringBytes = 16 * 1024 * 1024;
    private const int MaximumSymbolNameBytes = 4096;

    private const uint LcSymtab = 0x2;
    private const uint LcSegment = 0x1;
    private const uint LcLoadDylib = 0xC;
    private const uint LcIdDylib = 0xD;
    private const uint LcLoadDylinker = 0xE;
    private const uint LcIdDylinker = 0xF;
    private const uint LcSegment64 = 0x19;
    private const uint LcUuid = 0x1B;
    private const uint LcCodeSignature = 0x1D;
    private const uint LcMain = 0x80000028;
    private const uint LcBuildVersion = 0x32;
    private const uint LcVersionMinMacOs = 0x24;
    private const uint LcVersionMinIos = 0x25;
    private const uint LcVersionMinTvOs = 0x2F;
    private const uint LcVersionMinWatchOs = 0x30;
    private const uint LcLoadWeakDylib = 0x80000018;
    private const uint LcRPath = 0x8000001C;
    private const uint LcReexportDylib = 0x8000001F;
    private const uint LcLoadUpwardDylib = 0x80000023;
    private const uint LcLazyLoadDylib = 0x20;

    private sealed record ThinFormat(bool Is64Bit, bool BigEndian, string Class);
    private sealed record FatFormat(bool Is64Bit, bool BigEndian);
    private sealed record FatSlice(uint CpuType, uint CpuSubtype, ulong Offset, ulong Size, uint Alignment);
    private sealed record SliceParseResult(
        MachOSliceInfo Info,
        IReadOnlyList<MachOLoadCommandInfo> LoadCommands,
        IReadOnlyList<MachOSegmentInfo> Segments,
        IReadOnlyList<MachOSectionInfo> Sections,
        IReadOnlyList<MachOSymbolInfo> Symbols,
        IReadOnlyList<string> Notes);
    private sealed record EntrySegment(ulong VirtualAddress, ulong FileOffset, ulong FileSize);

    public static bool LooksLikeMachO(ReadOnlySpan<byte> header)
    {
        if (TryGetThinFormat(header, out _))
            return true;

        if (!TryGetFatFormat(header, out FatFormat fat) || header.Length < 8)
            return false;

        uint count = U32(header, 4, fat.BigEndian);
        int entrySize = fat.Is64Bit ? 32 : 20;
        if (count is 0 or > MaximumUniversalSlices ||
            (ulong)count > ((ulong)header.Length - 8) / (ulong)entrySize)
        {
            return false;
        }

        // CAFEBABE is also the Java class-file signature. A bounded fat-architecture
        // table with known Mach-O CPU types distinguishes a real universal binary.
        for (uint index = 0; index < count; index++)
        {
            int offset = checked(8 + (int)index * entrySize);
            uint cpuType = U32(header, offset, fat.BigEndian);
            if (!IsKnownCpuType(cpuType))
                return false;
        }

        return true;
    }

    public static MachOMetadata? TryInspect(Stream stream, long fileLength)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead || !stream.CanSeek || fileLength < 4 || stream.Length < fileLength ||
            !TryReadAt(stream, 0, 8, out byte[] header))
        {
            return null;
        }

        if (TryGetThinFormat(header, out _))
        {
            SliceParseResult? parsed = ParseThinSlice(stream, 0, (ulong)fileLength, collectDetails: true);
            if (parsed is null)
                return null;

            return new MachOMetadata(
                false,
                parsed.Info.Class,
                parsed.Info.Endianness,
                parsed.Info.FileType,
                parsed.Info.Architecture,
                parsed.Info.EntryPoint,
                GetHeaderFlags(stream, 0, parsed.Info.Endianness == "Big-endian"),
                [parsed.Info],
                parsed.LoadCommands,
                parsed.Segments,
                parsed.Sections,
                parsed.Symbols,
                parsed.Notes);
        }

        if (TryGetFatFormat(header, out FatFormat fat))
            return TryInspectFat(stream, (ulong)fileLength, fat);

        return null;
    }

    private static MachOMetadata? TryInspectFat(Stream stream, ulong fileLength, FatFormat fat)
    {
        if (!TryReadAt(stream, 0, 8, out byte[] header))
            return null;

        uint declaredCount = U32(header, 4, fat.BigEndian);
        int entrySize = fat.Is64Bit ? 32 : 20;
        if (declaredCount == 0 ||
            (ulong)declaredCount > (ulong.MaxValue - 8) / (ulong)entrySize)
        {
            return null;
        }

        ulong tableSize = (ulong)declaredCount * (ulong)entrySize;
        if (!RangeInsideFile(8, tableSize, fileLength))
            return null;

        var notes = new List<string>();
        if (declaredCount > MaximumUniversalSlices)
            notes.Add($"Universal Mach-O slice list capped at {MaximumUniversalSlices} of {declaredCount} architectures.");

        int count = (int)Math.Min(declaredCount, (uint)MaximumUniversalSlices);
        var fatSlices = new List<FatSlice>(count);
        ulong tableEnd = 8 + tableSize;

        for (int index = 0; index < count; index++)
        {
            ulong recordOffset = 8 + (ulong)index * (ulong)entrySize;
            if (!TryReadAt(stream, recordOffset, entrySize, out byte[] record))
            {
                notes.Add($"Universal architecture record {index} could not be read.");
                continue;
            }

            uint cpuType = U32(record, 0, fat.BigEndian);
            uint cpuSubtype = U32(record, 4, fat.BigEndian);
            ulong sliceOffset = fat.Is64Bit ? U64(record, 8, fat.BigEndian) : U32(record, 8, fat.BigEndian);
            ulong sliceSize = fat.Is64Bit ? U64(record, 16, fat.BigEndian) : U32(record, 12, fat.BigEndian);
            uint alignment = U32(record, fat.Is64Bit ? 24 : 16, fat.BigEndian);

            if (sliceSize == 0 || sliceOffset < tableEnd ||
                !RangeInsideFile(sliceOffset, sliceSize, fileLength))
            {
                notes.Add($"Universal architecture record {index} has an empty, overlapping or out-of-file slice range.");
                continue;
            }

            if (alignment > 31)
            {
                notes.Add($"Universal architecture record {index} declares an unreasonable alignment exponent ({alignment}).");
            }
            else if (alignment > 0 && (sliceOffset & ((1UL << (int)alignment) - 1)) != 0)
            {
                notes.Add($"Universal architecture record {index} is not aligned to its declared 2^{alignment}-byte boundary.");
            }

            fatSlices.Add(new FatSlice(cpuType, cpuSubtype, sliceOffset, sliceSize, alignment));
        }

        foreach (var group in fatSlices.OrderBy(item => item.Offset).Zip(
                     fatSlices.OrderBy(item => item.Offset).Skip(1)))
        {
            FatSlice previous = group.First;
            FatSlice next = group.Second;
            if (AddOverflows(previous.Offset, previous.Size) || previous.Offset + previous.Size > next.Offset)
                notes.Add("Universal Mach-O slices overlap in the file.");
        }

        var slices = new List<MachOSliceInfo>(fatSlices.Count);
        SliceParseResult? primary = null;
        foreach (FatSlice fatSlice in fatSlices)
        {
            SliceParseResult? parsed = ParseThinSlice(
                stream, fatSlice.Offset, fatSlice.Size, collectDetails: primary is null);
            if (parsed is null)
            {
                notes.Add($"Mach-O slice at file offset 0x{fatSlice.Offset:X} has an invalid or unsupported thin header.");
                continue;
            }

            if (parsed.Info.CpuType != FormatCpuType(fatSlice.CpuType))
                notes.Add($"Fat header CPU type {FormatCpuType(fatSlice.CpuType)} does not match slice header CPU type {parsed.Info.CpuType} at 0x{fatSlice.Offset:X}.");

            slices.Add(parsed.Info with { FileOffset = fatSlice.Offset, FileSize = fatSlice.Size });
            notes.AddRange(parsed.Notes.Select(note => $"Slice 0x{fatSlice.Offset:X}: {note}"));
            if (primary is null)
                primary = parsed;
        }

        if (primary is null || slices.Count == 0)
            return null;

        string[] architectures = slices
            .Select(item => item.Architecture)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        string architectureSummary = $"Universal ({string.Join(", ", architectures)})";

        return new MachOMetadata(
            true,
            fat.Is64Bit ? "Fat64" : "Fat32",
            "Per-slice",
            "Universal Binary",
            architectureSummary,
            primary.Info.EntryPoint,
            0,
            slices,
            primary.LoadCommands,
            primary.Segments,
            primary.Sections,
            primary.Symbols,
            notes);
    }

    private static SliceParseResult? ParseThinSlice(
        Stream stream, ulong sliceOffset, ulong sliceSize, bool collectDetails)
    {
        if (!TryReadSliceAt(stream, sliceOffset, sliceSize, 0, 4, out byte[] magic) ||
            !TryGetThinFormat(magic, out ThinFormat format))
        {
            return null;
        }

        bool is64Bit = format.Is64Bit;
        bool bigEndian = format.BigEndian;
        int headerSize = is64Bit ? 32 : 28;
        int commandHeaderSize = 8;
        if (sliceSize < (ulong)headerSize ||
            !TryReadSliceAt(stream, sliceOffset, sliceSize, 0, headerSize, out byte[] header))
        {
            return null;
        }

        uint cpuType = U32(header, 4, bigEndian);
        uint cpuSubtype = U32(header, 8, bigEndian);
        uint fileTypeValue = U32(header, 12, bigEndian);
        uint commandCount = U32(header, 16, bigEndian);
        uint commandBytes = U32(header, 20, bigEndian);
        uint flags = U32(header, 24, bigEndian);

        var notes = new List<string>();
        var loadCommands = new List<MachOLoadCommandInfo>();
        var segments = new List<MachOSegmentInfo>();
        var sections = new List<MachOSectionInfo>();
        var symbols = new List<MachOSymbolInfo>();
        var entrySegments = new List<EntrySegment>();
        bool symbolTableSeen = false;

        string fileType = GetFileType(fileTypeValue);
        string architecture = GetArchitecture(cpuType);
        ulong? mainEntryOffset = null;

        if (commandCount > MaximumLoadCommands)
            notes.Add($"Mach-O load-command list capped at {MaximumLoadCommands} of {commandCount} commands.");

        ulong commandsOffset = (ulong)headerSize;
        uint declaredCommandBytes = commandBytes;
        if (!RangeInsideFile(commandsOffset, declaredCommandBytes, sliceSize))
        {
            notes.Add("Mach-O declared load-command area extends beyond its slice.");
            return new SliceParseResult(
                CreateSliceInfo(cpuType, cpuSubtype, format, fileType, sliceSize, commandCount, 0, 0, "Unavailable"),
                loadCommands, segments, sections, symbols, notes);
        }

        if (commandBytes > MaximumLoadCommandBytes)
        {
            notes.Add($"Mach-O load-command area exceeds the {MaximumLoadCommandBytes / (1024 * 1024)} MiB parser limit.");
            commandBytes = MaximumLoadCommandBytes;
        }

        if (!RangeInsideFile(commandsOffset, commandBytes, sliceSize))
        {
            notes.Add("Mach-O load-command area extends beyond its slice.");
            return new SliceParseResult(
                CreateSliceInfo(cpuType, cpuSubtype, format, fileType, sliceSize, commandCount, 0, 0, "Unavailable"),
                loadCommands, segments, sections, symbols, notes);
        }

        if (commandCount > 0 && commandBytes < (ulong)commandCount * (ulong)commandHeaderSize)
        {
            notes.Add("Mach-O load-command count cannot fit inside sizeofcmds.");
            commandCount = (uint)(commandBytes / (ulong)commandHeaderSize);
        }

        uint commandsToRead = Math.Min(commandCount, (uint)MaximumLoadCommands);
        ulong cursor = commandsOffset;
        ulong remaining = commandBytes;
        uint parsedCommandCount = 0;
        int totalSegmentCount = 0;
        int totalSectionCount = 0;

        for (uint index = 0; index < commandsToRead; index++)
        {
            if (remaining < (ulong)commandHeaderSize)
            {
                notes.Add($"Mach-O load command {index} is truncated.");
                break;
            }

            if (!TryReadSliceAt(stream, sliceOffset, sliceSize, cursor, commandHeaderSize, out byte[] commandHeader))
            {
                notes.Add($"Mach-O load command {index} is truncated.");
                break;
            }

            uint command = U32(commandHeader, 0, bigEndian);
            uint commandSize = U32(commandHeader, 4, bigEndian);
            if (commandSize < commandHeaderSize ||
                (commandSize & 3) != 0 ||
                commandSize > remaining ||
                commandSize > MaximumSingleCommandBytes)
            {
                notes.Add($"Mach-O load command {index} has an invalid cmdsize ({commandSize}).");
                break;
            }

            if (!TryReadSliceAt(stream, sliceOffset, sliceSize, cursor, (int)commandSize, out byte[] commandData))
            {
                notes.Add($"Mach-O load command {index} could not be read completely.");
                break;
            }

            string commandName = GetLoadCommandName(command);
            string summary = string.Empty;

            if (command is LcSegment or LcSegment64)
            {
                bool segmentIs64Bit = command == LcSegment64;
                bool segmentValid = ParseSegmentCommand(
                    commandData, segmentIs64Bit, bigEndian, sliceSize,
                    segments, sections, entrySegments, notes, collectDetails);
                if (segmentValid)
                {
                    totalSegmentCount = Math.Min(MaximumSegments, totalSegmentCount + 1);
                    uint sectionCount = U32(commandData, segmentIs64Bit ? 64 : 48, bigEndian);
                    totalSectionCount = Math.Min(MaximumSections, totalSectionCount + (int)Math.Min(sectionCount, (uint)MaximumSections));
                    if (segments.Count > MaximumSegments)
                    {
                        notes.Add($"Mach-O segment list capped at {MaximumSegments} records.");
                        segments.RemoveRange(MaximumSegments, segments.Count - MaximumSegments);
                    }
                    if (sections.Count > MaximumSections)
                    {
                        notes.Add($"Mach-O section list capped at {MaximumSections} records.");
                        sections.RemoveRange(MaximumSections, sections.Count - MaximumSections);
                    }
                }
                summary = GetSegmentCommandSummary(commandData, segmentIs64Bit, bigEndian);
            }
            else if (command == LcSymtab)
            {
                if (symbolTableSeen)
                {
                    notes.Add("Mach-O contains more than one LC_SYMTAB command; only the first symbol table is inspected.");
                    summary = "Additional symbol table ignored.";
                }
                else
                {
                    symbolTableSeen = true;
                    summary = ParseSymbolTable(
                        stream, sliceOffset, sliceSize, commandData, is64Bit, bigEndian,
                        symbols, notes, collectDetails);
                }
            }
            else if (command == LcMain)
            {
                if (commandSize >= 24)
                {
                    mainEntryOffset = U64(commandData, 8, bigEndian);
                    summary = $"Entry file offset {FormatAddress(mainEntryOffset.Value, is64Bit)}; stack size {FormatAddress(U64(commandData, 16, bigEndian), is64Bit)}.";
                }
                else
                {
                    notes.Add("LC_MAIN is shorter than its required 24-byte structure.");
                    summary = "Invalid LC_MAIN size.";
                }
            }
            else if (IsDylibNameCommand(command))
            {
                summary = ReadCommandString(commandData, 8, bigEndian, notes);
            }
            else if (command is LcLoadDylinker or LcIdDylinker or LcRPath)
            {
                summary = ReadCommandString(commandData, 8, bigEndian, notes);
            }
            else if (command == LcUuid)
            {
                summary = commandSize >= 24
                    ? Convert.ToHexString(commandData.AsSpan(8, 16))
                    : "Invalid UUID command size.";
            }
            else if (command == LcBuildVersion)
            {
                summary = DescribeBuildVersion(commandData, bigEndian, notes);
            }
            else if (command is LcVersionMinMacOs or LcVersionMinIos or LcVersionMinTvOs or LcVersionMinWatchOs)
            {
                summary = DescribeMinimumVersion(command, commandData, bigEndian);
            }
            else if (command == LcCodeSignature)
            {
                if (commandSize < 16)
                {
                    notes.Add("LC_CODE_SIGNATURE is shorter than its required 16-byte structure.");
                    summary = "Invalid code-signature command size.";
                }
                else
                {
                    uint dataOffset = U32(commandData, 8, bigEndian);
                    uint dataSize = U32(commandData, 12, bigEndian);
                    bool rangeValid = dataSize > 0 && RangeInsideFile(dataOffset, dataSize, sliceSize);
                    if (!rangeValid)
                    {
                        notes.Add($"LC_CODE_SIGNATURE data range (offset 0x{dataOffset:X}, size 0x{dataSize:X}) is empty or extends beyond its Mach-O slice.");
                    }

                    summary = $"Code-signature data at 0x{dataOffset:X} ({dataSize} bytes); range {(rangeValid ? "valid" : "invalid")}. Cryptographic verification is not performed.";
                }
            }
            else if (command is 4 or 5)
            {
                notes.Add("LC_THREAD / LC_UNIXTHREAD is present; architecture-specific saved thread state is not decoded as an entry point.");
                summary = "Thread state present; register decoding is not implemented.";
            }

            if (collectDetails)
                loadCommands.Add(new MachOLoadCommandInfo(commandName, commandSize, summary));

            cursor += commandSize;
            remaining -= commandSize;
            parsedCommandCount++;
        }

        if (parsedCommandCount < commandsToRead)
            notes.Add($"Mach-O load-command parsing stopped after {parsedCommandCount} of {commandsToRead} commands.");

        string entryPoint = ResolveEntryPoint(mainEntryOffset, entrySegments, is64Bit, notes);
        int segmentCount = totalSegmentCount;
        int sectionCountTotal = totalSectionCount;

        MachOSliceInfo info = CreateSliceInfo(
            cpuType, cpuSubtype, format, fileType, sliceSize,
            commandCount, segmentCount, sectionCountTotal, entryPoint);

        return new SliceParseResult(info, loadCommands, segments, sections, symbols, notes);
    }

    private static string ParseSymbolTable(
        Stream stream,
        ulong sliceOffset,
        ulong sliceSize,
        byte[] commandData,
        bool is64Bit,
        bool bigEndian,
        List<MachOSymbolInfo> symbols,
        List<string> notes,
        bool collectDetails)
    {
        if (commandData.Length < 24)
        {
            notes.Add("LC_SYMTAB is shorter than its required 24-byte structure.");
            return "Invalid LC_SYMTAB size.";
        }

        uint symbolOffset = U32(commandData, 8, bigEndian);
        uint symbolCount = U32(commandData, 12, bigEndian);
        uint stringOffset = U32(commandData, 16, bigEndian);
        uint stringSize = U32(commandData, 20, bigEndian);
        ulong entrySize = is64Bit ? 16UL : 12UL;
        ulong symbolTableBytes = (ulong)symbolCount * entrySize;

        if (!RangeInsideFile(symbolOffset, symbolTableBytes, sliceSize))
        {
            notes.Add("Mach-O symbol-table entries extend beyond their slice.");
            return $"Invalid symbol table range (offset 0x{symbolOffset:X}, {symbolCount} entries).";
        }
        if (!RangeInsideFile(stringOffset, stringSize, sliceSize))
        {
            notes.Add("Mach-O symbol string table extends beyond its slice.");
            return $"Invalid string-table range (offset 0x{stringOffset:X}, {stringSize} bytes).";
        }

        if (!collectDetails)
            return $"{symbolCount} symbol(s); nlist{(is64Bit ? "_64" : "")} entries at 0x{symbolOffset:X}; strings at 0x{stringOffset:X} ({stringSize} bytes).";

        if (symbolCount > MaximumSymbols)
            notes.Add($"Mach-O symbol display capped at {MaximumSymbols} of {symbolCount} entries.");
        if (stringSize > MaximumSymbolStringBytes)
            notes.Add($"Mach-O symbol string table exceeds the {MaximumSymbolStringBytes / (1024 * 1024)} MiB display limit; names outside the prefix cannot be resolved.");

        int displayCount = (int)Math.Min(symbolCount, (uint)MaximumSymbols);
        int stringBytesToRead = (int)Math.Min(stringSize, (uint)MaximumSymbolStringBytes);
        if (displayCount == 0)
            return $"0 symbols; string table {stringSize} bytes.";

        ulong displayedTableBytes = (ulong)displayCount * entrySize;
        if (displayedTableBytes > int.MaxValue ||
            !TryReadSliceAt(stream, sliceOffset, sliceSize, symbolOffset, (int)displayedTableBytes, out byte[] table))
        {
            notes.Add("Mach-O symbol-table entries could not be read completely.");
            return "Symbol-table read failed.";
        }

        byte[] stringTable = Array.Empty<byte>();
        if (stringBytesToRead > 0 &&
            !TryReadSliceAt(stream, sliceOffset, sliceSize, stringOffset, stringBytesToRead, out stringTable))
        {
            notes.Add("Mach-O symbol string table could not be read completely.");
            return "String-table read failed.";
        }

        bool invalidStringIndexNoted = false;
        bool unterminatedStringNoted = false;
        for (int index = 0; index < displayCount; index++)
        {
            int entry = checked(index * (int)entrySize);
            uint stringIndex = U32(table, entry, bigEndian);
            byte typeFlags = table[entry + 4];
            byte sectionOrdinal = table[entry + 5];
            ushort description = U16(table, entry + 6, bigEndian);
            ulong value = is64Bit
                ? U64(table, entry + 8, bigEndian)
                : U32(table, entry + 8, bigEndian);

            string name = ResolveSymbolName(
                stringTable, stringIndex, stringSize,
                ref invalidStringIndexNoted, ref unterminatedStringNoted, notes);
            byte symbolType = (byte)(typeFlags & 0x0E);
            bool isDebugSymbol = (typeFlags & 0xE0) != 0;
            string type = isDebugSymbol ? $"STAB/debug (0x{typeFlags & 0xE0:X2})" : symbolType switch
            {
                0x0 => "Undefined",
                0x2 => "Absolute",
                0xA => "Indirect",
                0xC => "Prebound undefined",
                0xE => "Section",
                _ => $"Unknown (0x{symbolType:X2})"
            };
            string binding = (typeFlags & 0x01) == 0
                ? "Local"
                : (typeFlags & 0x10) != 0 ? "Private external" : "External";
            string section = sectionOrdinal == 0 ? "—" : $"Section #{sectionOrdinal}";
            string desc = $"n_type=0x{typeFlags:X2}; n_desc=0x{description:X4}; n_sect={sectionOrdinal}";
            symbols.Add(new MachOSymbolInfo(
                name, type, binding, section, desc, FormatAddress(value, is64Bit)));
        }

        return $"{symbolCount} symbol(s); displayed {displayCount}; nlist{(is64Bit ? "_64" : "")} at 0x{symbolOffset:X}, strings at 0x{stringOffset:X}.";
    }

    private static string ResolveSymbolName(
        byte[] stringTable,
        uint stringIndex,
        uint declaredStringSize,
        ref bool invalidIndexNoted,
        ref bool unterminatedNoted,
        List<string> notes)
    {
        if (stringIndex == 0)
            return string.Empty;

        if (stringIndex >= declaredStringSize || stringIndex >= (uint)stringTable.Length)
        {
            if (!invalidIndexNoted)
            {
                notes.Add("At least one Mach-O nlist entry has a string index outside the available string-table prefix.");
                invalidIndexNoted = true;
            }
            return $"<invalid string index 0x{stringIndex:X}>";
        }

        int start = checked((int)stringIndex);
        int available = Math.Min(MaximumSymbolNameBytes, stringTable.Length - start);
        int terminator = Array.IndexOf(stringTable, (byte)0, start, available);
        if (terminator < 0)
        {
            if (!unterminatedNoted)
            {
                notes.Add("At least one Mach-O symbol name is not NUL-terminated within the bounded name length.");
                unterminatedNoted = true;
            }
            return "<unterminated symbol name>";
        }

        return Encoding.UTF8.GetString(stringTable, start, terminator - start);
    }

    private static bool ParseSegmentCommand(
        byte[] commandData,
        bool is64Bit,
        bool bigEndian,
        ulong sliceSize,
        List<MachOSegmentInfo> segments,
        List<MachOSectionInfo> sections,
        List<EntrySegment> entrySegments,
        List<string> notes,
        bool collectDetails)
    {
        int requiredHeaderSize = is64Bit ? 72 : 56;
        int sectionEntrySize = is64Bit ? 80 : 68;
        if (commandData.Length < requiredHeaderSize)
        {
            notes.Add($"Mach-O {(is64Bit ? "LC_SEGMENT_64" : "LC_SEGMENT")} is shorter than its fixed header.");
            return false;
        }

        string name = ReadFixedString(commandData, 8, 16);
        ulong virtualAddress = is64Bit ? U64(commandData, 24, bigEndian) : U32(commandData, 24, bigEndian);
        ulong virtualSize = is64Bit ? U64(commandData, 32, bigEndian) : U32(commandData, 28, bigEndian);
        ulong fileOffset = is64Bit ? U64(commandData, 40, bigEndian) : U32(commandData, 32, bigEndian);
        ulong fileSize = is64Bit ? U64(commandData, 48, bigEndian) : U32(commandData, 36, bigEndian);
        uint maxProtection = U32(commandData, is64Bit ? 56 : 40, bigEndian);
        uint initialProtection = U32(commandData, is64Bit ? 60 : 44, bigEndian);
        uint sectionCount = U32(commandData, is64Bit ? 64 : 48, bigEndian);

        if (!RangeInsideFile(fileOffset, fileSize, sliceSize))
            notes.Add($"Mach-O segment {name} has a file range outside its slice.");
        if (AddOverflows(virtualAddress, virtualSize))
            notes.Add($"Mach-O segment {name} has an overflowing virtual-address range.");
        if (fileSize > virtualSize)
            notes.Add($"Mach-O segment {name} has filesize greater than vmsize.");

        if (fileSize > 0 && RangeInsideFile(fileOffset, fileSize, sliceSize))
            entrySegments.Add(new EntrySegment(virtualAddress, fileOffset, fileSize));

        if (collectDetails && segments.Count < MaximumSegments)
        {
            segments.Add(new MachOSegmentInfo(
                name,
                FormatAddress(virtualAddress, is64Bit),
                FormatAddress(virtualSize, is64Bit),
                FormatAddress(fileOffset, is64Bit),
                FormatAddress(fileSize, is64Bit),
                FormatProtection(maxProtection),
                FormatProtection(initialProtection),
                sectionCount));
        }

        ulong requiredSectionBytes = (ulong)sectionCount * (ulong)sectionEntrySize;
        if (sectionCount > MaximumSections)
            notes.Add($"Mach-O segment {name} declares {sectionCount} sections; only {MaximumSections} are eligible for display.");
        if (requiredSectionBytes > (ulong)(commandData.Length - requiredHeaderSize))
        {
            notes.Add($"Mach-O segment {name} section records do not fit inside cmdsize.");
            return true;
        }

        int displayedSections = (int)Math.Min(sectionCount, (uint)MaximumSections);
        for (int index = 0; index < displayedSections; index++)
        {
            int offset = requiredHeaderSize + index * sectionEntrySize;
            string sectionName = ReadFixedString(commandData, offset, 16);
            string sectionSegmentName = ReadFixedString(commandData, offset + 16, 16);
            ulong address = is64Bit
                ? U64(commandData, offset + 32, bigEndian)
                : U32(commandData, offset + 32, bigEndian);
            ulong size = is64Bit
                ? U64(commandData, offset + 40, bigEndian)
                : U32(commandData, offset + 36, bigEndian);
            uint dataOffset = U32(commandData, offset + (is64Bit ? 48 : 40), bigEndian);
            uint sectionFlags = U32(commandData, offset + (is64Bit ? 64 : 56), bigEndian);
            uint sectionType = sectionFlags & 0xFF;

            bool isZeroFill = sectionType is 0x1 or 0xC or 0x12;

            if (!string.Equals(sectionSegmentName, name, StringComparison.Ordinal))
            {
                notes.Add($"Mach-O section {sectionName} declares segment {sectionSegmentName} but is contained by segment {name}.");
            }

            if (AddOverflows(address, size))
            {
                notes.Add($"Mach-O section {sectionName} in {sectionSegmentName} has an overflowing address range.");
            }
            else if (size > 0 &&
                     (address < virtualAddress ||
                      !RangeInsideFile(address - virtualAddress, size, virtualSize)))
            {
                notes.Add($"Mach-O section {sectionName} in {sectionSegmentName} has a virtual-address range outside its segment.");
            }

            if (!isZeroFill && size > 0)
            {
                if (!RangeInsideFile(dataOffset, size, sliceSize))
                {
                    notes.Add($"Mach-O section {sectionName} in {sectionSegmentName} has a file range outside its slice.");
                }
                else if ((ulong)dataOffset < fileOffset ||
                         !RangeInsideFile((ulong)dataOffset - fileOffset, size, fileSize))
                {
                    notes.Add($"Mach-O section {sectionName} in {sectionSegmentName} has a file range outside its segment.");
                }
            }

            if (collectDetails && sections.Count < MaximumSections)
            {
                sections.Add(new MachOSectionInfo(
                    sectionSegmentName,
                    sectionName,
                    FormatAddress(address, is64Bit),
                    FormatAddress(size, is64Bit),
                    FormatAddress(dataOffset, is64Bit),
                    sectionFlags));
            }
        }

        return true;
    }

    private static MachOSliceInfo CreateSliceInfo(
        uint cpuType, uint cpuSubtype, ThinFormat format, string fileType,
        ulong sliceSize, uint loadCommandCount, int segmentCount, int sectionCount,
        string entryPoint) =>
        new(
            GetArchitecture(cpuType),
            FormatCpuType(cpuType),
            $"0x{cpuSubtype:X8}",
            format.Class,
            format.BigEndian ? "Big-endian" : "Little-endian",
            fileType,
            0,
            sliceSize,
            loadCommandCount,
            segmentCount,
            sectionCount,
            entryPoint);

    private static string ResolveEntryPoint(
        ulong? entryOffset, IReadOnlyList<EntrySegment> segments,
        bool is64Bit, List<string> notes)
    {
        if (entryOffset is not ulong fileOffset)
            return "Not declared by LC_MAIN";

        foreach (EntrySegment segment in segments)
        {
            if (fileOffset < segment.FileOffset)
                continue;
            ulong delta = fileOffset - segment.FileOffset;
            if (delta >= segment.FileSize || AddOverflows(segment.VirtualAddress, delta))
                continue;

            return FormatAddress(segment.VirtualAddress + delta, is64Bit);
        }

        notes.Add($"LC_MAIN entry file offset 0x{fileOffset:X} could not be mapped through a file-backed segment.");
        return $"File offset 0x{fileOffset:X}";
    }

    private static string GetSegmentCommandSummary(byte[] commandData, bool is64Bit, bool bigEndian)
    {
        if (commandData.Length < (is64Bit ? 72 : 56))
            return "Invalid segment command size.";

        string name = ReadFixedString(commandData, 8, 16);
        uint sectionCount = U32(commandData, is64Bit ? 64 : 48, bigEndian);
        ulong fileSize = is64Bit ? U64(commandData, 48, bigEndian) : U32(commandData, 36, bigEndian);
        return $"{name}; {sectionCount} section(s); {fileSize} file-backed bytes.";
    }

    private static string ReadCommandString(byte[] commandData, int stringOffsetField, bool bigEndian, List<string> notes)
    {
        if (commandData.Length < stringOffsetField + 4)
            return "Invalid command string offset field.";

        uint stringOffset = U32(commandData, stringOffsetField, bigEndian);
        if (stringOffset < 8 || stringOffset >= commandData.Length)
        {
            notes.Add("Mach-O load command contains an invalid string offset.");
            return "Invalid string offset.";
        }

        int start = (int)stringOffset;
        int end = start;
        while (end < commandData.Length && commandData[end] != 0)
            end++;
        if (end == commandData.Length)
        {
            notes.Add("Mach-O load-command string is not NUL-terminated within cmdsize.");
            return "Unterminated command string.";
        }

        return Encoding.UTF8.GetString(commandData, start, end - start);
    }

    private static string DescribeBuildVersion(byte[] commandData, bool bigEndian, List<string> notes)
    {
        if (commandData.Length < 24)
        {
            notes.Add("LC_BUILD_VERSION is shorter than its fixed structure.");
            return "Invalid build-version command size.";
        }

        uint platform = U32(commandData, 8, bigEndian);
        uint minimum = U32(commandData, 12, bigEndian);
        uint sdk = U32(commandData, 16, bigEndian);
        uint toolCount = U32(commandData, 20, bigEndian);
        ulong toolBytes = (ulong)toolCount * 8;
        if (toolBytes > (ulong)(commandData.Length - 24))
            notes.Add("LC_BUILD_VERSION tool records do not fit inside cmdsize.");

        return $"{GetPlatformName(platform)}; min {FormatPackedVersion(minimum)}; SDK {FormatPackedVersion(sdk)}; {toolCount} tool(s).";
    }

    private static string DescribeMinimumVersion(uint command, byte[] commandData, bool bigEndian)
    {
        if (commandData.Length < 16)
            return "Invalid minimum-version command size.";

        uint version = U32(commandData, 8, bigEndian);
        uint sdk = U32(commandData, 12, bigEndian);
        return $"min {FormatPackedVersion(version)}; SDK {FormatPackedVersion(sdk)}.";
    }

    private static string FormatPackedVersion(uint value) =>
        $"{(value >> 16) & 0xFFFF}.{(value >> 8) & 0xFF}.{value & 0xFF}";

    private static string GetPlatformName(uint platform) => platform switch
    {
        1 => "macOS",
        2 => "iOS",
        3 => "tvOS",
        4 => "watchOS",
        5 => "BridgeOS",
        6 => "Mac Catalyst",
        7 => "iOS Simulator",
        8 => "tvOS Simulator",
        9 => "watchOS Simulator",
        10 => "DriverKit",
        11 => "visionOS",
        12 => "visionOS Simulator",
        _ => $"Platform {platform}"
    };

    private static string GetLoadCommandName(uint command) => command switch
    {
        LcSymtab => "LC_SYMTAB",
        LcSegment => "LC_SEGMENT",
        LcSegment64 => "LC_SEGMENT_64",
        LcLoadDylib => "LC_LOAD_DYLIB",
        LcIdDylib => "LC_ID_DYLIB",
        LcLoadDylinker => "LC_LOAD_DYLINKER",
        LcIdDylinker => "LC_ID_DYLINKER",
        LcUuid => "LC_UUID",
        LcCodeSignature => "LC_CODE_SIGNATURE",
        LcMain => "LC_MAIN",
        LcBuildVersion => "LC_BUILD_VERSION",
        LcVersionMinMacOs => "LC_VERSION_MIN_MACOSX",
        LcVersionMinIos => "LC_VERSION_MIN_IPHONEOS",
        LcVersionMinTvOs => "LC_VERSION_MIN_TVOS",
        LcVersionMinWatchOs => "LC_VERSION_MIN_WATCHOS",
        LcLoadWeakDylib => "LC_LOAD_WEAK_DYLIB",
        LcRPath => "LC_RPATH",
        LcReexportDylib => "LC_REEXPORT_DYLIB",
        LcLoadUpwardDylib => "LC_LOAD_UPWARD_DYLIB",
        LcLazyLoadDylib => "LC_LAZY_LOAD_DYLIB",
        4 => "LC_THREAD",
        5 => "LC_UNIXTHREAD",
        0xB => "LC_DYSYMTAB",
        0x22 => "LC_DYLD_INFO",
        0x80000022 => "LC_DYLD_INFO_ONLY",
        _ => $"LC_0x{command:X8}"
    };

    private static bool IsDylibNameCommand(uint command) =>
        command is LcLoadDylib or LcIdDylib or LcLoadWeakDylib or
            LcReexportDylib or LcLazyLoadDylib or LcLoadUpwardDylib;

    private static string GetFileType(uint fileType) => fileType switch
    {
        1 => "Object",
        2 => "Executable",
        3 => "Fixed VM Library",
        4 => "Core",
        5 => "Preloaded Executable",
        6 => "Dynamic Library",
        7 => "Dynamic Linker",
        8 => "Bundle",
        9 => "Dynamic Library Stub",
        10 => "Debug Symbols",
        11 => "Kernel Extension",
        12 => "Fileset",
        _ => $"Unknown (0x{fileType:X8})"
    };

    private static string GetArchitecture(uint cpuType) => cpuType switch
    {
        7 => "x86",
        0x01000007 => "x86_64",
        12 => "ARM",
        0x0100000C => "ARM64",
        0x0200000C => "ARM64_32",
        18 => "PowerPC",
        0x01000012 => "PowerPC64",
        _ => $"CPU {FormatCpuType(cpuType)}"
    };

    private static bool IsKnownCpuType(uint cpuType) =>
        cpuType is 7 or 0x01000007 or 12 or 0x0100000C or 0x0200000C or 18 or 0x01000012;

    private static string FormatCpuType(uint value) => $"0x{value:X8}";

    private static string FormatProtection(uint protection)
    {
        Span<char> chars = stackalloc char[3];
        chars[0] = (protection & 1) != 0 ? 'r' : '-';
        chars[1] = (protection & 2) != 0 ? 'w' : '-';
        chars[2] = (protection & 4) != 0 ? 'x' : '-';
        return new string(chars);
    }

    private static string ReadFixedString(byte[] data, int offset, int length)
    {
        int available = Math.Max(0, Math.Min(length, data.Length - offset));
        if (available == 0)
            return string.Empty;

        int end = offset;
        int limit = offset + available;
        while (end < limit && data[end] != 0)
            end++;
        return Encoding.UTF8.GetString(data, offset, end - offset);
    }

    private static string FormatAddress(ulong value, bool is64Bit) =>
        $"0x{value.ToString(is64Bit ? "X16" : "X8", System.Globalization.CultureInfo.InvariantCulture)}";

    private static uint GetHeaderFlags(Stream stream, ulong sliceOffset, bool bigEndian)
    {
        const int flagsOffset = 24;
        return TryReadAt(stream, sliceOffset + flagsOffset, 4, out byte[] flags)
            ? U32(flags, 0, bigEndian)
            : 0;
    }

    private static bool TryGetThinFormat(ReadOnlySpan<byte> magic, out ThinFormat format)
    {
        format = null!;
        if (magic.Length < 4)
            return false;

        if (magic[..4].SequenceEqual(new byte[] { 0xFE, 0xED, 0xFA, 0xCE }))
            format = new ThinFormat(false, true, "Mach-O32");
        else if (magic[..4].SequenceEqual(new byte[] { 0xCE, 0xFA, 0xED, 0xFE }))
            format = new ThinFormat(false, false, "Mach-O32");
        else if (magic[..4].SequenceEqual(new byte[] { 0xFE, 0xED, 0xFA, 0xCF }))
            format = new ThinFormat(true, true, "Mach-O64");
        else if (magic[..4].SequenceEqual(new byte[] { 0xCF, 0xFA, 0xED, 0xFE }))
            format = new ThinFormat(true, false, "Mach-O64");
        return format is not null;
    }

    private static bool TryGetFatFormat(ReadOnlySpan<byte> magic, out FatFormat format)
    {
        format = null!;
        if (magic.Length < 4)
            return false;

        if (magic[..4].SequenceEqual(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE }))
            format = new FatFormat(false, true);
        else if (magic[..4].SequenceEqual(new byte[] { 0xBE, 0xBA, 0xFE, 0xCA }))
            format = new FatFormat(false, false);
        else if (magic[..4].SequenceEqual(new byte[] { 0xCA, 0xFE, 0xBA, 0xBF }))
            format = new FatFormat(true, true);
        else if (magic[..4].SequenceEqual(new byte[] { 0xBF, 0xBA, 0xFE, 0xCA }))
            format = new FatFormat(true, false);
        return format is not null;
    }

    private static bool TryReadSliceAt(
        Stream stream, ulong sliceOffset, ulong sliceSize,
        ulong relativeOffset, int length, out byte[] data)
    {
        data = Array.Empty<byte>();
        if (length < 0 || !RangeInsideFile(relativeOffset, (ulong)length, sliceSize) ||
            AddOverflows(sliceOffset, relativeOffset))
        {
            return false;
        }

        return TryReadAt(stream, sliceOffset + relativeOffset, length, out data);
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

    private static uint U32(ReadOnlySpan<byte> data, int offset, bool bigEndian) =>
        bigEndian
            ? BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, 4))
            : BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));

    private static ulong U64(byte[] data, int offset, bool bigEndian) =>
        bigEndian
            ? BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(offset, 8))
            : BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(offset, 8));
}
