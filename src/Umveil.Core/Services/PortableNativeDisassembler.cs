using System.Security.Cryptography;
using System.Text;
using Iced.Intel;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Bounded entry-point disassembly for little-endian x86/x64 ELF and thin Mach-O images.
/// This is a linear instruction preview, not a complete native decompiler or CFG recovery.
/// The input is never loaded as an executable.
/// </summary>
public sealed class PortableNativeDisassembler
{
    private const long MaximumInputBytes = 128L * 1024 * 1024;
    private const int MaximumProgramHeaders = 1024;
    private const int MaximumLoadCommands = 4096;
    private const int MaximumLoadCommandBytes = 16 * 1024 * 1024;
    private const int MaximumSingleCommandBytes = 1024 * 1024;
    private const int MaximumBytes = 4096;
    private const int MaximumInstructions = 512;
    private const int MaximumFunctionTargets = 16;
    private const int MaximumElfSections = 4096;
    private const int MaximumElfSymbols = 8192;
    private const int MaximumElfStringTableBytes = 16 * 1024 * 1024;
    private const int MaximumElfSymbolNameBytes = 4096;
    private const uint PtLoad = 1;
    private const uint PfExecute = 1;
    private const uint LcSegment = 1;
    private const uint LcSegment64 = 0x19;
    private const uint LcMain = 0x80000028;
    private const uint VmProtExecute = 4;

    private sealed record ExecutableRange(ulong VirtualAddress, ulong FileOffset, ulong FileSize);
    private sealed record FunctionTarget(string Name, ulong Address, ulong FileOffset, int Length);
    private sealed record ElfSectionRecord(uint Type, ulong FileOffset, ulong Size, uint Link, ulong EntrySize);
    private sealed record ElfFunctionSymbol(string Name, ulong Address, ulong Size);
    private sealed record DecodedInstruction(
        ulong Address, ulong FileOffset, int Length, string Bytes,
        string Text, FlowControl FlowControl, ulong? DirectTarget);
    private sealed record BasicBlock(
        int Index, ulong StartAddress, ulong EndAddress,
        IReadOnlyList<DecodedInstruction> Instructions,
        IReadOnlyList<int> Successors);

    public static bool CanDisassemble(AnalysisResult analysis)
    {
        ArgumentNullException.ThrowIfNull(analysis);

        if (analysis.Elf is { } elf)
        {
            return elf.Endianness == "Little-endian" &&
                   elf.Architecture is "x86 (32-bit)" or "x64 (64-bit)" &&
                   IsHexAddress(elf.EntryPoint);
        }

        if (analysis.MachO is { IsUniversal: false } machO)
        {
            return machO.Endianness == "Little-endian" &&
                   machO.Architecture is "x86" or "x86_64" &&
                   IsHexAddress(machO.EntryPoint);
        }

        return false;
    }

    public Task<string> DisassembleAsync(
        string path,
        AnalysisResult analysis,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(analysis);
        if (!CanDisassemble(analysis))
            throw new InvalidOperationException(
                "Entry-point disassembly is available only for supported x86/x64 ELF and thin Mach-O images.");

        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("File path was not specified.", nameof(path));

        string fullPath = Path.GetFullPath(path);
        var info = new FileInfo(fullPath);
        if (!info.Exists)
            throw new FileNotFoundException("File was not found.", fullPath);
        if (info.Length == 0 || info.Length > MaximumInputBytes)
            throw new InvalidDataException(
                $"File size must be between 1 byte and {MaximumInputBytes / 1024 / 1024} MiB.");

        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            byte[] image = BoundedFileReader.ReadAllBytes(fullPath, MaximumInputBytes, cancellationToken);
            VerifyHash(image, analysis.Sha256);

            (int bitness, bool bigEndian, ulong entryPoint, ExecutableRange range, string format) =
                analysis.Elf is not null
                    ? ResolveElfEntry(image)
                    : ResolveMachOEntry(image);

            if (bigEndian)
                throw new InvalidDataException("Big-endian x86/x64 executable images are not supported by the instruction decoder.");

            if (!TryGetEntryCode(image, range, entryPoint, out byte[] code, out ulong fileOffset))
                throw new InvalidDataException("The entry point does not map to bounded file-backed executable bytes.");

            var output = new StringBuilder();
            output.Append(Decode(code, bitness, entryPoint, fileOffset, format, cancellationToken, "Entry point"));

            if (analysis.Elf is not null)
            {
                foreach (FunctionTarget target in DiscoverElfFunctionTargets(image, analysis.Elf, bitness, entryPoint))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    byte[] targetCode = image.AsSpan((int)target.FileOffset, target.Length).ToArray();
                    output.AppendLine();
                    output.Append(Decode(targetCode, bitness, target.Address, target.FileOffset,
                        format, cancellationToken, $"ELF function symbol {target.Name}"));
                }
            }
            else if (analysis.MachO is { IsUniversal: false } machO)
            {
                foreach (FunctionTarget target in DiscoverMachOSymbolTargets(image, machO, entryPoint))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    byte[] targetCode = image.AsSpan((int)target.FileOffset, target.Length).ToArray();
                    output.AppendLine();
                    output.Append(Decode(targetCode, bitness, target.Address, target.FileOffset,
                        format, cancellationToken, $"Mach-O section symbol {target.Name} (inferred extent)"));
                }
            }

            return output.ToString();
        }, cancellationToken);
    }

    private static (int Bitness, bool BigEndian, ulong EntryPoint, ExecutableRange Range, string Format)
        ResolveElfEntry(byte[] image)
    {
        if (image.Length < 16 || image[0] != 0x7F || image[1] != (byte)'E' ||
            image[2] != (byte)'L' || image[3] != (byte)'F')
            throw new InvalidDataException("A valid ELF header is missing.");

        int elfClass = image[4];
        int data = image[5];
        bool is64 = elfClass == 2;
        bool bigEndian = data == 2;
        int headerSize = is64 ? 64 : 52;
        if (elfClass is not (1 or 2) || data is not (1 or 2) || image[6] != 1 ||
            image.Length < headerSize)
            throw new InvalidDataException("The ELF class, byte order, version or header length is invalid.");

        bool littleEndian = !bigEndian;
        ushort machine = ReadU16(image, 18, littleEndian);
        int bitness = machine switch
        {
            3 when !is64 => 32,
            62 when is64 => 64,
            _ => throw new InvalidDataException("The ELF machine type is not a supported x86/x64 target.")
        };

        ulong entryPoint = is64
            ? ReadU64(image, 24, littleEndian)
            : ReadU32(image, 24, littleEndian);
        ulong tableOffset = is64
            ? ReadU64(image, 32, littleEndian)
            : ReadU32(image, 28, littleEndian);
        ushort entrySize = ReadU16(image, is64 ? 54 : 42, littleEndian);
        ushort count = ReadU16(image, is64 ? 56 : 44, littleEndian);
        int minimumEntrySize = is64 ? 56 : 32;

        if (entryPoint == 0 || count == 0 || count > MaximumProgramHeaders ||
            entrySize < minimumEntrySize ||
            !RangeInside(tableOffset, (ulong)entrySize * count, (ulong)image.Length))
            throw new InvalidDataException("The ELF entry point or program-header table is unavailable or exceeds parser limits.");

        ExecutableRange? match = null;
        for (int index = 0; index < count; index++)
        {
            int offset = checked((int)(tableOffset + (ulong)index * entrySize));
            uint type = ReadU32(image, offset, littleEndian);
            uint flags;
            ulong fileOffset;
            ulong virtualAddress;
            ulong fileSize;

            if (is64)
            {
                flags = ReadU32(image, offset + 4, littleEndian);
                fileOffset = ReadU64(image, offset + 8, littleEndian);
                virtualAddress = ReadU64(image, offset + 16, littleEndian);
                fileSize = ReadU64(image, offset + 32, littleEndian);
            }
            else
            {
                fileOffset = ReadU32(image, offset + 4, littleEndian);
                virtualAddress = ReadU32(image, offset + 8, littleEndian);
                fileSize = ReadU32(image, offset + 16, littleEndian);
                flags = ReadU32(image, offset + 24, littleEndian);
            }

            if (type != PtLoad || (flags & PfExecute) == 0 ||
                fileSize == 0 || !RangeInside(fileOffset, fileSize, (ulong)image.Length) ||
                entryPoint < virtualAddress)
                continue;

            ulong delta = entryPoint - virtualAddress;
            if (delta >= fileSize || fileOffset > ulong.MaxValue - delta)
                continue;

            if (match is not null)
                throw new InvalidDataException("The ELF entry point maps to more than one executable load segment.");

            match = new ExecutableRange(virtualAddress, fileOffset, fileSize);
        }

        return (bitness, bigEndian, entryPoint,
            match ?? throw new InvalidDataException("The ELF entry point is not inside a file-backed executable PT_LOAD segment."),
            "ELF");
    }

    private static (int Bitness, bool BigEndian, ulong EntryPoint, ExecutableRange Range, string Format)
        ResolveMachOEntry(byte[] image)
    {
        if (image.Length < 32)
            throw new InvalidDataException("The Mach-O header is truncated.");

        bool is64;
        bool bigEndian;
        if (image.AsSpan(0, 4).SequenceEqual(new byte[] { 0xCF, 0xFA, 0xED, 0xFE }))
        {
            is64 = true;
            bigEndian = false;
        }
        else if (image.AsSpan(0, 4).SequenceEqual(new byte[] { 0xCE, 0xFA, 0xED, 0xFE }))
        {
            is64 = false;
            bigEndian = false;
        }
        else if (image.AsSpan(0, 4).SequenceEqual(new byte[] { 0xFE, 0xED, 0xFA, 0xCF }))
        {
            is64 = true;
            bigEndian = true;
        }
        else if (image.AsSpan(0, 4).SequenceEqual(new byte[] { 0xFE, 0xED, 0xFA, 0xCE }))
        {
            is64 = false;
            bigEndian = true;
        }
        else
        {
            throw new InvalidDataException("A thin Mach-O header is required; fat/universal images are not yet disassembled.");
        }

        bool littleEndian = !bigEndian;
        uint cpuType = ReadU32(image, 4, littleEndian);
        int bitness = cpuType switch
        {
            7 when !is64 => 32,
            0x01000007 when is64 => 64,
            _ => throw new InvalidDataException("The Mach-O CPU type is not a supported x86/x64 target.")
        };

        int headerSize = is64 ? 32 : 28;
        uint commandCount = ReadU32(image, 16, littleEndian);
        uint commandBytes = ReadU32(image, 20, littleEndian);
        if (commandCount > MaximumLoadCommands || commandBytes > MaximumLoadCommandBytes ||
            !RangeInside((ulong)headerSize, commandBytes, (ulong)image.Length))
            throw new InvalidDataException("The Mach-O load-command area exceeds its bounds or configured limits.");

        var executableSegments = new List<ExecutableRange>();
        ulong? entryFileOffset = null;
        ulong cursor = (ulong)headerSize;
        ulong remaining = commandBytes;

        for (uint index = 0; index < commandCount; index++)
        {
            if (remaining < 8)
                throw new InvalidDataException("A Mach-O load command is truncated.");

            int offset = checked((int)cursor);
            uint command = ReadU32(image, offset, littleEndian);
            uint size = ReadU32(image, offset + 4, littleEndian);
            if (size < 8 || (size & 3) != 0 || size > remaining ||
                size > MaximumSingleCommandBytes)
                throw new InvalidDataException($"Mach-O load command {index} has an invalid size.");

            if (command == (is64 ? LcSegment64 : LcSegment))
            {
                int minimum = is64 ? 72 : 56;
                if (size < minimum)
                    throw new InvalidDataException("A Mach-O segment command is shorter than its required structure.");

                uint initialProtection;
                ulong virtualAddress;
                ulong fileOffset;
                ulong fileSize;
                if (is64)
                {
                    virtualAddress = ReadU64(image, offset + 24, littleEndian);
                    fileOffset = ReadU64(image, offset + 40, littleEndian);
                    fileSize = ReadU64(image, offset + 48, littleEndian);
                    initialProtection = ReadU32(image, offset + 60, littleEndian);
                }
                else
                {
                    virtualAddress = ReadU32(image, offset + 24, littleEndian);
                    fileOffset = ReadU32(image, offset + 32, littleEndian);
                    fileSize = ReadU32(image, offset + 36, littleEndian);
                    initialProtection = ReadU32(image, offset + 44, littleEndian);
                }

                if ((initialProtection & VmProtExecute) != 0 &&
                    fileSize > 0 && RangeInside(fileOffset, fileSize, (ulong)image.Length))
                    executableSegments.Add(new ExecutableRange(virtualAddress, fileOffset, fileSize));
            }
            else if (command == LcMain)
            {
                if (size < 24)
                    throw new InvalidDataException("LC_MAIN is shorter than its required 24-byte structure.");
                if (entryFileOffset is not null)
                    throw new InvalidDataException("The Mach-O image contains multiple LC_MAIN commands.");
                entryFileOffset = ReadU64(image, offset + 8, littleEndian);
            }

            cursor += size;
            remaining -= size;
        }

        if (entryFileOffset is not ulong mainOffset)
            throw new InvalidDataException("The thin Mach-O image does not contain a usable LC_MAIN entry point.");

        ExecutableRange? matched = null;
        ulong entryPoint = 0;
        foreach (ExecutableRange segment in executableSegments)
        {
            if (mainOffset < segment.FileOffset)
                continue;
            ulong delta = mainOffset - segment.FileOffset;
            if (delta >= segment.FileSize || segment.VirtualAddress > ulong.MaxValue - delta)
                continue;
            if (matched is not null)
                throw new InvalidDataException("The Mach-O entry point maps to more than one executable segment.");
            matched = segment;
            entryPoint = segment.VirtualAddress + delta;
        }

        return (bitness, bigEndian, entryPoint,
            matched ?? throw new InvalidDataException("LC_MAIN does not map to file-backed executable segment bytes."),
            "Mach-O");
    }

    private static IReadOnlyList<FunctionTarget> DiscoverElfFunctionTargets(
        byte[] image,
        ElfMetadata elf,
        int bitness,
        ulong entryPoint)
    {
        bool is64Bit = bitness == 64;
        bool littleEndian = true;
        int headerSize = is64Bit ? 64 : 52;
        if (image.Length < headerSize)
            return Array.Empty<FunctionTarget>();

        ulong programHeaderOffset = is64Bit
            ? ReadU64(image, 32, littleEndian)
            : ReadU32(image, 28, littleEndian);
        ushort programHeaderEntrySize = ReadU16(image, is64Bit ? 54 : 42, littleEndian);
        ushort programHeaderCount = ReadU16(image, is64Bit ? 56 : 44, littleEndian);
        int minimumEntrySize = is64Bit ? 56 : 32;

        if (programHeaderCount == 0 || programHeaderCount > MaximumProgramHeaders ||
            programHeaderEntrySize < minimumEntrySize ||
            !RangeInside(programHeaderOffset,
                (ulong)programHeaderEntrySize * programHeaderCount,
                (ulong)image.Length))
            return Array.Empty<FunctionTarget>();

        var executableRanges = new List<ExecutableRange>();
        for (int index = 0; index < programHeaderCount; index++)
        {
            int offset = checked((int)(programHeaderOffset + (ulong)index * programHeaderEntrySize));
            uint type = ReadU32(image, offset, littleEndian);
            uint flags;
            ulong fileOffset;
            ulong virtualAddress;
            ulong fileSize;

            if (is64Bit)
            {
                flags = ReadU32(image, offset + 4, littleEndian);
                fileOffset = ReadU64(image, offset + 8, littleEndian);
                virtualAddress = ReadU64(image, offset + 16, littleEndian);
                fileSize = ReadU64(image, offset + 32, littleEndian);
            }
            else
            {
                fileOffset = ReadU32(image, offset + 4, littleEndian);
                virtualAddress = ReadU32(image, offset + 8, littleEndian);
                fileSize = ReadU32(image, offset + 16, littleEndian);
                flags = ReadU32(image, offset + 24, littleEndian);
            }

            if (type == PtLoad && (flags & PfExecute) != 0 && fileSize > 0 &&
                RangeInside(fileOffset, fileSize, (ulong)image.Length))
            {
                executableRanges.Add(new ExecutableRange(virtualAddress, fileOffset, fileSize));
            }
        }

        var targets = new List<FunctionTarget>();
        var seenAddresses = new HashSet<ulong> { entryPoint };
        foreach (ElfDynamicSymbolInfo symbol in elf.DynamicSymbols)
        {
            if (targets.Count >= MaximumFunctionTargets)
                break;
            if (symbol.Type != "FUNC" ||
                string.IsNullOrWhiteSpace(symbol.Name) ||
                symbol.Section.Equals("UND", StringComparison.OrdinalIgnoreCase) ||
                symbol.Section.Equals("UNDEF", StringComparison.OrdinalIgnoreCase) ||
                symbol.Section.Equals("ABS", StringComparison.OrdinalIgnoreCase) ||
                symbol.Section.Equals("COMMON", StringComparison.OrdinalIgnoreCase) ||
                symbol.Section.StartsWith("SPECIAL_", StringComparison.OrdinalIgnoreCase) ||
                !TryParseHex(symbol.Value, out ulong address) ||
                !TryParseHex(symbol.Size, out ulong size) ||
                size == 0)
                continue;

            FunctionTarget? target = TryCreateFunctionTarget(
                image, executableRanges, symbol.Name, address, size, seenAddresses);
            if (target is not null)
                targets.Add(target);
        }

        // The dynamic-symbol view is provided by ElfInspector. Read SHT_SYMTAB
        // separately so non-stripped binaries can also expose local function names.
        foreach (ElfFunctionSymbol symbol in ReadElfStaticFunctionSymbols(image, bitness))
        {
            if (targets.Count >= MaximumFunctionTargets)
                break;

            FunctionTarget? target = TryCreateFunctionTarget(
                image, executableRanges, symbol.Name, symbol.Address, symbol.Size, seenAddresses);
            if (target is not null)
                targets.Add(target);
        }

        return targets;
    }

    private static FunctionTarget? TryCreateFunctionTarget(
        byte[] image,
        IReadOnlyList<ExecutableRange> executableRanges,
        string name,
        ulong address,
        ulong size,
        HashSet<ulong> seenAddresses)
    {
        if (string.IsNullOrWhiteSpace(name) || address == 0 || size == 0 ||
            seenAddresses.Contains(address))
            return null;

        foreach (ExecutableRange range in executableRanges)
        {
            if (address < range.VirtualAddress)
                continue;

            ulong delta = address - range.VirtualAddress;
            if (delta >= range.FileSize || size > range.FileSize - delta ||
                range.FileOffset > ulong.MaxValue - delta)
                continue;

            ulong fileOffset = range.FileOffset + delta;
            if (!RangeInside(fileOffset, size, (ulong)image.Length) || fileOffset > int.MaxValue)
                continue;

            int targetLength = (int)Math.Min(size, (ulong)MaximumBytes);
            if (targetLength <= 0)
                continue;

            seenAddresses.Add(address);
            return new FunctionTarget(name, address, fileOffset, targetLength);
        }

        return null;
    }

    private static IReadOnlyList<ElfFunctionSymbol> ReadElfStaticFunctionSymbols(
        byte[] image,
        int bitness)
    {
        bool is64Bit = bitness == 64;
        bool littleEndian = true;
        int headerSize = is64Bit ? 64 : 52;
        int minimumSectionHeaderSize = is64Bit ? 64 : 40;
        int minimumSymbolSize = is64Bit ? 24 : 16;
        if (image.Length < headerSize)
            return Array.Empty<ElfFunctionSymbol>();

        ulong sectionHeaderOffset = is64Bit
            ? ReadU64(image, 40, littleEndian)
            : ReadU32(image, 32, littleEndian);
        ushort sectionHeaderEntrySize = ReadU16(image, is64Bit ? 58 : 46, littleEndian);
        ulong declaredSectionCount = ReadU16(image, is64Bit ? 60 : 48, littleEndian);

        if (sectionHeaderOffset == 0 || sectionHeaderEntrySize < minimumSectionHeaderSize ||
            !RangeInside(sectionHeaderOffset, sectionHeaderEntrySize, (ulong)image.Length))
            return Array.Empty<ElfFunctionSymbol>();

        if (declaredSectionCount == 0)
        {
            int sectionZero = checked((int)sectionHeaderOffset);
            declaredSectionCount = is64Bit
                ? ReadU64(image, sectionZero + 32, littleEndian)
                : ReadU32(image, sectionZero + 20, littleEndian);
        }

        if (declaredSectionCount == 0 || declaredSectionCount > MaximumElfSections ||
            !RangeInside(sectionHeaderOffset,
                (ulong)sectionHeaderEntrySize * declaredSectionCount,
                (ulong)image.Length))
            return Array.Empty<ElfFunctionSymbol>();

        var sections = new ElfSectionRecord[(int)declaredSectionCount];
        for (int index = 0; index < sections.Length; index++)
        {
            int offset = checked((int)(sectionHeaderOffset + (ulong)index * sectionHeaderEntrySize));
            uint type = ReadU32(image, offset + 4, littleEndian);
            ulong fileOffset = is64Bit
                ? ReadU64(image, offset + 24, littleEndian)
                : ReadU32(image, offset + 16, littleEndian);
            ulong size = is64Bit
                ? ReadU64(image, offset + 32, littleEndian)
                : ReadU32(image, offset + 20, littleEndian);
            uint link = is64Bit
                ? ReadU32(image, offset + 40, littleEndian)
                : ReadU32(image, offset + 24, littleEndian);
            ulong entrySize = is64Bit
                ? ReadU64(image, offset + 56, littleEndian)
                : ReadU32(image, offset + 36, littleEndian);

            sections[index] = new ElfSectionRecord(type, fileOffset, size, link, entrySize);
        }

        var symbols = new List<ElfFunctionSymbol>();
        int examinedSymbols = 0;
        foreach (ElfSectionRecord symbolTable in sections)
        {
            if (symbolTable.Type != 2 || // SHT_SYMTAB; dynamic symbols are handled above.
                symbolTable.Link >= sections.Length ||
                symbolTable.EntrySize < (ulong)minimumSymbolSize ||
                symbolTable.Size == 0 ||
                symbolTable.Size % symbolTable.EntrySize != 0 ||
                !RangeInside(symbolTable.FileOffset, symbolTable.Size, (ulong)image.Length))
                continue;

            ElfSectionRecord stringTable = sections[symbolTable.Link];
            if (stringTable.Type != 3 || stringTable.Size == 0 ||
                !RangeInside(stringTable.FileOffset, stringTable.Size, (ulong)image.Length) ||
                stringTable.FileOffset > int.MaxValue)
                continue;

            int stringLength = (int)Math.Min(stringTable.Size, (ulong)MaximumElfStringTableBytes);
            ReadOnlySpan<byte> strings = image.AsSpan((int)stringTable.FileOffset, stringLength);
            ulong symbolCount = symbolTable.Size / symbolTable.EntrySize;

            for (ulong index = 0; index < symbolCount && examinedSymbols < MaximumElfSymbols; index++)
            {
                examinedSymbols++;
                ulong entryOffset = symbolTable.FileOffset + index * symbolTable.EntrySize;
                if (entryOffset > int.MaxValue)
                    break;
                int offset = (int)entryOffset;

                uint nameOffset = ReadU32(image, offset, littleEndian);
                byte info = image[offset + (is64Bit ? 4 : 12)];
                ushort sectionIndex = ReadU16(image, offset + (is64Bit ? 6 : 14), littleEndian);
                if ((info & 0x0F) != 2 || sectionIndex == 0 ||
                    sectionIndex >= sections.Length || sections[sectionIndex].Type == 0 ||
                    sectionIndex >= 0xFF00 || nameOffset == 0 || nameOffset >= strings.Length)
                    continue;

                ulong address = is64Bit
                    ? ReadU64(image, offset + 8, littleEndian)
                    : ReadU32(image, offset + 4, littleEndian);
                ulong size = is64Bit
                    ? ReadU64(image, offset + 16, littleEndian)
                    : ReadU32(image, offset + 8, littleEndian);
                if (address == 0 || size == 0)
                    continue;

                ReadOnlySpan<byte> remaining = strings[(int)nameOffset..];
                int terminator = remaining[..Math.Min(remaining.Length, MaximumElfSymbolNameBytes)].IndexOf((byte)0);
                if (terminator <= 0)
                    continue;

                string name = Encoding.UTF8.GetString(remaining[..terminator]);
                if (!string.IsNullOrWhiteSpace(name))
                    symbols.Add(new ElfFunctionSymbol(name, address, size));
            }
        }

        return symbols;
    }

    private static IReadOnlyList<FunctionTarget> DiscoverMachOSymbolTargets(
        byte[] image,
        MachOMetadata machO,
        ulong entryPoint)
    {
        if (machO.Symbols.Count == 0 || machO.Sections.Count == 0)
            return Array.Empty<FunctionTarget>();

        // Mach-O nlist records do not contain function sizes. Restrict candidates to
        // named N_SECT symbols in __text sections, then infer each bounded extent from
        // the next symbol in the same section (or the section end for the final symbol).
        var candidates = new List<(int Section, string Name, string Binding, ulong Address)>();
        int examined = 0;
        foreach (MachOSymbolInfo symbol in machO.Symbols)
        {
            if (++examined > MaximumElfSymbols)
                break;
            if (symbol.Type != "Section" || string.IsNullOrWhiteSpace(symbol.Name) ||
                !symbol.Section.StartsWith("Section #", StringComparison.Ordinal) ||
                !int.TryParse(symbol.Section.AsSpan("Section #".Length),
                    System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out int ordinal) ||
                ordinal < 1 || ordinal > machO.Sections.Count ||
                !TryParseHex(symbol.Value, out ulong address))
                continue;

            MachOSectionInfo section = machO.Sections[ordinal - 1];
            if (!TryGetMachOExecutableTextSection(
                    machO, section, out ulong sectionAddress, out ulong sectionSize, out _) ||
                address < sectionAddress || address >= sectionAddress + sectionSize)
                continue;

            candidates.Add((ordinal, symbol.Name, symbol.Binding, address));
        }

        if (candidates.Count == 0)
            return Array.Empty<FunctionTarget>();

        var targets = new List<FunctionTarget>();
        var seenAddresses = new HashSet<ulong> { entryPoint };
        foreach (var sectionGroup in candidates
            .GroupBy(item => item.Section)
            .OrderBy(group => group.Key))
        {
            MachOSectionInfo section = machO.Sections[sectionGroup.Key - 1];
            if (!TryGetMachOExecutableTextSection(
                    machO, section, out ulong sectionAddress, out ulong sectionSize, out ulong sectionFileOffset))
                continue;

            ulong sectionEnd = sectionAddress + sectionSize;
            ulong sectionFileEnd = sectionFileOffset + sectionSize;
            var ordered = sectionGroup
                .GroupBy(item => item.Address)
                .Select(group => group
                    .OrderByDescending(item => item.Binding.Equals("External", StringComparison.Ordinal))
                    .ThenBy(item => item.Name, StringComparer.Ordinal)
                    .First())
                .OrderBy(item => item.Address)
                .ToArray();

            for (int index = 0; index < ordered.Length && targets.Count < MaximumFunctionTargets; index++)
            {
                var symbol = ordered[index];
                if (symbol.Address == entryPoint || !seenAddresses.Add(symbol.Address))
                    continue;

                ulong boundary = sectionEnd;
                for (int next = index + 1; next < ordered.Length; next++)
                {
                    if (ordered[next].Address > symbol.Address)
                    {
                        boundary = ordered[next].Address;
                        break;
                    }
                }

                ulong inferredSize = boundary - symbol.Address;
                ulong delta = symbol.Address - sectionAddress;
                if (inferredSize == 0 || delta >= sectionSize ||
                    sectionFileOffset > ulong.MaxValue - delta)
                    continue;

                ulong fileOffset = sectionFileOffset + delta;
                int length = (int)Math.Min(inferredSize, (ulong)MaximumBytes);
                if (length <= 0 || fileOffset > int.MaxValue ||
                    fileOffset < sectionFileOffset || fileOffset > sectionFileEnd ||
                    (ulong)length > sectionFileEnd - fileOffset ||
                    !RangeInside(fileOffset, (ulong)length, (ulong)image.Length))
                    continue;

                targets.Add(new FunctionTarget(symbol.Name, symbol.Address, fileOffset, length));
            }

            if (targets.Count >= MaximumFunctionTargets)
                break;
        }

        return targets;
    }

    private static bool TryGetMachOExecutableTextSection(
        MachOMetadata machO,
        MachOSectionInfo section,
        out ulong sectionAddress,
        out ulong sectionSize,
        out ulong sectionFileOffset)
    {
        sectionAddress = 0;
        sectionSize = 0;
        sectionFileOffset = 0;

        if (section.Name != "__text" || section.Segment is not ("__TEXT" or "__TEXT_EXEC") ||
            (section.Flags & 0xFF) is 0x1 or 0xC or 0x12 || // S_ZEROFILL variants are not file-backed code.
            !TryParseHex(section.Address, out sectionAddress) ||
            !TryParseHex(section.Size, out sectionSize) ||
            !TryParseHex(section.FileOffset, out sectionFileOffset) ||
            sectionSize == 0 || sectionSize > ulong.MaxValue - sectionAddress ||
            sectionSize > ulong.MaxValue - sectionFileOffset)
            return false;

        MachOSegmentInfo? segment = machO.Segments.FirstOrDefault(candidate =>
            candidate.Name.Equals(section.Segment, StringComparison.Ordinal));
        if (segment is null || !segment.InitialProtection.Contains('x') ||
            !TryParseHex(segment.VirtualAddress, out ulong segmentAddress) ||
            !TryParseHex(segment.VirtualSize, out ulong segmentVirtualSize) ||
            !TryParseHex(segment.FileOffset, out ulong segmentFileOffset) ||
            !TryParseHex(segment.FileSize, out ulong segmentFileSize) ||
            sectionAddress < segmentAddress || sectionFileOffset < segmentFileOffset)
            return false;

        ulong virtualDelta = sectionAddress - segmentAddress;
        ulong fileDelta = sectionFileOffset - segmentFileOffset;
        if (!RangeInside(virtualDelta, sectionSize, segmentVirtualSize) ||
            !RangeInside(fileDelta, sectionSize, segmentFileSize) ||
            segmentFileOffset > ulong.MaxValue - virtualDelta ||
            segmentFileOffset + virtualDelta != sectionFileOffset)
            return false;

        return true;
    }

    private static bool TryParseHex(string value, out ulong parsed)
    {
        parsed = 0;
        return value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
            ulong.TryParse(value.AsSpan(2), System.Globalization.NumberStyles.HexNumber,
                System.Globalization.CultureInfo.InvariantCulture, out parsed);
    }

    private static bool TryGetEntryCode(
        byte[] image,
        ExecutableRange range,
        ulong entryPoint,
        out byte[] code,
        out ulong fileOffset)
    {
        code = Array.Empty<byte>();
        fileOffset = 0;
        if (entryPoint < range.VirtualAddress)
            return false;

        ulong delta = entryPoint - range.VirtualAddress;
        if (delta >= range.FileSize || range.FileOffset > ulong.MaxValue - delta)
            return false;

        fileOffset = range.FileOffset + delta;
        if (!RangeInside(fileOffset, 1, (ulong)image.Length))
            return false;

        ulong availableSegment = range.FileSize - delta;
        ulong availableFile = (ulong)image.Length - fileOffset;
        int length = (int)Math.Min((ulong)MaximumBytes, Math.Min(availableSegment, availableFile));
        if (length <= 0 || fileOffset > int.MaxValue)
            return false;

        code = image.AsSpan((int)fileOffset, length).ToArray();
        return true;
    }

    private static string Decode(
        byte[] code,
        int bitness,
        ulong entryPoint,
        ulong fileOffset,
        string format,
        CancellationToken cancellationToken,
        string targetName)
    {
        var builder = new StringBuilder();
        builder.AppendLine("UMVEIL / PORTABLE NATIVE DISASSEMBLY");
        builder.AppendLine($"Format: {format}");
        builder.AppendLine($"Architecture: x{bitness}");
        builder.AppendLine($"Target: {targetName}");
        builder.AppendLine($"Entry point: 0x{entryPoint:X}");
        builder.AppendLine($"File offset: 0x{fileOffset:X}");
        builder.AppendLine("Mode: bounded linear instruction preview; the file was read only and never executed.");
        builder.AppendLine("NOTE: This is not source reconstruction. Linear decoding may include embedded data or unreachable bytes.");
        builder.AppendLine();
        builder.AppendLine("ADDRESS           FILE OFFSET     BYTES                 INSTRUCTION");

        var formatter = new MasmFormatter();
        formatter.Options.FirstOperandCharIndex = 10;
        var output = new StringOutput();
        var decoder = Iced.Intel.Decoder.Create(bitness, new ByteArrayCodeReader(code));
        decoder.IP = entryPoint;

        var decoded = new List<DecodedInstruction>(MaximumInstructions);
        ulong endAddress;
        try
        {
            endAddress = checked(entryPoint + (uint)code.Length);
        }
        catch (OverflowException)
        {
            throw new InvalidDataException("The decoded virtual-address range overflows.");
        }

        while (decoder.IP < endAddress && decoded.Count < MaximumInstructions)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Instruction instruction = decoder.Decode();
            if (instruction.Length <= 0 || instruction.IP < entryPoint)
                break;

            ulong relative = instruction.IP - entryPoint;
            if (relative > (ulong)code.Length ||
                relative + (uint)instruction.Length > (ulong)code.Length)
                break;

            int byteOffset = (int)relative;
            string bytes = Convert.ToHexString(code.AsSpan(byteOffset, instruction.Length));
            formatter.Format(instruction, output);
            string rendered = output.ToStringAndReset();
            bool directRelative =
                instruction.Op0Kind is OpKind.NearBranch16 or OpKind.NearBranch32 or OpKind.NearBranch64;

            decoded.Add(new DecodedInstruction(
                instruction.IP,
                fileOffset + (ulong)byteOffset,
                instruction.Length,
                bytes,
                rendered,
                instruction.FlowControl,
                directRelative ? instruction.NearBranchTarget : null));

            builder.Append(instruction.IP.ToString("X16"));
            builder.Append("  ");
            builder.Append((fileOffset + (ulong)byteOffset).ToString("X12"));
            builder.Append("  ");
            builder.Append(bytes.PadRight(20));
            builder.Append("  ");
            builder.AppendLine(rendered);
        }

        var references = new List<string>();
        foreach (DecodedInstruction instruction in decoded)
        {
            bool isCall = instruction.FlowControl is FlowControl.Call or FlowControl.IndirectCall;
            bool isBranch = instruction.FlowControl is FlowControl.ConditionalBranch or
                FlowControl.UnconditionalBranch or FlowControl.IndirectBranch;
            if (!isCall && !isBranch)
                continue;

            if (references.Count >= MaximumInstructions)
                break;

            string kind = isCall ? "CALL" : "BRANCH";
            references.Add(instruction.DirectTarget is ulong target
                ? $"{kind} 0x{instruction.Address:X} -> 0x{target:X} ({instruction.FlowControl})"
                : $"{kind} 0x{instruction.Address:X} -> indirect target ({instruction.FlowControl})");
        }

        builder.AppendLine();
        builder.AppendLine($"Decoded instructions: {decoded.Count} (limit {MaximumInstructions}); byte window: {code.Length} (limit {MaximumBytes}).");
        builder.AppendLine("Direct calls and branch references:");
        if (references.Count == 0)
            builder.AppendLine("  (none observed in the bounded entry-point window)");
        else
            foreach (string reference in references)
                builder.AppendLine("  " + reference);

        IReadOnlyList<BasicBlock> blocks = BuildPartialControlFlowGraph(decoded);
        builder.AppendLine();
        builder.AppendLine("BASIC BLOCKS (PARTIAL CFG)");
        builder.AppendLine("Block  Address range                 Instructions  Reachability  Successors");
        if (blocks.Count == 0)
        {
            builder.AppendLine("  (no complete instructions were decoded)");
        }
        else
        {
            HashSet<int> reachable = FindReachableBlocks(blocks);
            foreach (BasicBlock block in blocks)
            {
                string successors = block.Successors.Count == 0
                    ? "(none observed)"
                    : string.Join(", ", block.Successors.Select(index =>
                        $"B{index}@0x{blocks[index].StartAddress:X}"));
                builder.AppendLine(
                    $"B{block.Index,-4}  0x{block.StartAddress:X}-0x{block.EndAddress:X}  " +
                    $"{block.Instructions.Count,-12}  {(reachable.Contains(block.Index) ? "Reachable" : "Not reached"),-12}  {successors}");
            }

            builder.AppendLine("Reachability follows only observed direct and fall-through edges inside the decoded window. Indirect targets remain unresolved.");
            builder.AppendLine("A block not reached in this bounded linear model is not proof of dead code; the window may contain embedded data or undecoded control flow.");
        }

        if (decoded.Count == MaximumInstructions || code.Length == MaximumBytes)
            builder.AppendLine("NOTE: The instruction or byte-window limit was reached; the remaining executable range was not decoded.");

        return builder.ToString();
    }

    private static IReadOnlyList<BasicBlock> BuildPartialControlFlowGraph(
        IReadOnlyList<DecodedInstruction> instructions)
    {
        if (instructions.Count == 0)
            return Array.Empty<BasicBlock>();

        var instructionIndexByAddress = instructions
            .Select((instruction, index) => (instruction.Address, index))
            .ToDictionary(item => item.Address, item => item.index);

        var blockStartIndexes = new SortedSet<int> { 0 };
        foreach (DecodedInstruction instruction in instructions)
        {
            if (instruction.DirectTarget is ulong target &&
                instruction.FlowControl is FlowControl.ConditionalBranch or FlowControl.UnconditionalBranch &&
                instructionIndexByAddress.TryGetValue(target, out int targetIndex))
            {
                blockStartIndexes.Add(targetIndex);
            }

            if (instruction.FlowControl is FlowControl.ConditionalBranch or
                FlowControl.UnconditionalBranch or FlowControl.IndirectBranch or
                FlowControl.Return or FlowControl.Exception)
            {
                ulong nextAddress = instruction.Address + (uint)instruction.Length;
                if (instructionIndexByAddress.TryGetValue(nextAddress, out int nextIndex))
                    blockStartIndexes.Add(nextIndex);
            }
        }

        int[] starts = blockStartIndexes.ToArray();
        var blocks = new List<BasicBlock>(starts.Length);
        var blockIndexByStartAddress = new Dictionary<ulong, int>();
        for (int blockIndex = 0; blockIndex < starts.Length; blockIndex++)
            blockIndexByStartAddress[instructions[starts[blockIndex]].Address] = blockIndex;

        for (int blockIndex = 0; blockIndex < starts.Length; blockIndex++)
        {
            int first = starts[blockIndex];
            int endExclusive = blockIndex + 1 < starts.Length
                ? starts[blockIndex + 1]
                : instructions.Count;
            DecodedInstruction[] blockInstructions = instructions
                .Skip(first).Take(endExclusive - first).ToArray();
            DecodedInstruction last = blockInstructions[^1];
            ulong blockEnd = last.Address + (uint)last.Length;
            var successors = new HashSet<int>();

            if (last.FlowControl is FlowControl.ConditionalBranch or FlowControl.UnconditionalBranch)
            {
                if (last.DirectTarget is ulong branchTarget &&
                    blockIndexByStartAddress.TryGetValue(branchTarget, out int targetBlock))
                    successors.Add(targetBlock);

                if (last.FlowControl == FlowControl.ConditionalBranch)
                {
                    ulong fallThrough = last.Address + (uint)last.Length;
                    if (blockIndexByStartAddress.TryGetValue(fallThrough, out int fallThroughBlock))
                        successors.Add(fallThroughBlock);
                }
            }
            else if (last.FlowControl is not (FlowControl.Return or FlowControl.Exception or FlowControl.IndirectBranch))
            {
                ulong fallThrough = last.Address + (uint)last.Length;
                if (blockIndexByStartAddress.TryGetValue(fallThrough, out int fallThroughBlock))
                    successors.Add(fallThroughBlock);
            }

            blocks.Add(new BasicBlock(
                blockIndex,
                blockInstructions[0].Address,
                blockEnd,
                blockInstructions,
                successors.Order().ToArray()));
        }

        return blocks;
    }

    private static HashSet<int> FindReachableBlocks(IReadOnlyList<BasicBlock> blocks)
    {
        var reachable = new HashSet<int>();
        if (blocks.Count == 0)
            return reachable;

        var pending = new Queue<int>();
        pending.Enqueue(0);
        while (pending.Count > 0)
        {
            int current = pending.Dequeue();
            if (!reachable.Add(current))
                continue;
            foreach (int successor in blocks[current].Successors)
                if (!reachable.Contains(successor))
                    pending.Enqueue(successor);
        }

        return reachable;
    }

    private static void VerifyHash(byte[] image, string expectedHex)
    {
        byte[] expected;
        try
        {
            expected = Convert.FromHexString(expectedHex);
        }
        catch (FormatException exception)
        {
            throw new InvalidDataException("The SHA-256 value from the analysis result has an invalid format.", exception);
        }

        byte[] actual = SHA256.HashData(image);
        if (expected.Length != actual.Length ||
            !CryptographicOperations.FixedTimeEquals(expected, actual))
            throw new InvalidDataException("The file changed after initial analysis. Import it again.");
    }

    private static bool IsHexAddress(string value) =>
        value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
        ulong.TryParse(value.AsSpan(2), System.Globalization.NumberStyles.HexNumber,
            System.Globalization.CultureInfo.InvariantCulture, out ulong address) &&
        address != 0;

    private static ushort ReadU16(byte[] data, int offset, bool littleEndian) =>
        littleEndian
            ? System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(offset, 2))
            : System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset, 2));

    private static uint ReadU32(byte[] data, int offset, bool littleEndian) =>
        littleEndian
            ? System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset, 4))
            : System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(offset, 4));

    private static ulong ReadU64(byte[] data, int offset, bool littleEndian) =>
        littleEndian
            ? System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(offset, 8))
            : System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(offset, 8));

    private static bool RangeInside(ulong offset, ulong size, ulong total) =>
        offset <= total && size <= total - offset;
}
