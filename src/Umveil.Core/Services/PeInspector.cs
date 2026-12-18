using System.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

internal sealed record PeInspection(
    string Architecture, string RuntimeOrLanguage, string Subsystem,
    bool IsManaged, uint EntryPointRva, ushort DllCharacteristics,
    uint SizeOfHeaders, uint SizeOfImage, uint CertificateTableOffset,
    uint CertificateTableSize, int DeclaredSectionCount,
    IReadOnlyList<PeSectionInfo> Sections, IReadOnlyList<PeSectionLayout> SectionLayouts,
    IReadOnlyList<PeImportInfo> Imports, IReadOnlyList<PeExportInfo> Exports);

internal sealed record PeSectionLayout(
    string Name, uint VirtualAddress, uint VirtualSize, uint RawSize, uint RawPointer, uint Characteristics);

internal static class PeInspector
{
    private const uint PeSignature = 0x00004550;
    private const ushort Pe32Magic = 0x10B;
    private const ushort Pe32PlusMagic = 0x20B;
    private const int MaximumSections = 96;
    private const int SectionHeaderSize = 40;
    private const int CliDirectoryIndex = 14;
    private const int ExportDirectoryIndex = 0;
    private const int ImportDirectoryIndex = 1;
    private const int SecurityDirectoryIndex = 4;
    private const int MaximumImportDescriptors = 512;
    private const int MaximumImports = 8192;
    private const int MaximumExports = 4096;
    private const int MaximumImportNameLength = 512;
    private const int MaximumLibraryNameLength = 260;
    private const int CliHeaderMinimumSize = 0x48;
    private const uint CliMetadataRootSignature = 0x424A5342;
    private const uint MaximumCliMetadataRootBytes = 128 * 1024 * 1024;
    private const int MaximumMetadataStreams = 32;
    private const int MaximumMetadataStreamNameBytes = 32;

    private sealed record SectionMap(uint VirtualAddress, uint VirtualSize, uint RawSize, uint RawPointer);
    private readonly record struct DataDirectory(uint Rva, uint Size)
    {
        public bool IsPresent => Rva != 0 && Size != 0;
    }

    public static PeInspection? TryInspect(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead || !stream.CanSeek || stream.Length < 0x40)
            return null;

        long originalPosition = stream.Position;
        try
        {
            using var reader = new BinaryReader(stream, Encoding.ASCII, leaveOpen: true);
            stream.Position = 0x3C;
            int peOffset = reader.ReadInt32();
            if (peOffset < 0x40 || peOffset > stream.Length - 24)
                return null;

            stream.Position = peOffset;
            if (reader.ReadUInt32() != PeSignature)
                return null;

            ushort machine = reader.ReadUInt16();
            ushort sectionCount = reader.ReadUInt16();
            _ = reader.ReadUInt32();
            _ = reader.ReadUInt32();
            _ = reader.ReadUInt32();
            ushort optionalHeaderSize = reader.ReadUInt16();
            _ = reader.ReadUInt16();

            long optionalStart = stream.Position;
            if (optionalHeaderSize < 70 || optionalStart + optionalHeaderSize > stream.Length)
                return null;

            ushort magic = reader.ReadUInt16();
            bool is64Bit = magic == Pe32PlusMagic;
            if (!is64Bit && magic != Pe32Magic)
                return null;

            stream.Position = optionalStart + 16;
            uint entryPointRva = reader.ReadUInt32();
            stream.Position = optionalStart + 56;
            uint sizeOfImage = reader.ReadUInt32();
            stream.Position = optionalStart + 60;
            uint sizeOfHeaders = reader.ReadUInt32();
            stream.Position = optionalStart + 68;
            ushort subsystemValue = reader.ReadUInt16();
            ushort dllCharacteristics = 0;
            if (optionalHeaderSize >= 72)
            {
                stream.Position = optionalStart + 70;
                dllCharacteristics = reader.ReadUInt16();
            }

            int numberOfDirectoriesOffset = is64Bit ? 108 : 92;
            int directoriesOffset = is64Bit ? 112 : 96;
            uint directoryCount = 0;
            if (optionalHeaderSize >= numberOfDirectoriesOffset + 4)
            {
                stream.Position = optionalStart + numberOfDirectoriesOffset;
                directoryCount = reader.ReadUInt32();
            }

            int availableDirectories = optionalHeaderSize > directoriesOffset
                ? (optionalHeaderSize - directoriesOffset) / 8
                : 0;

            DataDirectory exportDirectory = ReadDirectory(reader, stream, optionalStart,
                directoriesOffset, directoryCount, availableDirectories, ExportDirectoryIndex);
            DataDirectory importDirectory = ReadDirectory(reader, stream, optionalStart,
                directoriesOffset, directoryCount, availableDirectories, ImportDirectoryIndex);
            DataDirectory cliDirectory = ReadDirectory(reader, stream, optionalStart,
                directoriesOffset, directoryCount, availableDirectories, CliDirectoryIndex);
            // IMAGE_DIRECTORY_ENTRY_SECURITY stores a file offset, not an RVA.
            DataDirectory certificateDirectory = ReadDirectory(reader, stream, optionalStart,
                directoriesOffset, directoryCount, availableDirectories, SecurityDirectoryIndex);

            var sections = new List<PeSectionInfo>();
            var sectionLayouts = new List<PeSectionLayout>();
            var sectionMaps = new List<SectionMap>();
            long sectionTableStart = optionalStart + optionalHeaderSize;
            int safeSectionCount = Math.Min((int)sectionCount, MaximumSections);

            for (int index = 0; index < safeSectionCount; index++)
            {
                long headerPosition = sectionTableStart + ((long)index * SectionHeaderSize);
                if (headerPosition < 0 || headerPosition + SectionHeaderSize > stream.Length)
                    break;

                stream.Position = headerPosition;
                byte[] nameBytes = reader.ReadBytes(8);
                string name = Encoding.ASCII.GetString(nameBytes).TrimEnd('\0', ' ');
                uint virtualSize = reader.ReadUInt32();
                uint virtualAddress = reader.ReadUInt32();
                uint rawSize = reader.ReadUInt32();
                uint rawPointer = reader.ReadUInt32();
                _ = reader.ReadUInt32();
                _ = reader.ReadUInt32();
                _ = reader.ReadUInt16();
                _ = reader.ReadUInt16();
                uint characteristics = reader.ReadUInt32();

                string sectionName = string.IsNullOrWhiteSpace(name) ? $"section_{index}" : name;
                sections.Add(new PeSectionInfo(sectionName, virtualAddress, virtualSize, rawSize,
                    DescribeCharacteristics(characteristics)));
                sectionLayouts.Add(new PeSectionLayout(sectionName, virtualAddress, virtualSize,
                    rawSize, rawPointer, characteristics));
                sectionMaps.Add(new SectionMap(virtualAddress, virtualSize, rawSize, rawPointer));
            }

            bool isManaged = HasValidCliHeader(
                reader, stream, cliDirectory, sectionMaps, sizeOfHeaders);
            IReadOnlyList<PeImportInfo> imports = ReadImports(
                reader, stream, importDirectory, sectionMaps, sizeOfHeaders, is64Bit);
            IReadOnlyList<PeExportInfo> exports = ReadExports(
                reader, stream, exportDirectory, sectionMaps, sizeOfHeaders);

            return new PeInspection(
                DescribeArchitecture(machine),
                isManaged
                    ? ".NET / CLR assembly (exact source language not determined)"
                    : "Native PE (source language cannot be determined from headers)",
                DescribeSubsystem(subsystemValue), isManaged, entryPointRva,
                dllCharacteristics, sizeOfHeaders, sizeOfImage,
                certificateDirectory.Rva, certificateDirectory.Size, sectionCount,
                sections, sectionLayouts, imports, exports);
        }
        catch (Exception exception) when (
            exception is IOException or ArgumentOutOfRangeException or OverflowException)
        {
            return null;
        }
        finally
        {
            stream.Position = originalPosition;
        }
    }

    private static bool HasValidCliHeader(
        BinaryReader reader,
        Stream stream,
        DataDirectory directory,
        IReadOnlyList<SectionMap> sections,
        uint sizeOfHeaders)
    {
        if (!directory.IsPresent ||
            directory.Size < CliHeaderMinimumSize ||
            !TryMapRva(stream, directory.Rva, CliHeaderMinimumSize,
                sections, sizeOfHeaders, out long headerOffset))
        {
            return false;
        }

        stream.Position = headerOffset;
        uint headerSize = reader.ReadUInt32();
        if (headerSize < CliHeaderMinimumSize || headerSize > directory.Size)
            return false;

        stream.Position = headerOffset + 8;
        uint metadataRva = reader.ReadUInt32();
        uint metadataSize = reader.ReadUInt32();
        if (metadataRva == 0 || metadataSize < 32 ||
            metadataSize > MaximumCliMetadataRootBytes ||
            !TryMapRva(stream, metadataRva, (int)metadataSize,
                sections, sizeOfHeaders, out long metadataOffset))
        {
            return false;
        }

        return HasValidMetadataRoot(reader, stream, metadataOffset, metadataSize);
    }

    private static bool HasValidMetadataRoot(
        BinaryReader reader, Stream stream, long metadataOffset, uint metadataSize)
    {
        try
        {
            stream.Position = metadataOffset;
            if (reader.ReadUInt32() != CliMetadataRootSignature) return false;
            _ = reader.ReadUInt16();
            _ = reader.ReadUInt16();
            uint reserved = reader.ReadUInt32();
            uint versionLength = reader.ReadUInt32();
            if (reserved != 0 || versionLength is 0 or > 256) return false;

            ulong paddedVersionLength = ((ulong)versionLength + 3) & ~3UL;
            ulong cursor = 16 + paddedVersionLength;
            if (cursor + 4 > metadataSize || paddedVersionLength > int.MaxValue) return false;
            byte[] version = reader.ReadBytes((int)versionLength);
            if (version.Length != versionLength) return false;
            int terminatorIndex = Array.IndexOf(version, (byte)0);
            if (terminatorIndex <= 0) return false;
            for (int n = 0; n < terminatorIndex; n++)
                if (version[n] is < 0x20 or > 0x7E) return false;
            for (int n = terminatorIndex; n < version.Length; n++)
                if (version[n] != 0) return false;

            int versionPaddingLength = (int)(paddedVersionLength - versionLength);
            byte[] versionPadding = reader.ReadBytes(versionPaddingLength);
            if (versionPadding.Length != versionPaddingLength ||
                versionPadding.Any(value => value != 0)) return false;

            ushort flags = reader.ReadUInt16();
            ushort streamCount = reader.ReadUInt16();
            if (flags != 0 || streamCount is 0 or > MaximumMetadataStreams) return false;

            cursor += 4;
            var names = new HashSet<string>(StringComparer.Ordinal);
            var streams = new List<(string Name, uint Offset, uint Size)>(streamCount);
            for (int index = 0; index < streamCount; index++)
            {
                if (cursor + 8 > metadataSize) return false;
                stream.Position = metadataOffset + (long)cursor;
                uint offset = reader.ReadUInt32();
                uint size = reader.ReadUInt32();

                var nameBytes = new List<byte>(MaximumMetadataStreamNameBytes);
                bool terminated = false;
                for (int nameIndex = 0; nameIndex < MaximumMetadataStreamNameBytes; nameIndex++)
                {
                    if (cursor + 8 + (uint)nameIndex >= metadataSize) return false;
                    byte value = reader.ReadByte();
                    if (value == 0) { terminated = true; break; }
                    if (value is < 0x20 or > 0x7E) return false;
                    nameBytes.Add(value);
                }
                if (!terminated || nameBytes.Count == 0) return false;

                string name = Encoding.ASCII.GetString(nameBytes.ToArray());
                if (!names.Add(name)) return false;
                ulong nameStorageLength = (ulong)nameBytes.Count + 1;
                ulong paddedNameStorageLength = (nameStorageLength + 3) & ~3UL;
                int paddingLength = checked((int)(paddedNameStorageLength - nameStorageLength));
                byte[] namePadding = reader.ReadBytes(paddingLength);
                if (namePadding.Length != paddingLength ||
                    namePadding.Any(value => value != 0)) return false;

                cursor += 8 + paddedNameStorageLength;
                if ((offset & 3) != 0 || (ulong)offset > metadataSize ||
                    (ulong)size > metadataSize - offset) return false;
                streams.Add((name, offset, size));
            }

            if (streams.Any(item => item.Offset < cursor)) return false;
            var ranges = streams.Where(item => item.Size > 0)
                .OrderBy(item => item.Offset).ToArray();
            for (int n = 1; n < ranges.Length; n++)
            {
                ulong previousEnd = (ulong)ranges[n - 1].Offset + ranges[n - 1].Size;
                if (previousEnd > ranges[n].Offset) return false;
            }

            return streams.Any(item => (item.Name is "#~" or "#-") && item.Size >= 24);
        }
        catch (Exception exception) when (
            exception is IOException or ArgumentOutOfRangeException or OverflowException)
        {
            return false;
        }
    }

    private static DataDirectory ReadDirectory(
        BinaryReader reader, Stream stream, long optionalStart,
        int directoriesOffset, uint directoryCount, int availableDirectories, int index)
    {
        if (directoryCount <= (uint)index || availableDirectories <= index)
            return default;

        long position = optionalStart + directoriesOffset + ((long)index * 8);
        if (position < 0 || position + 8 > stream.Length)
            return default;

        stream.Position = position;
        return new DataDirectory(reader.ReadUInt32(), reader.ReadUInt32());
    }

    private static IReadOnlyList<PeImportInfo> ReadImports(
        BinaryReader reader, Stream stream, DataDirectory directory,
        IReadOnlyList<SectionMap> sections, uint sizeOfHeaders, bool is64Bit)
    {
        var results = new List<PeImportInfo>();
        if (!directory.IsPresent || directory.Size < 20)
            return results;

        int entryWidth = is64Bit ? 8 : 4;
        ulong ordinalFlag = is64Bit ? 0x8000000000000000UL : 0x80000000UL;
        int maximumDescriptors = (int)Math.Min((ulong)MaximumImportDescriptors, (ulong)directory.Size / 20);

        for (int descriptorIndex = 0;
             descriptorIndex < maximumDescriptors && results.Count < MaximumImports;
             descriptorIndex++)
        {
            ulong descriptorRva64 = (ulong)directory.Rva + ((ulong)descriptorIndex * 20);
            if (descriptorRva64 > uint.MaxValue ||
                !TryMapRva(stream, (uint)descriptorRva64, 20, sections, sizeOfHeaders, out long descriptorOffset))
                break;

            stream.Position = descriptorOffset;
            uint originalFirstThunk = reader.ReadUInt32();
            _ = reader.ReadUInt32();
            _ = reader.ReadUInt32();
            uint nameRva = reader.ReadUInt32();
            uint firstThunk = reader.ReadUInt32();

            if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
                break;
            if (nameRva == 0)
                continue;

            string library = ReadAsciiAtRva(
                reader, stream, nameRva, MaximumLibraryNameLength, sections, sizeOfHeaders);
            if (string.IsNullOrWhiteSpace(library))
                library = $"<invalid-library-name@0x{nameRva:X8}>";

            uint lookupRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
            if (lookupRva == 0)
                continue;

            for (int thunkIndex = 0; thunkIndex < MaximumImports && results.Count < MaximumImports; thunkIndex++)
            {
                ulong thunkRva64 = (ulong)lookupRva + ((ulong)thunkIndex * (uint)entryWidth);
                ulong iatRva64 = (ulong)firstThunk + ((ulong)thunkIndex * (uint)entryWidth);
                if (thunkRva64 > uint.MaxValue || iatRva64 > uint.MaxValue)
                    break;
                if (!TryMapRva(stream, (uint)thunkRva64, entryWidth,
                    sections, sizeOfHeaders, out long thunkOffset))
                    break;

                stream.Position = thunkOffset;
                ulong thunkValue = is64Bit ? reader.ReadUInt64() : reader.ReadUInt32();
                if (thunkValue == 0)
                    break;

                if ((thunkValue & ordinalFlag) != 0)
                {
                    ushort ordinal = (ushort)(thunkValue & 0xFFFF);
                    results.Add(new PeImportInfo(
                        library, $"Ordinal #{ordinal}", "Imported by ordinal", (uint)iatRva64));
                    continue;
                }

                if (thunkValue > uint.MaxValue)
                    continue;

                uint importByNameRva = (uint)thunkValue;
                if (!TryMapRva(stream, importByNameRva, 2,
                    sections, sizeOfHeaders, out long hintOffset))
                    continue;

                stream.Position = hintOffset;
                ushort hint = reader.ReadUInt16();
                ulong functionNameRva64 = (ulong)importByNameRva + 2;
                string functionName = functionNameRva64 <= uint.MaxValue
                    ? ReadAsciiAtRva(reader, stream, (uint)functionNameRva64,
                        MaximumImportNameLength, sections, sizeOfHeaders)
                    : string.Empty;
                if (string.IsNullOrWhiteSpace(functionName))
                    functionName = $"<invalid-import-name@0x{importByNameRva:X8}>";

                results.Add(new PeImportInfo(
                    library, functionName, $"Name import · hint {hint}", (uint)iatRva64));
            }
        }

        return results;
    }

    private static IReadOnlyList<PeExportInfo> ReadExports(
        BinaryReader reader, Stream stream, DataDirectory directory,
        IReadOnlyList<SectionMap> sections, uint sizeOfHeaders)
    {
        var results = new List<PeExportInfo>();
        if (!directory.IsPresent || directory.Size < 40 ||
            !TryMapRva(stream, directory.Rva, 40, sections, sizeOfHeaders, out long exportOffset))
            return results;

        stream.Position = exportOffset + 16;
        uint ordinalBase = reader.ReadUInt32();
        uint functionCount = reader.ReadUInt32();
        uint nameCount = reader.ReadUInt32();
        uint functionsRva = reader.ReadUInt32();
        uint namesRva = reader.ReadUInt32();
        uint nameOrdinalsRva = reader.ReadUInt32();

        if (functionCount == 0 || functionCount > MaximumExports || nameCount > MaximumExports)
            return results;

        var namesByIndex = new Dictionary<uint, string>();
        for (uint index = 0; index < nameCount; index++)
        {
            ulong namePointerRva = (ulong)namesRva + ((ulong)index * 4);
            ulong ordinalPointerRva = (ulong)nameOrdinalsRva + ((ulong)index * 2);
            if (namePointerRva > uint.MaxValue || ordinalPointerRva > uint.MaxValue ||
                !TryMapRva(stream, (uint)namePointerRva, 4, sections, sizeOfHeaders, out long namePointerOffset) ||
                !TryMapRva(stream, (uint)ordinalPointerRva, 2, sections, sizeOfHeaders, out long ordinalPointerOffset))
                break;

            stream.Position = namePointerOffset;
            uint functionNameRva = reader.ReadUInt32();
            stream.Position = ordinalPointerOffset;
            ushort functionIndex = reader.ReadUInt16();
            if (functionIndex >= functionCount)
                continue;

            string name = ReadAsciiAtRva(
                reader, stream, functionNameRva, MaximumImportNameLength, sections, sizeOfHeaders);
            if (!string.IsNullOrWhiteSpace(name))
                namesByIndex[functionIndex] = name;
        }

        for (uint index = 0; index < functionCount; index++)
        {
            ulong functionPointerRva = (ulong)functionsRva + ((ulong)index * 4);
            if (functionPointerRva > uint.MaxValue ||
                !TryMapRva(stream, (uint)functionPointerRva, 4, sections, sizeOfHeaders, out long functionPointerOffset))
                break;

            stream.Position = functionPointerOffset;
            uint functionRva = reader.ReadUInt32();
            if (functionRva == 0)
                continue;

            ulong ordinal64 = (ulong)ordinalBase + index;
            if (ordinal64 > uint.MaxValue)
                continue;

            string name = namesByIndex.TryGetValue(index, out string? exportedName)
                ? exportedName
                : "(ordinal only)";

            string? forwarder = null;
            ulong exportDirectoryEnd = (ulong)directory.Rva + directory.Size;
            if (functionRva >= directory.Rva && (ulong)functionRva < exportDirectoryEnd)
            {
                forwarder = ReadAsciiAtRva(
                    reader, stream, functionRva, MaximumImportNameLength, sections, sizeOfHeaders);
            }

            results.Add(new PeExportInfo(name, (uint)ordinal64, functionRva, forwarder));
        }

        return results;
    }

    private static string ReadAsciiAtRva(
        BinaryReader reader, Stream stream, uint rva, int maximumLength,
        IReadOnlyList<SectionMap> sections, uint sizeOfHeaders)
    {
        var bytes = new List<byte>(Math.Min(maximumLength, 64));
        for (int index = 0; index < maximumLength; index++)
        {
            ulong currentRva = (ulong)rva + (uint)index;
            if (currentRva > uint.MaxValue ||
                !TryMapRva(stream, (uint)currentRva, 1, sections, sizeOfHeaders, out long offset))
                break;

            stream.Position = offset;
            byte value = reader.ReadByte();
            if (value == 0)
                break;
            bytes.Add(value);
        }
        return Encoding.ASCII.GetString(bytes.ToArray());
    }

    private static bool TryMapRva(
        Stream stream, uint rva, int length, IReadOnlyList<SectionMap> sections,
        uint sizeOfHeaders, out long fileOffset)
    {
        fileOffset = 0;
        if (length < 0)
            return false;

        ulong requestedEnd = (ulong)rva + (uint)length;
        if (rva < sizeOfHeaders && requestedEnd <= sizeOfHeaders &&
            requestedEnd <= (ulong)stream.Length)
        {
            fileOffset = rva;
            return true;
        }

        foreach (SectionMap section in sections)
        {
            if (rva < section.VirtualAddress)
                continue;

            ulong delta = (ulong)rva - section.VirtualAddress;
            if (delta > section.RawSize || (ulong)length > (ulong)section.RawSize - delta)
                continue;

            ulong offset = (ulong)section.RawPointer + delta;
            ulong end = offset + (uint)length;
            if (end > (ulong)stream.Length || offset > long.MaxValue)
                continue;

            fileOffset = (long)offset;
            return true;
        }
        return false;
    }

    private static string DescribeArchitecture(ushort machine) => machine switch
    {
        0x014C => "x86 (32-bit)",
        0x8664 => "x64 (64-bit)",
        0x01C0 or 0x01C4 => "ARM",
        0xAA64 => "ARM64",
        0x0200 => "IA-64",
        _ => $"Unknown (0x{machine:X4})"
    };

    private static string DescribeSubsystem(ushort subsystem) => subsystem switch
    {
        1 => "Native", 2 => "Windows GUI", 3 => "Windows Console",
        5 => "OS/2 Console", 7 => "POSIX Console", 9 => "Windows CE GUI",
        10 => "EFI Application", 11 => "EFI Boot Service Driver",
        12 => "EFI Runtime Driver", 13 => "EFI ROM", 14 => "Xbox",
        16 => "Windows Boot Application",
        _ => $"Unknown ({subsystem})"
    };

    private static string DescribeCharacteristics(uint flags)
    {
        var values = new List<string>();
        if ((flags & 0x00000020) != 0) values.Add("Code");
        if ((flags & 0x00000040) != 0) values.Add("InitializedData");
        if ((flags & 0x00000080) != 0) values.Add("UninitializedData");
        if ((flags & 0x20000000) != 0) values.Add("Execute");
        if ((flags & 0x40000000) != 0) values.Add("Read");
        if ((flags & 0x80000000) != 0) values.Add("Write");
        return values.Count == 0 ? $"0x{flags:X8}" : string.Join(", ", values);
    }
}
