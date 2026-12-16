using System.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

internal sealed record PeInspection(
    string Architecture,
    string RuntimeOrLanguage,
    string Subsystem,
    bool IsManaged,
    uint EntryPointRva,
    IReadOnlyList<PeSectionInfo> Sections);

internal static class PeInspector
{
    private const uint PeSignature = 0x00004550;
    private const ushort Pe32Magic = 0x10B;
    private const ushort Pe32PlusMagic = 0x20B;
    private const int MaximumSections = 96;
    private const int SectionHeaderSize = 40;
    private const int CliDirectoryIndex = 14;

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
            uint timestamp = reader.ReadUInt32();
            _ = reader.ReadUInt32(); // PointerToSymbolTable
            _ = reader.ReadUInt32(); // NumberOfSymbols
            ushort optionalHeaderSize = reader.ReadUInt16();
            _ = reader.ReadUInt16(); // Characteristics

            long optionalStart = stream.Position;
            if (optionalHeaderSize < 70 || optionalStart + optionalHeaderSize > stream.Length)
                return null;

            ushort magic = reader.ReadUInt16();
            bool is64Bit = magic == Pe32PlusMagic;
            if (!is64Bit && magic != Pe32Magic)
                return null;

            stream.Position = optionalStart + 16;
            uint entryPointRva = reader.ReadUInt32();

            stream.Position = optionalStart + 68;
            ushort subsystemValue = reader.ReadUInt16();

            int numberOfDirectoriesOffset = is64Bit ? 108 : 92;
            int directoriesOffset = is64Bit ? 112 : 96;
            bool isManaged = false;

            if (optionalHeaderSize >= numberOfDirectoriesOffset + 4)
            {
                stream.Position = optionalStart + numberOfDirectoriesOffset;
                uint directoryCount = reader.ReadUInt32();

                if (directoryCount > CliDirectoryIndex &&
                    optionalHeaderSize >= directoriesOffset + ((CliDirectoryIndex + 1) * 8))
                {
                    stream.Position = optionalStart + directoriesOffset + (CliDirectoryIndex * 8);
                    uint cliHeaderRva = reader.ReadUInt32();
                    uint cliHeaderSize = reader.ReadUInt32();
                    isManaged = cliHeaderRva != 0 && cliHeaderSize != 0;
                }
            }

            var sections = new List<PeSectionInfo>();
            long sectionTableStart = optionalStart + optionalHeaderSize;
            int safeSectionCount = Math.Min(sectionCount, MaximumSections);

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
                _ = reader.ReadUInt32(); // PointerToRawData
                _ = reader.ReadUInt32(); // PointerToRelocations
                _ = reader.ReadUInt32(); // PointerToLinenumbers
                _ = reader.ReadUInt16(); // NumberOfRelocations
                _ = reader.ReadUInt16(); // NumberOfLinenumbers
                uint characteristics = reader.ReadUInt32();

                sections.Add(new PeSectionInfo(
                    string.IsNullOrWhiteSpace(name) ? $"section_{index}" : name,
                    virtualAddress,
                    virtualSize,
                    rawSize,
                    DescribeCharacteristics(characteristics)));
            }

            return new PeInspection(
                DescribeArchitecture(machine),
                isManaged ? ".NET / CLR assembly (точный исходный язык не установлен)" : "Native PE (исходный язык по заголовку не определяется)",
                DescribeSubsystem(subsystemValue),
                isManaged,
                entryPointRva,
                sections);
        }
        catch (Exception exception) when (
            exception is IOException or
            exception is EndOfStreamException or
            exception is ArgumentOutOfRangeException or
            exception is OverflowException)
        {
            return null;
        }
        finally
        {
            stream.Position = originalPosition;
        }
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
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows Console",
        5 => "OS/2 Console",
        7 => "POSIX Console",
        9 => "Windows CE GUI",
        10 => "EFI Application",
        11 => "EFI Boot Service Driver",
        12 => "EFI Runtime Driver",
        13 => "EFI ROM",
        14 => "Xbox",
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
