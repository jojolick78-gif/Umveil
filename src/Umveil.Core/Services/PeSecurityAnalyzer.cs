using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>PE layout and mitigation triage; findings are not proof of exploitability or malicious intent.</summary>
internal static class PeSecurityAnalyzer
{
    private const uint SectionExecute = 0x20000000;
    private const uint SectionWrite = 0x80000000;
    private const ushort DynamicBase = 0x0040;
    private const ushort NxCompatible = 0x0100;
    private const ushort GuardCf = 0x4000;

    private static readonly Lazy<NativeFunctions?> Native = new(LoadNative);

    public static IReadOnlyList<PeSecurityFinding> Analyze(PeInspection image, long fileLength)
    {
        ArgumentNullException.ThrowIfNull(image);
        if (Native.Value is { } native && native.TryAnalyze(image, fileLength) is { } findings)
            return findings;

        return AnalyzeManaged(image, fileLength);
    }

    private static IReadOnlyList<PeSecurityFinding> AnalyzeManaged(PeInspection image, long fileLength)
    {
        var findings = new List<PeSecurityFinding>();
        void Add(string id, string severity, string title, string evidence, string description, string recommendation, string confidence)
        {
            if (findings.Count < 128)
                findings.Add(new PeSecurityFinding(id, severity, title, evidence, description, recommendation, confidence));
        }

        if (image.SizeOfHeaders > (ulong)fileLength)
            Add("UMV-PE-015", "High", "PE headers extend beyond end of file",
                $"SizeOfHeaders 0x{image.SizeOfHeaders:X}; file size 0x{fileLength:X}.",
                "The optional header declares a header range larger than the inspected file.",
                "Treat the image as truncated or malformed and verify SizeOfHeaders and the section table.", "High");

        if (image.DeclaredSectionCount != image.SectionLayouts.Count)
            Add("UMV-PE-012", "Medium", "Section table is incomplete",
                $"Declared {image.DeclaredSectionCount}; parsed {image.SectionLayouts.Count}.",
                "The PE header declares a different number of sections than Umveil could safely read. Some section metadata may be missing.",
                "Inspect the section table and confirm every declared section header is present.", "High");

        foreach (PeSectionLayout section in image.SectionLayouts)
        {
            bool executable = (section.Characteristics & SectionExecute) != 0;
            bool writable = (section.Characteristics & SectionWrite) != 0;
            if (executable && writable)
                Add("UMV-PE-001", "Medium", "Section is both writable and executable",
                    $"{section.Name}: characteristics 0x{section.Characteristics:X8}.",
                    "A writable and executable section can permit code modification followed by execution. Some runtimes and packers legitimately use this layout.",
                    "Review why the section needs both permissions; separate writable data from executable code where possible.", "High");

            if (section.RawSize > 0 && (ulong)section.RawPointer + section.RawSize > (ulong)fileLength)
                Add("UMV-PE-007", "High", "Section raw data extends beyond end of file",
                    $"{section.Name}: offset 0x{section.RawPointer:X8}, size 0x{section.RawSize:X8}, file size 0x{fileLength:X}.",
                    "The section's declared on-disk range is not fully contained in the file. This may indicate a truncated or malformed image.",
                    "Treat the file as malformed until its section table and actual file length have been reconciled.", "High");

            if (section.RawSize > 0 && section.RawPointer < image.SizeOfHeaders)
                Add("UMV-PE-009", "Medium", "Section raw data overlaps PE headers",
                    $"{section.Name}: raw offset 0x{section.RawPointer:X8} is below SizeOfHeaders 0x{image.SizeOfHeaders:X8}.",
                    "The section's raw data begins inside the range declared for PE headers. Overlapping header and section data can confuse parsers.",
                    "Review the file with an independent PE parser and verify the declared header and section offsets.", "High");
        }

        for (int i = 0; i < image.SectionLayouts.Count; i++)
        {
            PeSectionLayout a = image.SectionLayouts[i];
            ulong aVaStart = a.VirtualAddress;
            ulong aVaEnd = aVaStart + Math.Max(a.VirtualSize, a.RawSize);

            for (int j = i + 1; j < image.SectionLayouts.Count; j++)
            {
                PeSectionLayout b = image.SectionLayouts[j];
                ulong bVaStart = b.VirtualAddress;
                ulong bVaEnd = bVaStart + Math.Max(b.VirtualSize, b.RawSize);

                // Virtual ranges exist even when a section has no file-backed bytes (for example, .bss).
                if (aVaStart < bVaEnd && bVaStart < aVaEnd)
                    Add("UMV-PE-013", "Medium", "Section virtual ranges overlap",
                        $"{a.Name} [0x{aVaStart:X}-0x{aVaEnd:X}) overlaps {b.Name} [0x{bVaStart:X}-0x{bVaEnd:X}).",
                        "Two sections claim overlapping virtual address ranges. This is unusual but can occur in specialized images.",
                        "Review section alignment and compare virtual ranges using an independent PE parser.", "Medium");

                // Raw-range overlap is meaningful only when both sections have file-backed data.
                if (a.RawSize == 0 || b.RawSize == 0)
                    continue;

                ulong aRawStart = a.RawPointer, aRawEnd = aRawStart + a.RawSize;
                ulong bRawStart = b.RawPointer, bRawEnd = bRawStart + b.RawSize;
                if (aRawStart < bRawEnd && bRawStart < aRawEnd)
                    Add("UMV-PE-008", "Medium", "Section raw ranges overlap",
                        $"{a.Name} [0x{aRawStart:X}-0x{aRawEnd:X}) overlaps {b.Name} [0x{bRawStart:X}-0x{bRawEnd:X}).",
                        "Two section headers describe overlapping ranges in the file. Different tools may interpret the same bytes as different sections.",
                        "Inspect both section headers and compare the file with a trusted PE parsing tool.", "High");
            }
        }

        if (image.EntryPointRva != 0)
        {
            PeSectionLayout? entry = image.SectionLayouts.FirstOrDefault(section =>
            {
                ulong start = section.VirtualAddress, end = start + Math.Max(section.VirtualSize, section.RawSize);
                return image.EntryPointRva >= start && image.EntryPointRva < end;
            });
            if (entry is null || (entry.Characteristics & SectionExecute) == 0)
                Add("UMV-PE-006", "Medium", "Entry point is not inside an executable section",
                    $"Entry point RVA 0x{image.EntryPointRva:X8}.",
                    "The declared entry point does not fall inside a section marked executable. This may indicate an unusual or malformed image.",
                    "Confirm the entry-point RVA, section virtual ranges and executable permission flags.", "High");
        }

        if ((image.DllCharacteristics & DynamicBase) == 0)
            Add("UMV-PE-002", "Low", "ASLR compatibility flag is not set",
                $"DllCharacteristics 0x{image.DllCharacteristics:X4}; DYNAMIC_BASE is absent.",
                "The PE header does not advertise support for address-space layout randomization. This is a mitigation observation, not proof of exploitability.",
                "For supported executable images, enable relocation information and build with ASLR support.", "High");
        if ((image.DllCharacteristics & NxCompatible) == 0)
            Add("UMV-PE-003", "Low", "DEP / NX compatibility flag is not set",
                $"DllCharacteristics 0x{image.DllCharacteristics:X4}; NX_COMPAT is absent.",
                "The PE header does not advertise compatibility with hardware-enforced data execution prevention.",
                "For supported executable images, build with DEP / NX compatibility enabled and verify runtime requirements.", "High");
        if ((image.DllCharacteristics & GuardCf) == 0)
            Add("UMV-PE-004", "Info", "Control Flow Guard flag is not set",
                $"DllCharacteristics 0x{image.DllCharacteristics:X4}; GUARD_CF is absent.",
                "The PE header does not advertise Control Flow Guard instrumentation. This flag alone does not establish whether CFG is available or enforced for the process.",
                "Consider enabling Control Flow Guard in supported toolchains and validate the load configuration directory.", "High");

        bool anyCertificateField = image.CertificateTableOffset != 0 || image.CertificateTableSize != 0;
        bool hasCertificate = image.CertificateTableOffset != 0 && image.CertificateTableSize != 0;
        if (anyCertificateField && !hasCertificate)
            Add("UMV-PE-010", "High", "Certificate table directory is incomplete",
                $"File offset 0x{image.CertificateTableOffset:X8}, size 0x{image.CertificateTableSize:X8}.",
                "The PE security directory has only one of its offset and size fields set.",
                "Verify the security directory against the PE specification and a trusted parser.", "High");
        else if (hasCertificate && (ulong)image.CertificateTableOffset + image.CertificateTableSize > (ulong)fileLength)
            Add("UMV-PE-010", "High", "Certificate table exceeds end of file",
                $"File offset 0x{image.CertificateTableOffset:X8}, size 0x{image.CertificateTableSize:X8}, file size 0x{fileLength:X}.",
                "The security directory's file-offset range is not contained in the file.",
                "Treat the certificate directory as malformed and verify the image with an independent parser.", "High");
        else if (!hasCertificate)
            Add("UMV-PE-005", "Info", "No embedded Authenticode certificate table",
                "IMAGE_DIRECTORY_ENTRY_SECURITY is absent.",
                "No embedded Authenticode certificate table was found. The file may still be signed through an external catalog; this check does not validate signer trust.",
                "Check the file's signature and publisher with Windows or another trusted signature-verification tool.", "High");

        ulong knownEnd = image.SizeOfHeaders;
        foreach (PeSectionLayout section in image.SectionLayouts)
        {
            if (section.RawSize == 0) continue;
            ulong end = (ulong)section.RawPointer + section.RawSize;
            if (end <= (ulong)fileLength && end > knownEnd) knownEnd = end;
        }
        if (knownEnd < (ulong)fileLength)
        {
            ulong trailing = (ulong)fileLength - knownEnd;
            bool certificateIsTail = hasCertificate && image.CertificateTableOffset == knownEnd &&
                (ulong)image.CertificateTableOffset + image.CertificateTableSize == (ulong)fileLength;
            if (!certificateIsTail)
                Add("UMV-PE-011", "Info", "Data exists after the last section's raw data",
                    $"{trailing:N0} trailing byte(s), starting at file offset 0x{knownEnd:X}.",
                    "The file contains trailing bytes not covered by parsed headers or section raw ranges. This may be an overlay, appended metadata, or a valid custom format.",
                    "Inspect the trailing bytes and determine whether they are documented application data, a signature-related region, or an unexpected overlay.", "Medium");
        }

        if (image.SizeOfImage != 0)
        {
            ulong maxVirtualEnd = 0;
            foreach (PeSectionLayout section in image.SectionLayouts)
            {
                ulong end = (ulong)section.VirtualAddress + Math.Max(section.VirtualSize, section.RawSize);
                if (end > maxVirtualEnd) maxVirtualEnd = end;
            }
            if (maxVirtualEnd > image.SizeOfImage)
                Add("UMV-PE-014", "High", "Section virtual range exceeds SizeOfImage",
                    $"Observed end 0x{maxVirtualEnd:X}; SizeOfImage 0x{image.SizeOfImage:X8}.",
                    "At least one declared section extends beyond the total image size recorded in the optional header.",
                    "Verify section alignment, virtual sizes and SizeOfImage with a trusted PE parser.", "High");
        }
        return findings;
    }

    private static NativeFunctions? LoadNative()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        string libraryPath = Path.Combine(AppContext.BaseDirectory, "umveil_native.dll");
        if (!NativeLibrary.TryLoad(libraryPath, out IntPtr library))
            return null;

        try
        {
            var analyze = Marshal.GetDelegateForFunctionPointer<AnalyzePeDelegate>(
                NativeLibrary.GetExport(library, "umveil_analyze_pe_security"));
            var free = Marshal.GetDelegateForFunctionPointer<FreeDelegate>(
                NativeLibrary.GetExport(library, "umveil_free_string"));
            return new NativeFunctions(library, analyze, free);
        }
        catch
        {
            NativeLibrary.Free(library);
            return null;
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr AnalyzePeDelegate(
        IntPtr sections, nuint sectionCount, uint declaredSectionCount,
        uint entryPointRva, ushort dllCharacteristics, uint sizeOfHeaders,
        uint sizeOfImage, uint certificateTableOffset, uint certificateTableSize,
        ulong fileLength);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void FreeDelegate(IntPtr value);

    private sealed class NativeFunctions(IntPtr library, AnalyzePeDelegate analyze, FreeDelegate free)
    {
        private readonly IntPtr _library = library;

        public IReadOnlyList<PeSecurityFinding>? TryAnalyze(PeInspection image, long fileLength)
        {
            if (fileLength < 0 || image.SectionLayouts.Count > 96)
                return null;

            const int stride = 28; // Eight-byte name followed by five little-endian u32 fields.
            byte[] sectionBytes = new byte[image.SectionLayouts.Count * stride];
            for (int index = 0; index < image.SectionLayouts.Count; index++)
            {
                PeSectionLayout section = image.SectionLayouts[index];
                int offset = index * stride;
                byte[] name = Encoding.ASCII.GetBytes(section.Name);
                Array.Copy(name, 0, sectionBytes, offset, Math.Min(name.Length, 8));
                BinaryPrimitives.WriteUInt32LittleEndian(sectionBytes.AsSpan(offset + 8, 4), section.VirtualAddress);
                BinaryPrimitives.WriteUInt32LittleEndian(sectionBytes.AsSpan(offset + 12, 4), section.VirtualSize);
                BinaryPrimitives.WriteUInt32LittleEndian(sectionBytes.AsSpan(offset + 16, 4), section.RawSize);
                BinaryPrimitives.WriteUInt32LittleEndian(sectionBytes.AsSpan(offset + 20, 4), section.RawPointer);
                BinaryPrimitives.WriteUInt32LittleEndian(sectionBytes.AsSpan(offset + 24, 4), section.Characteristics);
            }

            IntPtr sectionPointer = IntPtr.Zero;
            IntPtr jsonPointer = IntPtr.Zero;
            try
            {
                if (sectionBytes.Length > 0)
                {
                    sectionPointer = Marshal.AllocHGlobal(sectionBytes.Length);
                    Marshal.Copy(sectionBytes, 0, sectionPointer, sectionBytes.Length);
                }

                jsonPointer = analyze(
                    sectionPointer,
                    (nuint)image.SectionLayouts.Count,
                    checked((uint)image.DeclaredSectionCount),
                    image.EntryPointRva,
                    image.DllCharacteristics,
                    image.SizeOfHeaders,
                    image.SizeOfImage,
                    image.CertificateTableOffset,
                    image.CertificateTableSize,
                    (ulong)fileLength);

                if (jsonPointer == IntPtr.Zero)
                    return null;

                string? json = Marshal.PtrToStringUTF8(jsonPointer);
                if (string.IsNullOrWhiteSpace(json))
                    return null;

                using JsonDocument document = JsonDocument.Parse(json);
                JsonElement root = document.RootElement;
                if (root.TryGetProperty("error", out _))
                    return null;

                var findings = new List<PeSecurityFinding>();
                foreach (JsonElement item in root.GetProperty("findings").EnumerateArray())
                {
                    findings.Add(new PeSecurityFinding(
                        item.GetProperty("ruleId").GetString() ?? string.Empty,
                        item.GetProperty("severity").GetString() ?? string.Empty,
                        item.GetProperty("title").GetString() ?? string.Empty,
                        item.GetProperty("evidence").GetString() ?? string.Empty,
                        item.GetProperty("description").GetString() ?? string.Empty,
                        item.GetProperty("recommendation").GetString() ?? string.Empty,
                        item.GetProperty("confidence").GetString() ?? string.Empty));
                }

                return findings;
            }
            catch
            {
                // Any ABI or JSON failure falls back to the managed implementation.
                return null;
            }
            finally
            {
                if (jsonPointer != IntPtr.Zero)
                    free(jsonPointer);
                if (sectionPointer != IntPtr.Zero)
                    Marshal.FreeHGlobal(sectionPointer);
                GC.KeepAlive(_library);
            }
        }
    }

}
