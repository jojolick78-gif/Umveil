using System.Buffers.Binary;
using System.IO.Compression;
using Umveil.Core.Models;
using Umveil.Core.Services;

internal static class Program
{
    private static async Task<int> Main()
    {
        string tempDirectory = Path.Combine(
            Path.GetTempPath(), "Umveil.SelfTest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDirectory);

        try
        {
            string validPath = Path.Combine(tempDirectory, "native-sample.exe");
            await File.WriteAllBytesAsync(validPath, BuildNativePeSample());

            var analyzer = new FileAnalyzer();
            var result = await analyzer.AnalyzeAsync(validPath);

            Require(result.DetectedFormat == "Windows Portable Executable (PE)",
                "Valid PE image was not identified.");
            Require(result.IsManaged == false,
                "Native PE sample was incorrectly marked as managed.");
            Require(result.PeSecurityFindings.Any(f => f.RuleId == "UMV-PE-002") &&
                    result.PeSecurityFindings.Any(f => f.RuleId == "UMV-PE-003") &&
                    result.PeSecurityFindings.Any(f => f.RuleId == "UMV-PE-005"),
                "PE mitigation and embedded-certificate observations were not generated.");
            Require(result.PeSecurityFindings.Any(f => f.RuleId == "UMV-PE-006"),
                "An entry point outside an executable section was not flagged.");
            Require(result.Architecture == "x64 (64-bit)",
                "PE machine type was not decoded.");
            Require(result.Sections.Count == 1 && result.Sections[0].Name == ".rdata",
                "PE section table was not decoded.");
            Require(result.Imports.Count == 4,
                $"Expected four imports, got {result.Imports.Count}.");
            Require(result.Imports.All(item => item.Library == "KERNEL32.dll"),
                "Imported library name was not decoded.");
            var createFileImport = result.Imports.Single(item => item.Function == "CreateFileW");
            Require(createFileImport.IatRva == 0x1220,
                "IAT RVA for CreateFileW was not decoded.");
            Require(result.Imports.Any(item => item.Function == "Ordinal #7"),
                "Ordinal import was not decoded.");

            Require(result.ApiIndicators.Count == 2,
                $"Expected two API indicators, got {result.ApiIndicators.Count}.");
            Require(result.ApiIndicators.Any(item => item.Function == "CreateProcessW" && item.Category == "Process launch"),
                "Process launch API indicator was not generated.");
            Require(result.ApiIndicators.Any(item => item.Function == "VirtualAllocEx" && item.Category == "Cross-process memory"),
                "Cross-process memory API indicator was not generated.");
            Require(result.Exports.Count == 2,
                $"Expected two exports, got {result.Exports.Count}.");

            var namedExport = result.Exports.Single(item => item.Name == "ExportedFunction");
            Require(namedExport.Ordinal == 1 && namedExport.AddressRva == 0x1300,
                "Named export ordinal/address was not decoded.");

            var ordinalExport = result.Exports.Single(item => item.Name == "(ordinal only)");
            Require(ordinalExport.Ordinal == 2 && ordinalExport.AddressRva == 0x1310,
                "Ordinal-only export was not decoded.");

            var decoratedIndicators = new PeApiAnalyzer().Analyze(new[]
            {
                new PeImportInfo("KERNEL32.dll", "_CreateProcessW@16", "Name import", 0),
                new PeImportInfo("MSVCRT.dll", "_wsystem", "Name import", 0),
                new PeImportInfo("KERNEL32.dll", "Ordinal #7", "Ordinal import", 0)
            });
            Require(decoratedIndicators.Count == 2,
                "Decorated stdcall and direct CRT imports should map to two indicators without matching an ordinal.");

            string invalidImportPath = Path.Combine(tempDirectory, "invalid-import-rva.exe");
            byte[] invalidImport = BuildNativePeSample();
            WriteUInt32(invalidImport, 0x98 + 120, 0xFFFFFFF0);
            await File.WriteAllBytesAsync(invalidImportPath, invalidImport);
            var invalidImportResult = await analyzer.AnalyzeAsync(invalidImportPath);
            Require(invalidImportResult.DetectedFormat == "Windows Portable Executable (PE)",
                "An invalid import directory should not invalidate otherwise readable PE headers.");
            Require(invalidImportResult.Imports.Count == 0,
                "An unmappable import directory must not produce import entries.");

            string x86Path = Path.Combine(tempDirectory, "native-x86.exe");
            await File.WriteAllBytesAsync(x86Path, BuildNativePe32Sample());
            var x86Result = await analyzer.AnalyzeAsync(x86Path);
            Require(x86Result.DetectedFormat == "Windows Portable Executable (PE)",
                "Valid PE32 image was not identified.");
            Require(x86Result.Architecture == "x86 (32-bit)",
                "PE32 machine type was not decoded.");
            Require(x86Result.Sections.Count == 1 && x86Result.Imports.Count == 0,
                "PE32 section parsing or empty import handling failed.");

            string nativeCodePath = Path.Combine(tempDirectory, "native-code.exe");
            await File.WriteAllBytesAsync(nativeCodePath, BuildNativePeCodeSample());
            var nativeCodeResult = await analyzer.AnalyzeAsync(nativeCodePath);
            Require(nativeCodeResult.IsManaged == false &&
                    nativeCodeResult.Architecture == "x64 (64-bit)",
                "Native executable code sample was not identified as x64 PE.");
            string nativeListing = await new NativeDisassembler().DisassembleAsync(
                nativeCodePath, nativeCodeResult);
            Require(nativeListing.Contains("sub", StringComparison.OrdinalIgnoreCase) &&
                    nativeListing.Contains("add", StringComparison.OrdinalIgnoreCase) &&
                    nativeListing.Contains("ret", StringComparison.OrdinalIgnoreCase),
                "Native x64 instructions were not decoded.");
            Require(nativeListing.Contains("CALL REFERENCES", StringComparison.Ordinal) &&
                    nativeListing.Contains("RVA 0x00001010", StringComparison.Ordinal),
                "The direct-call reference map did not resolve the synthetic x64 call target.");

            string rwxPath = Path.Combine(tempDirectory, "rwx-section.exe");
            byte[] rwxImage = BuildNativePeCodeSample();
            WriteUInt32(rwxImage, 0x188 + 36, 0xE0000020);
            await File.WriteAllBytesAsync(rwxPath, rwxImage);
            var rwxResult = await analyzer.AnalyzeAsync(rwxPath);
            Require(rwxResult.PeSecurityFindings.Any(f => f.RuleId == "UMV-PE-001" && f.Evidence.Contains(".text", StringComparison.Ordinal)),
                "A writable + executable section was not detected.");

            string truncatedPath = Path.Combine(tempDirectory, "truncated-section.exe");
            byte[] truncated = BuildNativePeSample();
            WriteUInt32(truncated, 0x188 + 16, 0x1000);
            await File.WriteAllBytesAsync(truncatedPath, truncated);
            var truncatedResult = await analyzer.AnalyzeAsync(truncatedPath);
            Require(truncatedResult.PeSecurityFindings.Any(f => f.RuleId == "UMV-PE-007"),
                "Section data extending beyond end-of-file was not detected.");
            
            string malformedPath = Path.Combine(tempDirectory, "malformed.exe");
            byte[] malformed = new byte[256];
            malformed[0] = (byte)'M';
            malformed[1] = (byte)'Z';
            BinaryPrimitives.WriteInt32LittleEndian(malformed.AsSpan(0x3C, 4), int.MaxValue);
            await File.WriteAllBytesAsync(malformedPath, malformed);

            var malformedResult = await analyzer.AnalyzeAsync(malformedPath);
            Require(malformedResult.DetectedFormat.StartsWith("Windows PE candidate", StringComparison.Ordinal),
                "Malformed MZ file should be reported as an incomplete PE candidate.");
            Require(malformedResult.Imports.Count == 0 && malformedResult.Exports.Count == 0,
                "Malformed PE must not return fabricated import/export entries.");

            Console.WriteLine("PASS: PE32/PE32+ headers, sections, imports and exports.");
            Console.WriteLine("PASS: Static API indicators, decorated names and ordinal filtering.");
            Console.WriteLine("PASS: Invalid import RVAs and malformed PE offsets are rejected.");

            string sourcePath = Path.Combine(tempDirectory, "review-sample.py");
            await File.WriteAllTextAsync(sourcePath, """
                import subprocess
                import yaml
                password = "secret-value-123"
                subprocess.run(user_command, shell=True)
                result = yaml.load(payload)
                cursor.execute("SELECT * FROM accounts WHERE name = " + user_name)
                """);
            var sourceResult = await analyzer.AnalyzeAsync(sourcePath);
            Require(sourceResult.RuntimeOrLanguage == "Python",
                "Python source language was not reported.");
            Require(sourceResult.SourceFindings.Any(finding => finding.RuleId == "UMV-SRC-001"),
                "Command execution rule was not triggered.");
            Require(sourceResult.SourceFindings.Any(finding => finding.RuleId == "UMV-SRC-003"),
                "Unsafe deserialization rule was not triggered.");
            Require(sourceResult.SourceFindings.Any(finding => finding.RuleId == "UMV-SRC-005"),
                "Hard-coded secret heuristic was not triggered.");
            Require(sourceResult.SourceFindings.Any(finding => finding.RuleId == "UMV-SRC-007"),
                "Dynamic SQL heuristic was not triggered.");

            string archivePath = Path.Combine(tempDirectory, "review-sample.zip");
            using (var archiveStream = File.Create(archivePath))
            using (var zip = new ZipArchive(archiveStream, ZipArchiveMode.Create))
            {
                using (var writer = new StreamWriter(zip.CreateEntry("../escape.txt").Open()))
                    writer.Write("unsafe path sample");
                using (var writer = new StreamWriter(zip.CreateEntry("safe/module.py").Open()))
                    writer.Write("print('safe')");
            }

            var archiveResult = await analyzer.AnalyzeAsync(archivePath);
            Require(archiveResult.DetectedFormat == "ZIP archive",
                "ZIP archive format was not identified.");
            Require(archiveResult.ArchiveEntries.Count == 2,
                "ZIP central-directory entries were not listed.");
            Require(archiveResult.ArchiveEntries.Any(entry => entry.IsUnsafePath),
                "Archive path traversal entry was not flagged.");

            var reportExporter = new ReportExporter();
            string jsonReport = reportExporter.CreateJson(archiveResult);
            string htmlReport = reportExporter.CreateHtml(archiveResult);
            Require(jsonReport.Contains("ArchiveEntries", StringComparison.Ordinal),
                "JSON report did not include archive metadata.");
            Require(htmlReport.Contains("UMVEIL / STATIC INSPECTION REPORT", StringComparison.Ordinal),
                "HTML report header was not generated.");
            Require(htmlReport.Contains("Unsafe path", StringComparison.Ordinal),
                "HTML report did not include archive path warnings.");
            string peHtmlReport = reportExporter.CreateHtml(nativeCodeResult);
            Require(peHtmlReport.Contains("<h2>PE sections</h2>", StringComparison.Ordinal) &&
                    peHtmlReport.Contains("<h2>PE structural review</h2>", StringComparison.Ordinal) &&
                    peHtmlReport.Contains("<h2>PE imports</h2>", StringComparison.Ordinal) &&
                    peHtmlReport.Contains("<h2>PE exports</h2>", StringComparison.Ordinal),
                "HTML report did not include PE sections, structural review, imports and exports.");

            Console.WriteLine("PASS: Source heuristics report evidence for risky code patterns.");
            Console.WriteLine("PASS: ZIP/JAR/APK central-directory listing and unsafe path detection.");
            Console.WriteLine("PASS: JSON and HTML reports include analysis evidence.");
            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("SELF-TEST FAILED: " + exception);
            return 1;
        }
        finally
        {
            try { Directory.Delete(tempDirectory, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static byte[] BuildNativePeSample()
    {
        byte[] bytes = new byte[0x600];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        WriteUInt32(bytes, 0x3C, 0x80);

        WriteUInt32(bytes, 0x80, 0x00004550);
        WriteUInt16(bytes, 0x84, 0x8664);
        WriteUInt16(bytes, 0x86, 1);
        WriteUInt16(bytes, 0x94, 0xF0);
        WriteUInt16(bytes, 0x96, 0x0022);

        const int optional = 0x98;
        WriteUInt16(bytes, optional, 0x20B);
        WriteUInt32(bytes, optional + 16, 0x1000);
        WriteUInt32(bytes, optional + 60, 0x200);
        WriteUInt16(bytes, optional + 68, 3);
        WriteUInt32(bytes, optional + 108, 16);
        WriteUInt32(bytes, optional + 112, 0x1100);
        WriteUInt32(bytes, optional + 116, 0x80);
        WriteUInt32(bytes, optional + 120, 0x1180);
        WriteUInt32(bytes, optional + 124, 40);

        const int section = 0x188;
        WriteAscii(bytes, section, ".rdata");
        WriteUInt32(bytes, section + 8, 0x400);
        WriteUInt32(bytes, section + 12, 0x1000);
        WriteUInt32(bytes, section + 16, 0x400);
        WriteUInt32(bytes, section + 20, 0x200);
        WriteUInt32(bytes, section + 36, 0x40000040);

        // IMAGE_EXPORT_DIRECTORY at RVA 0x1100 / file offset 0x300.
        WriteUInt32(bytes, 0x310, 1);
        WriteUInt32(bytes, 0x314, 2);
        WriteUInt32(bytes, 0x318, 1);
        WriteUInt32(bytes, 0x31C, 0x1128);
        WriteUInt32(bytes, 0x320, 0x1130);
        WriteUInt32(bytes, 0x324, 0x1134);
        WriteUInt32(bytes, 0x328, 0x1300);
        WriteUInt32(bytes, 0x32C, 0x1310);
        WriteUInt32(bytes, 0x330, 0x1160);
        WriteUInt16(bytes, 0x334, 0);
        WriteAscii(bytes, 0x350, "sample.dll");
        WriteAscii(bytes, 0x360, "ExportedFunction");

        // IMAGE_IMPORT_DESCRIPTOR at RVA 0x1180 / file offset 0x380.
        WriteUInt32(bytes, 0x380, 0x1200);
        WriteUInt32(bytes, 0x38C, 0x11C0);
        WriteUInt32(bytes, 0x390, 0x1220);
        WriteAscii(bytes, 0x3C0, "KERNEL32.dll");

        // IMAGE_THUNK_DATA64 entries -> named imports and one ordinal import.
        WriteUInt64(bytes, 0x400, 0x1240);
        WriteUInt64(bytes, 0x408, 0x1250);
        WriteUInt64(bytes, 0x410, 0x1260);
        WriteUInt64(bytes, 0x418, 0x8000000000000007UL);
        WriteUInt16(bytes, 0x440, 7);
        WriteAscii(bytes, 0x442, "CreateFileW");
        WriteUInt16(bytes, 0x450, 0);
        WriteAscii(bytes, 0x452, "CreateProcessW");
        WriteUInt16(bytes, 0x460, 0);
        WriteAscii(bytes, 0x462, "VirtualAllocEx");
        return bytes;
    }

    private static byte[] BuildNativePeCodeSample()
    {
        byte[] bytes = new byte[0x400];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        WriteUInt32(bytes, 0x3C, 0x80);

        WriteUInt32(bytes, 0x80, 0x00004550);
        WriteUInt16(bytes, 0x84, 0x8664);
        WriteUInt16(bytes, 0x86, 1);
        WriteUInt16(bytes, 0x94, 0xF0);
        WriteUInt16(bytes, 0x96, 0x0022);

        const int optional = 0x98;
        WriteUInt16(bytes, optional, 0x20B);
        WriteUInt32(bytes, optional + 16, 0x1000);
        WriteUInt64(bytes, optional + 24, 0x0000000140000000UL);
        WriteUInt32(bytes, optional + 60, 0x200);
        WriteUInt16(bytes, optional + 68, 3);
        WriteUInt32(bytes, optional + 108, 16);

        const int section = 0x188;
        WriteAscii(bytes, section, ".text");
        WriteUInt32(bytes, section + 8, 0x100);
        WriteUInt32(bytes, section + 12, 0x1000);
        WriteUInt32(bytes, section + 16, 0x200);
        WriteUInt32(bytes, section + 20, 0x200);
        WriteUInt32(bytes, section + 36, 0x60000020);

        // sub rsp, 28h; add rsp, 28h; call RVA 0x1010; ret; target: ret
        bytes[0x200] = 0x48;
        bytes[0x201] = 0x83;
        bytes[0x202] = 0xEC;
        bytes[0x203] = 0x28;
        bytes[0x204] = 0x48;
        bytes[0x205] = 0x83;
        bytes[0x206] = 0xC4;
        bytes[0x207] = 0x28;
        bytes[0x208] = 0xE8;
        bytes[0x209] = 0x03;
        bytes[0x20A] = 0x00;
        bytes[0x20B] = 0x00;
        bytes[0x20C] = 0x00;
        bytes[0x20D] = 0xC3;
        bytes[0x210] = 0xC3;
        return bytes;
    }

    private static byte[] BuildNativePe32Sample()
    {
        byte[] bytes = new byte[0x400];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        WriteUInt32(bytes, 0x3C, 0x80);

        WriteUInt32(bytes, 0x80, 0x00004550);
        WriteUInt16(bytes, 0x84, 0x014C);
        WriteUInt16(bytes, 0x86, 1);
        WriteUInt16(bytes, 0x94, 0xE0);
        WriteUInt16(bytes, 0x96, 0x0102);

        const int optional = 0x98;
        WriteUInt16(bytes, optional, 0x10B);
        WriteUInt32(bytes, optional + 16, 0x1000);
        WriteUInt32(bytes, optional + 60, 0x200);
        WriteUInt16(bytes, optional + 68, 3);
        WriteUInt32(bytes, optional + 92, 0);

        const int section = optional + 0xE0;
        WriteAscii(bytes, section, ".text");
        WriteUInt32(bytes, section + 8, 0x100);
        WriteUInt32(bytes, section + 12, 0x1000);
        WriteUInt32(bytes, section + 16, 0x200);
        WriteUInt32(bytes, section + 20, 0x200);
        WriteUInt32(bytes, section + 36, 0x60000020);
        return bytes;
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private static void WriteUInt16(byte[] target, int offset, ushort value) =>
        BinaryPrimitives.WriteUInt16LittleEndian(target.AsSpan(offset, 2), value);

    private static void WriteUInt32(byte[] target, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(target.AsSpan(offset, 4), value);

    private static void WriteUInt64(byte[] target, int offset, ulong value) =>
        BinaryPrimitives.WriteUInt64LittleEndian(target.AsSpan(offset, 8), value);

    private static void WriteAscii(byte[] target, int offset, string value) =>
        System.Text.Encoding.ASCII.GetBytes(value).CopyTo(target, offset);
}
