using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;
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

            byte[] boundedReadSample = Enumerable.Range(0, 4096).Select(index => (byte)(index * 31)).ToArray();
            using (var boundedReadStream = new MemoryStream(boundedReadSample, writable: false))
            {
                byte[] boundedReadResult = BoundedFileReader.ReadAllBytes(
                    boundedReadStream, boundedReadSample.Length, CancellationToken.None);
                Require(boundedReadResult.AsSpan().SequenceEqual(boundedReadSample),
                    "The bounded image reader changed bytes or offsets while reading a file.");
            }

            bool rejectedOversizedRead = false;
            try
            {
                using var oversizedReadStream = new MemoryStream(boundedReadSample, writable: false);
                _ = BoundedFileReader.ReadAllBytes(
                    oversizedReadStream, boundedReadSample.Length - 1, CancellationToken.None);
            }
            catch (InvalidDataException)
            {
                rejectedOversizedRead = true;
            }
            Require(rejectedOversizedRead,
                "The bounded image reader accepted a stream larger than its configured memory limit.");

            bool cancelledBoundedRead = false;
            try
            {
                using var cancelledReadStream = new MemoryStream(boundedReadSample, writable: false);
                using var cancelledReadSource = new CancellationTokenSource();
                cancelledReadSource.Cancel();
                _ = BoundedFileReader.ReadAllBytes(
                    cancelledReadStream, boundedReadSample.Length, cancelledReadSource.Token);
            }
            catch (OperationCanceledException)
            {
                cancelledBoundedRead = true;
            }
            Require(cancelledBoundedRead, "The bounded image reader ignored cancellation before reading.");

            bool rejectedChangingRead = false;
            try
            {
                using var growingReadStream = new GrowingMemoryStream(boundedReadSample);
                _ = BoundedFileReader.ReadAllBytes(
                    growingReadStream, boundedReadSample.Length + 16, CancellationToken.None);
            }
            catch (InvalidDataException)
            {
                rejectedChangingRead = true;
            }
            Require(rejectedChangingRead,
                "The bounded image reader did not reject a stream whose length changed during reading.");
            Console.WriteLine("PASS: Bounded image reads enforce size limits, cancellation and stable-length checks.");

            var analyzer = new FileAnalyzer();

            string selfTestAssemblyPath = typeof(Program).Assembly.Location;
            using (var actualManagedAssemblyStream = File.OpenRead(selfTestAssemblyPath))
            {
                PeInspection? actualManagedPe = PeInspector.TryInspect(actualManagedAssemblyStream);
                Require(actualManagedPe?.IsManaged == true,
                    "A real managed .NET assembly was not recognized from its CLR header and metadata root.");
            }

            using (var validCliStream = new MemoryStream(BuildManagedPeSample(), writable: false))
            {
                PeInspection? validCliPe = PeInspector.TryInspect(validCliStream);
                Require(validCliPe?.IsManaged == true,
                    "A PE with a valid file-backed CLR header and BSJB metadata root was not recognized as managed.");
            }

            byte[] unmappedCliHeader = BuildManagedPeSample();
            WriteUInt32(unmappedCliHeader, 0x98 + 112 + 14 * 8, 0xFFFFFF00);
            using (var unmappedCliStream = new MemoryStream(unmappedCliHeader, writable: false))
            {
                PeInspection? invalidCliPe = PeInspector.TryInspect(unmappedCliStream);
                Require(invalidCliPe is not null && !invalidCliPe.IsManaged,
                    "An unmappable CLR directory was incorrectly accepted as a managed assembly.");
            }

            byte[] truncatedCliHeader = BuildManagedPeSample();
            WriteUInt32(truncatedCliHeader, 0x98 + 112 + 14 * 8 + 4, 0x10);
            using (var truncatedCliStream = new MemoryStream(truncatedCliHeader, writable: false))
            {
                PeInspection? invalidCliPe = PeInspector.TryInspect(truncatedCliStream);
                Require(invalidCliPe is not null && !invalidCliPe.IsManaged,
                    "A CLR directory smaller than IMAGE_COR20_HEADER was incorrectly accepted.");
            }

            byte[] invalidMetadataRoot = BuildManagedPeSample();
            WriteUInt32(invalidMetadataRoot, 0x4C0, 0xDEADBEEF);
            using (var invalidMetadataStream = new MemoryStream(invalidMetadataRoot, writable: false))
            {
                PeInspection? invalidCliPe = PeInspector.TryInspect(invalidMetadataStream);
                Require(invalidCliPe is not null && !invalidCliPe.IsManaged,
                    "A CLR header with an invalid metadata-root signature was incorrectly accepted.");
            }

            byte[] emptyMetadataStreams = BuildManagedPeSample();
            WriteUInt16(emptyMetadataStreams, 0x4C0 + 30, 0);
            RequireNotManaged(emptyMetadataStreams, "Metadata with no stream headers was accepted.");
            byte[] missingMetadataTables = BuildManagedPeSample();
            Array.Clear(missingMetadataTables, 0x4C0 + 40, 4);
            WriteAscii(missingMetadataTables, 0x4C0 + 40, "#X");
            RequireNotManaged(missingMetadataTables, "Metadata without #~ or #- tables was accepted.");
            byte[] duplicateMetadataStream = BuildManagedPeSample();
            Array.Clear(duplicateMetadataStream, 0x4C0 + 52, 12);
            WriteAscii(duplicateMetadataStream, 0x4C0 + 52, "#~");
            RequireNotManaged(duplicateMetadataStream, "Duplicate metadata stream names were accepted.");
            byte[] outOfRangeMetadataStream = BuildManagedPeSample();
            WriteUInt32(outOfRangeMetadataStream, 0x4C0 + 32, 0xFFFFFFFC);
            RequireNotManaged(outOfRangeMetadataStream, "An out-of-range metadata stream was accepted.");
            byte[] overlappingMetadataStreams = BuildManagedPeSample();
            WriteUInt32(overlappingMetadataStreams, 0x4C0 + 36, 0x20);
            RequireNotManaged(overlappingMetadataStreams, "Overlapping metadata stream payloads were accepted.");

            byte[] unalignedMetadataStream = BuildManagedPeSample();
            WriteUInt32(unalignedMetadataStream, 0x4C0 + 36, 0x17);
            RequireNotManaged(unalignedMetadataStream, "A metadata stream size not divisible by four was accepted.");

            byte[] unalignedMetadataVersion = BuildManagedPeSample();
            WriteUInt32(unalignedMetadataVersion, 0x4C0 + 12, 11);
            RequireNotManaged(unalignedMetadataVersion, "A metadata version allocation not divisible by four was accepted.");
            byte[] truncatedMetadataHeaders = BuildManagedPeSample();
            WriteUInt16(truncatedMetadataHeaders, 0x4C0 + 30, 3);
            RequireNotManaged(truncatedMetadataHeaders, "A truncated metadata stream-header list was accepted.");
            byte[] unterminatedMetadataVersion = BuildManagedPeSample();
            unterminatedMetadataVersion[0x4C0 + 26] = (byte)'X';
            unterminatedMetadataVersion[0x4C0 + 27] = (byte)'X';
            RequireNotManaged(unterminatedMetadataVersion, "An unterminated metadata version string was accepted.");
            byte[] invalidMetadataFlags = BuildManagedPeSample();
            WriteUInt16(invalidMetadataFlags, 0x4C0 + 28, 1);
            RequireNotManaged(invalidMetadataFlags, "Non-zero metadata root flags were accepted.");

            static void RequireNotManaged(byte[] image, string message)
            {
                using var imageStream = new MemoryStream(image, writable: false);
                PeInspection? inspection = PeInspector.TryInspect(imageStream);
                Require(inspection is not null && !inspection.IsManaged, message);
            }

            Console.WriteLine("PASS: PE managed detection validates the full bounded CLR metadata stream directory.");

            string selfTestAssemblySha256;
            await using (var selfTestAssemblyStream = File.OpenRead(selfTestAssemblyPath))
                selfTestAssemblySha256 = Convert.ToHexString(
                    await SHA256.HashDataAsync(selfTestAssemblyStream));

            string decompiledSelfTest = await new DotNetDecompiler().DecompileAsync(
                selfTestAssemblyPath, selfTestAssemblySha256);
            Require(decompiledSelfTest.Contains("class Program", StringComparison.Ordinal) &&
                    decompiledSelfTest.Contains("BuildNativePeSample", StringComparison.Ordinal),
                "ILSpy did not reconstruct the expected C# type and method from the self-test assembly.");

            string mismatchedSha256 = (selfTestAssemblySha256[0] == '0' ? "1" : "0") +
                selfTestAssemblySha256[1..];
            bool rejectedMismatchedSnapshot = false;
            try
            {
                _ = await new DotNetDecompiler().DecompileAsync(
                    selfTestAssemblyPath, mismatchedSha256);
            }
            catch (InvalidDataException)
            {
                rejectedMismatchedSnapshot = true;
            }
            Require(rejectedMismatchedSnapshot,
                "The .NET decompiler passed a snapshot to ILSpy when its SHA-256 differed from the initial analysis.");

            bool cancelledDecompilation = false;
            using (var cancelledDecompilationSource = new CancellationTokenSource())
            {
                cancelledDecompilationSource.Cancel();
                try
                {
                    _ = await new DotNetDecompiler().DecompileAsync(
                        selfTestAssemblyPath, selfTestAssemblySha256, cancelledDecompilationSource.Token);
                }
                catch (OperationCanceledException)
                {
                    cancelledDecompilation = true;
                }
            }
            Require(cancelledDecompilation,
                "The .NET decompiler ignored cancellation requested before starting.");
            Console.WriteLine("PASS: Managed .NET decompilation verifies the bounded snapshot hash and honors cancellation.");
            string oversizedAssemblyPath = Path.Combine(tempDirectory, "oversized-managed-assembly.dll");
            await using (var oversizedAssemblyStream = new FileStream(
                oversizedAssemblyPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                oversizedAssemblyStream.SetLength(128L * 1024 * 1024 + 1);
            }

            bool oversizedAssemblyRejected = false;
            try
            {
                _ = await new DotNetDecompiler().DecompileAsync(oversizedAssemblyPath);
            }
            catch (InvalidDataException)
            {
                oversizedAssemblyRejected = true;
            }
            Require(oversizedAssemblyRejected,
                "The .NET decompiler did not enforce its 128 MiB bound on the opened assembly stream.");
            Console.WriteLine("PASS: Managed .NET decompilation uses a bounded in-memory PE snapshot and rejects oversized inputs.");

            var result = await analyzer.AnalyzeAsync(validPath);
            Require(result.BinaryStrings is not null &&
                    result.BinaryStrings.Strings.Any(item => item.Value.Contains("KERNEL32.dll", StringComparison.Ordinal)),
                "Embedded printable strings were not extracted from the PE sample.");
            Require(result.BinaryStrings!.ContentProfile is { } profile &&
                    profile.SampledBytes > 0 &&
                    profile.ShannonEntropyBits is >= 0 and <= 8 &&
                    profile.PrintablePercent is >= 0 and <= 100 &&
                    profile.ZeroBytePercent is >= 0 and <= 100,
                "Binary content entropy and byte-distribution metrics were not calculated.");
            Require(result.BinaryStrings!.Engine is "Rust native engine" or "C# managed fallback",
                "Binary string extraction did not report the active engine.");

            string utf16Path = Path.Combine(tempDirectory, "utf16-strings.exe");
            byte[] utf16Image = BuildNativePeSample()
                .Concat(System.Text.Encoding.Unicode.GetBytes("UMVEIL_UTF16LE_STRING_MARKER"))
                .ToArray();
            await File.WriteAllBytesAsync(utf16Path, utf16Image);
            var utf16Result = await analyzer.AnalyzeAsync(utf16Path);
            Require(utf16Result.BinaryStrings?.Strings.Any(item =>
                    item.Value == "UMVEIL_UTF16LE_STRING_MARKER" && item.Encoding == "UTF-16LE") == true,
                "UTF-16LE printable strings were not extracted with the correct encoding.");
            string nativeLibraryPath = Path.Combine(AppContext.BaseDirectory, "umveil_native.dll");
            if (File.Exists(nativeLibraryPath))
            {
                Require(result.BinaryStrings.Engine == "Rust native engine",
                    "The native DLL was deployed but the Rust scanner was not used.");
            }
            else
            {
                Require(result.BinaryStrings.Engine == "C# managed fallback",
                    "The Rust DLL is absent but the managed scanner fallback was not used.");
            }

            const long managedBufferBoundary = 128L * 1024;
            const string asciiBoundaryMarker = "UMVEIL_ASCII_BUFFER_BOUNDARY_MARKER";
            string asciiBoundaryPath = Path.Combine(tempDirectory, "ascii-buffer-boundary.exe");
            await using (var boundaryStream = new FileStream(
                asciiBoundaryPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            {
                await boundaryStream.WriteAsync(BuildNativePeSample());
                boundaryStream.SetLength(managedBufferBoundary + asciiBoundaryMarker.Length + 16);
                boundaryStream.Position = managedBufferBoundary - 9;
                await boundaryStream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(asciiBoundaryMarker));
            }

            var asciiBoundaryResult = await analyzer.AnalyzeAsync(asciiBoundaryPath);
            Require(asciiBoundaryResult.BinaryStrings?.Strings.Any(item =>
                    item.Value == asciiBoundaryMarker && item.Offset == managedBufferBoundary - 9) == true,
                "An ASCII string crossing the 128 KiB managed read-buffer boundary was not extracted.");

            const string utf16BoundaryMarker = "UMVEIL_UTF16LE_BUFFER_BOUNDARY_MARKER";
            string utf16BoundaryPath = Path.Combine(tempDirectory, "utf16-buffer-boundary.exe");
            byte[] utf16BoundaryBytes = System.Text.Encoding.Unicode.GetBytes(utf16BoundaryMarker);
            await using (var boundaryStream = new FileStream(
                utf16BoundaryPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            {
                await boundaryStream.WriteAsync(BuildNativePeSample());
                boundaryStream.SetLength(managedBufferBoundary + utf16BoundaryBytes.Length + 16);
                boundaryStream.Position = managedBufferBoundary - 8;
                await boundaryStream.WriteAsync(utf16BoundaryBytes);
            }

            var utf16BoundaryResult = await analyzer.AnalyzeAsync(utf16BoundaryPath);
            Require(utf16BoundaryResult.BinaryStrings?.Strings.Any(item =>
                    item.Value == utf16BoundaryMarker &&
                    item.Encoding == "UTF-16LE" &&
                    item.Offset == managedBufferBoundary - 8) == true,
                "A UTF-16LE string crossing the 128 KiB managed read-buffer boundary was not extracted.");
            Console.WriteLine("PASS: ASCII and UTF-16LE strings spanning the managed scanner's 128 KiB read-buffer boundary.");

            // Verify that the scanner continues beyond the former 64 MiB ceiling.
            string largePath = Path.Combine(tempDirectory, "large-native-sample.exe");
            const long markerOffset = 64L * 1024 * 1024 + 4096;
            await using (var largeStream = new FileStream(
                largePath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            {
                await largeStream.WriteAsync(BuildNativePeSample());
                largeStream.SetLength(markerOffset + 64);
                largeStream.Position = markerOffset;
                await largeStream.WriteAsync(System.Text.Encoding.ASCII.GetBytes("UMVEIL_LARGE_FILE_SCAN_MARKER"));
            }

            var largeResult = await analyzer.AnalyzeAsync(largePath);
            Require(largeResult.BinaryStrings is not null &&
                    largeResult.BinaryStrings.ScannedBytes > 64L * 1024 * 1024,
                "Binary string scanning stopped at the former 64 MiB limit.");
            Require(largeResult.BinaryStrings!.Strings.Any(item =>
                    item.Value == "UMVEIL_LARGE_FILE_SCAN_MARKER" && item.Offset == markerOffset),
                "A printable string located beyond 64 MiB was not extracted.");

            using (var cancellation = new CancellationTokenSource())
            {
                var progress = new InlineProgress<AnalysisProgress>(value =>
                {
                    if (value.Stage == "ProgressStringScan" && value.CompletedBytes > 0)
                        cancellation.Cancel();
                });
                bool wasCancelled = false;
                try
                {
                    await analyzer.AnalyzeAsync(largePath, cancellation.Token, progress);
                }
                catch (OperationCanceledException)
                {
                    wasCancelled = true;
                }
                Require(wasCancelled, "The active streaming scan did not stop after cancellation was requested.");
            }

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

            string virtualOverlapPath = Path.Combine(tempDirectory, "virtual-overlap.exe");
            await File.WriteAllBytesAsync(virtualOverlapPath, BuildPeWithVirtualOnlySectionOverlap());
            var virtualOverlapResult = await analyzer.AnalyzeAsync(virtualOverlapPath);
            Require(virtualOverlapResult.PeSecurityFindings.Any(finding => finding.RuleId == "UMV-PE-013"),
                "Virtual section overlap with a zero-raw-size .bss section was not reported.");

            string malformedHeaderRangePath = Path.Combine(tempDirectory, "malformed-headers.exe");
            byte[] malformedHeaderRange = BuildNativePeSample();
            WriteUInt32(malformedHeaderRange, 0x98 + 60, 0x700);
            await File.WriteAllBytesAsync(malformedHeaderRangePath, malformedHeaderRange);
            var malformedHeaderRangeResult = await analyzer.AnalyzeAsync(malformedHeaderRangePath);
            Require(malformedHeaderRangeResult.PeSecurityFindings.Any(finding => finding.RuleId == "UMV-PE-015"),
                "A PE SizeOfHeaders value extending beyond the file was not reported.");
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
            int callSectionStart = nativeListing.IndexOf("CALL REFERENCES", StringComparison.Ordinal);
            int branchSectionStart = nativeListing.IndexOf("BRANCH REFERENCES", StringComparison.Ordinal);
            Require(callSectionStart >= 0 && branchSectionStart > callSectionStart,
                "Native call and branch reference sections were not emitted separately.");
            string callReferenceSection = nativeListing[callSectionStart..branchSectionStart];
            string branchReferenceSection = nativeListing[branchSectionStart..];
            Require(callReferenceSection.Contains("RVA 0x00001020", StringComparison.Ordinal) &&
                    !callReferenceSection.Contains("RVA 0x00001014", StringComparison.Ordinal) &&
                    branchReferenceSection.Contains("RVA 0x00001014", StringComparison.Ordinal),
                "Native direct calls and conditional branch targets were not classified separately.");
            Require(nativeListing.Contains("CONTROL FLOW BLOCKS [PE entry point]", StringComparison.Ordinal) &&
                    nativeListing.Contains("| B1, B3", StringComparison.Ordinal),
                "Native control-flow recovery did not emit the expected conditional branch and fall-through successor edges.");
            Require(nativeListing.Contains("NATIVE PSEUDOCODE PREVIEW [PE entry point]", StringComparison.Ordinal) &&
                    nativeListing.Contains("Best-effort C-like pseudocode preview", StringComparison.Ordinal) &&
                    nativeListing.Contains("rsp -= 28h;", StringComparison.Ordinal) &&
                    nativeListing.Contains("if (ZF == 1) goto L_140001014;", StringComparison.Ordinal) &&
                    nativeListing.Contains("call sub_140001020();", StringComparison.Ordinal) &&
                    nativeListing.Contains("return; // return-value register is not inferred", StringComparison.Ordinal),
                "Native C-like pseudocode did not render the expected x64 operations, branch, call and return.");

            string runtimeFunctionPath = Path.Combine(tempDirectory, "runtime-functions.exe");
            byte[] runtimeFunctionImage = BuildNativePeRuntimeFunctionSample();
            await File.WriteAllBytesAsync(runtimeFunctionPath, runtimeFunctionImage);
            var runtimeFunctionResult = await analyzer.AnalyzeAsync(runtimeFunctionPath);
            string runtimeFunctionListing = await new NativeDisassembler().DisassembleAsync(
                runtimeFunctionPath, runtimeFunctionResult);
            Require(runtimeFunctionListing.Contains("x64 exception directory: 2 bounded RUNTIME_FUNCTION", StringComparison.Ordinal) &&
                    runtimeFunctionListing.Contains("Function range: [0x00001040, 0x00001046)", StringComparison.Ordinal) &&
                    runtimeFunctionListing.Contains("Function range: [0x00001080, 0x00001083)", StringComparison.Ordinal),
                "x64 .pdata function discovery or per-function bounds failed.");
            Require(runtimeFunctionListing.Contains("NATIVE PSEUDOCODE PREVIEW [x64 runtime function RVA 0x00001040]", StringComparison.Ordinal),
                "Native pseudocode preview was not generated for a discovered x64 runtime function.");
            string[] callGraphDiagnostics = runtimeFunctionListing.Split('\n')
                .Where(line => line.Contains("CALL GRAPH", StringComparison.Ordinal) ||
                    line.Contains("x64 runtime function RVA", StringComparison.Ordinal) ||
                    line.Contains("Resolved direct call edges", StringComparison.Ordinal))
                .ToArray();
            Require(runtimeFunctionListing.Contains("x64 runtime function RVA 0x00001040 -> x64 runtime function RVA 0x00001080", StringComparison.Ordinal),
                "Direct call did not resolve to the second discovered PE function. " + string.Join(" | ", callGraphDiagnostics));
            Require(runtimeFunctionListing.Contains("Resolved direct call edges: 1 / 2.", StringComparison.Ordinal),
                "Resolved direct call graph edge count was incorrect. " + string.Join(" | ", callGraphDiagnostics));

            string unreachableNativePath = Path.Combine(tempDirectory, "native-unreachable-block.exe");
            byte[] unreachableNativeImage = BuildNativePeRuntimeFunctionSample(includeUnreachableFirstFunction: true);
            await File.WriteAllBytesAsync(unreachableNativePath, unreachableNativeImage);
            var unreachableNativeResult = await analyzer.AnalyzeAsync(unreachableNativePath);
            string unreachableNativeListing = await new NativeDisassembler().DisassembleAsync(
                unreachableNativePath, unreachableNativeResult);
            const string firstNativeFunctionBlocks = "CONTROL FLOW BLOCKS [x64 runtime function RVA 0x00001040]";
            int unreachableBlocksStart = unreachableNativeListing.IndexOf(firstNativeFunctionBlocks, StringComparison.Ordinal);
            int unreachablePseudoStart = unreachableBlocksStart >= 0
                ? unreachableNativeListing.IndexOf("NATIVE PSEUDOCODE PREVIEW [x64 runtime function RVA 0x00001040]",
                    unreachableBlocksStart, StringComparison.Ordinal)
                : -1;
            Require(unreachableBlocksStart >= 0 && unreachablePseudoStart > unreachableBlocksStart &&
                    unreachableNativeListing[unreachableBlocksStart..unreachablePseudoStart].Contains("| Unreachable |", StringComparison.Ordinal),
                "A post-RET block in a complete, bounded x64 function was not marked unreachable.");

            string indirectNativePath = Path.Combine(tempDirectory, "native-indirect-branch.exe");
            byte[] indirectNativeImage = BuildNativePeRuntimeFunctionSample(includeIndirectBranchFirstFunction: true);
            await File.WriteAllBytesAsync(indirectNativePath, indirectNativeImage);
            var indirectNativeResult = await analyzer.AnalyzeAsync(indirectNativePath);
            string indirectNativeListing = await new NativeDisassembler().DisassembleAsync(
                indirectNativePath, indirectNativeResult);
            int indirectBlocksStart = indirectNativeListing.IndexOf(firstNativeFunctionBlocks, StringComparison.Ordinal);
            int indirectPseudoStart = indirectBlocksStart >= 0
                ? indirectNativeListing.IndexOf("NATIVE PSEUDOCODE PREVIEW [x64 runtime function RVA 0x00001040]",
                    indirectBlocksStart, StringComparison.Ordinal)
                : -1;
            Require(indirectBlocksStart >= 0 && indirectPseudoStart > indirectBlocksStart &&
                    indirectNativeListing[indirectBlocksStart..indirectPseudoStart].Contains("| Unknown |", StringComparison.Ordinal) &&
                    !indirectNativeListing[indirectBlocksStart..indirectPseudoStart].Contains("| Unreachable |", StringComparison.Ordinal),
                "An unresolved indirect jump incorrectly produced a definitive unreachable classification.");

            string invalidUnwindHeaderPath = Path.Combine(tempDirectory, "runtime-function-invalid-unwind-header.exe");
            byte[] invalidUnwindHeaderImage = BuildNativePeRuntimeFunctionSample();
            invalidUnwindHeaderImage[0x320] = 7; // unsupported UNWIND_INFO version
            await File.WriteAllBytesAsync(invalidUnwindHeaderPath, invalidUnwindHeaderImage);
            var invalidUnwindHeaderResult = await analyzer.AnalyzeAsync(invalidUnwindHeaderPath);
            string invalidUnwindHeaderListing = await new NativeDisassembler().DisassembleAsync(
                invalidUnwindHeaderPath, invalidUnwindHeaderResult);
            Require(invalidUnwindHeaderListing.Contains("x64 exception directory: 1 bounded RUNTIME_FUNCTION", StringComparison.Ordinal) &&
                    !invalidUnwindHeaderListing.Contains("x64 runtime function RVA 0x00001040", StringComparison.Ordinal),
                "A runtime function with an unsupported UNWIND_INFO version was accepted.");

            string incompatibleUnwindFlagsPath = Path.Combine(tempDirectory, "runtime-function-incompatible-unwind-flags.exe");
            byte[] incompatibleUnwindFlagsImage = BuildNativePeRuntimeFunctionSample();
            incompatibleUnwindFlagsImage[0x320] = (byte)(1 | (1 << 3) | (2 << 3)); // version 1 + EHANDLER + UHANDLER (mutually exclusive)
            await File.WriteAllBytesAsync(incompatibleUnwindFlagsPath, incompatibleUnwindFlagsImage);
            var incompatibleUnwindFlagsResult = await analyzer.AnalyzeAsync(incompatibleUnwindFlagsPath);
            string incompatibleUnwindFlagsListing = await new NativeDisassembler().DisassembleAsync(
                incompatibleUnwindFlagsPath, incompatibleUnwindFlagsResult);
            Require(incompatibleUnwindFlagsListing.Contains("x64 exception directory: 1 bounded RUNTIME_FUNCTION", StringComparison.Ordinal) &&
                    !incompatibleUnwindFlagsListing.Contains("x64 runtime function RVA 0x00001040", StringComparison.Ordinal),
                "A runtime function with mutually exclusive EHANDLER and UHANDLER flags was accepted.");

            string malformedExceptionDirectoryPath = Path.Combine(tempDirectory, "runtime-function-directory-out-of-range.exe");
            byte[] malformedExceptionDirectoryImage = BuildNativePeRuntimeFunctionSample();
            WriteUInt32(malformedExceptionDirectoryImage, 0x98 + 112 + 3 * 8 + 4, 0x100000);
            await File.WriteAllBytesAsync(malformedExceptionDirectoryPath, malformedExceptionDirectoryImage);
            var malformedExceptionDirectoryResult = await analyzer.AnalyzeAsync(malformedExceptionDirectoryPath);
            string malformedExceptionDirectoryListing = await new NativeDisassembler().DisassembleAsync(
                malformedExceptionDirectoryPath, malformedExceptionDirectoryResult);
            Require(malformedExceptionDirectoryListing.Contains("exception directory does not map to a complete file-backed PE section", StringComparison.Ordinal) &&
                    !malformedExceptionDirectoryListing.Contains("x64 runtime function RVA 0x00001040", StringComparison.Ordinal),
                "An out-of-range x64 exception directory was accepted.");

            string outOfVirtualRangePath = Path.Combine(tempDirectory, "runtime-function-outside-virtual-section.exe");
            byte[] outOfVirtualRangeImage = BuildNativePeRuntimeFunctionSample();
            WriteUInt32(outOfVirtualRangeImage, 0x300 + 4, 0x1101); // outside .text VirtualSize, though still raw-backed
            await File.WriteAllBytesAsync(outOfVirtualRangePath, outOfVirtualRangeImage);
            var outOfVirtualRangeResult = await analyzer.AnalyzeAsync(outOfVirtualRangePath);
            string outOfVirtualRangeListing = await new NativeDisassembler().DisassembleAsync(
                outOfVirtualRangePath, outOfVirtualRangeResult);
            Require(outOfVirtualRangeListing.Contains("x64 exception directory: 1 bounded RUNTIME_FUNCTION", StringComparison.Ordinal) &&
                    !outOfVirtualRangeListing.Contains("x64 runtime function RVA 0x00001040", StringComparison.Ordinal),
                "A runtime function extending beyond the executable section's VirtualSize was accepted.");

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

            string elf64Path = Path.Combine(tempDirectory, "sample-elf64");
            await File.WriteAllBytesAsync(elf64Path, BuildElf64Sample());
            var elf64Result = await analyzer.AnalyzeAsync(elf64Path);
            var elf64 = elf64Result.Elf ??
                throw new InvalidOperationException("A valid ELF64 executable was not inspected.");
            Require(elf64Result.DetectedFormat.StartsWith("ELF64 Executable", StringComparison.Ordinal),
                "A valid ELF64 executable was not identified.");
            Require(elf64Result.Architecture == "x64 (64-bit)" &&
                    elf64Result.RuntimeOrLanguage?.Contains("ELF64", StringComparison.Ordinal) == true,
                "ELF64 architecture or ABI metadata was not reported.");
            Require(elf64Result.EntryPointDisplay == "0x0000000000400040",
                "ELF64 entry point was not formatted as a 64-bit address.");
            Require(PortableNativeDisassembler.CanDisassemble(elf64Result),
                "A little-endian x86-64 ELF executable with a file-backed executable entry segment was not enabled for disassembly.");
            string elfDisassembly = await new PortableNativeDisassembler().DisassembleAsync(elf64Path, elf64Result);
            Require(elfDisassembly.Contains("Format: ELF", StringComparison.Ordinal) &&
                    elfDisassembly.Contains("Entry point: 0x400040", StringComparison.Ordinal) &&
                    elfDisassembly.Contains("Decoded instructions:", StringComparison.Ordinal) &&
                    elfDisassembly.Contains("RET", StringComparison.OrdinalIgnoreCase) &&
                    elfDisassembly.Contains("BASIC BLOCKS (PARTIAL CFG)", StringComparison.Ordinal) &&
                    elfDisassembly.Contains("Reachable", StringComparison.Ordinal) &&
                    elfDisassembly.Contains("Not reached", StringComparison.Ordinal),
                "The ELF entry-point disassembly did not include instructions and its bounded CFG reachability view.");

            string elfFunctionPath = Path.Combine(tempDirectory, "sample-elf64-function-symbol");
            byte[] elfFunctionImage = BuildElf64Sample();
            WriteUInt64(elfFunctionImage, 0x3C0, 0x400050);
            WriteUInt64(elfFunctionImage, 0x1E0, 32);
            elfFunctionImage[0x150] = 0xB9; // mov ecx, 99
            elfFunctionImage[0x151] = 0x63;
            elfFunctionImage[0x152] = 0x00;
            elfFunctionImage[0x153] = 0x00;
            elfFunctionImage[0x154] = 0x00;
            elfFunctionImage[0x155] = 0xC3; // ret
            await File.WriteAllBytesAsync(elfFunctionPath, elfFunctionImage);
            var elfFunctionResult = await analyzer.AnalyzeAsync(elfFunctionPath);
            string elfFunctionListing = await new PortableNativeDisassembler().DisassembleAsync(
                elfFunctionPath, elfFunctionResult);
            Require(elfFunctionListing.Contains("Target: ELF function symbol sample_entry", StringComparison.Ordinal) &&
                    elfFunctionListing.Contains("Entry point: 0x400050", StringComparison.OrdinalIgnoreCase) &&
                    elfFunctionListing.Contains("ecx,63h", StringComparison.OrdinalIgnoreCase) &&
                    elfFunctionListing.Contains("RET", StringComparison.OrdinalIgnoreCase),
                "ELF dynamic FUNC symbol discovery did not produce a bounded preview for the additional function. " +
                $"Symbols: {string.Join(" | ", elfFunctionResult.Elf?.DynamicSymbols.Select(symbol =>
                    $"{symbol.Name}:{symbol.Type}:{symbol.Section}:{symbol.Value}:{symbol.Size}") ?? [])}. " +
                $"Listing: {elfFunctionListing}");

            string elfStaticSymbolPath = Path.Combine(tempDirectory, "sample-elf64-static-symbol");
            await File.WriteAllBytesAsync(elfStaticSymbolPath, BuildElf64StaticSymtabSample());
            var elfStaticSymbolResult = await analyzer.AnalyzeAsync(elfStaticSymbolPath);
            string elfStaticSymbolListing = await new PortableNativeDisassembler().DisassembleAsync(
                elfStaticSymbolPath, elfStaticSymbolResult);
            Require(elfStaticSymbolResult.Elf?.DynamicSymbols.Count == 0 &&
                    elfStaticSymbolListing.Contains("Target: ELF function symbol local_helper", StringComparison.Ordinal) &&
                    elfStaticSymbolListing.Contains("Entry point: 0x400060", StringComparison.OrdinalIgnoreCase) &&
                    elfStaticSymbolListing.Contains("edx,7", StringComparison.OrdinalIgnoreCase),
                "ELF SHT_SYMTAB local function discovery did not produce a bounded instruction preview. " +
                $"Dynamic symbols: {elfStaticSymbolResult.Elf?.DynamicSymbols.Count ?? -1}. Listing: {elfStaticSymbolListing}");

            string branchElfPath = Path.Combine(tempDirectory, "sample-elf64-branch-cfg");
            byte[] branchElf = BuildElf64Sample();
            // JMP +2 skips two linear NOPs; the target RET is in a later basic block.
            branchElf[0x140] = 0xEB;
            branchElf[0x141] = 0x02;
            branchElf[0x142] = 0x90;
            branchElf[0x143] = 0x90;
            branchElf[0x144] = 0xC3;
            await File.WriteAllBytesAsync(branchElfPath, branchElf);
            var branchElfResult = await analyzer.AnalyzeAsync(branchElfPath);
            string branchElfListing = await new PortableNativeDisassembler().DisassembleAsync(branchElfPath, branchElfResult);
            Require(branchElfListing.Contains("BRANCH 0x400040 -> 0x400044", StringComparison.OrdinalIgnoreCase) &&
                    branchElfListing.Contains("B0", StringComparison.Ordinal) &&
                    branchElfListing.Contains("B1", StringComparison.Ordinal) &&
                    branchElfListing.Contains("B2", StringComparison.Ordinal) &&
                    branchElfListing.Contains("B2@", StringComparison.Ordinal) &&
                    branchElfListing.Contains("Not reached", StringComparison.Ordinal) &&
                    branchElfListing.Contains("Reachable", StringComparison.Ordinal),
                "The ELF partial CFG did not preserve the direct JMP edge and mark the skipped linear block as not reached.");

            Require(elf64.Sections.Any(section => section.Name == ".text") &&
                    elf64.Sections.Any(section => section.Name == ".shstrtab"),
                "ELF section names were not resolved from the section-name string table.");
            Require(elf64.ProgramHeaders.Count == 3 &&
                    elf64.ProgramHeaders.Any(header => header.Type == "LOAD") &&
                    elf64.ProgramHeaders.Any(header => header.Type == "GNU_STACK") &&
                    elf64.ProgramHeaders.Any(header => header.Type == "DYNAMIC"),
                "ELF program headers were not decoded.");
            Require(elf64.Dependencies.SequenceEqual(new[] { "libsample.so" }),
                "ELF DT_NEEDED library dependency was not decoded.");
            Require(elf64.DynamicSymbols.Any(symbol => symbol.Name == "sample_entry" &&
                    symbol.Binding == "GLOBAL" && symbol.Type == "FUNC" &&
                    symbol.Section == "1" && symbol.Value == "0x0000000000400040"),
                "ELF dynamic symbol metadata was not decoded from PT_DYNAMIC.");
            
            string elf32X86Path = Path.Combine(tempDirectory, "sample-elf32-x86");
            await File.WriteAllBytesAsync(elf32X86Path, BuildElf32LittleEndianX86Sample());
            var elf32X86Result = await analyzer.AnalyzeAsync(elf32X86Path);
            Require(elf32X86Result.Elf is { Class: "ELF32", Architecture: "x86 (32-bit)" } &&
                    PortableNativeDisassembler.CanDisassemble(elf32X86Result),
                "A little-endian x86 ELF32 executable with an executable PT_LOAD entry point was not recognized for disassembly.");
            string elf32X86Disassembly = await new PortableNativeDisassembler().DisassembleAsync(elf32X86Path, elf32X86Result);
            Require(elf32X86Disassembly.Contains("Architecture: x32", StringComparison.Ordinal) &&
                    elf32X86Disassembly.Contains("Entry point: 0x8048080", StringComparison.OrdinalIgnoreCase) &&
                    elf32X86Disassembly.Contains("RET", StringComparison.OrdinalIgnoreCase),
                "The ELF32 x86 entry-point disassembly did not include decoded instructions.");

            string dynamicRelocationPath = Path.Combine(tempDirectory, "sample-elf64-dynamic-relocations");
            await File.WriteAllBytesAsync(dynamicRelocationPath, BuildElf64SectionlessDynamicRelocationSample());
            var dynamicRelocationResult = await analyzer.AnalyzeAsync(dynamicRelocationPath);
            Require(dynamicRelocationResult.Elf?.Relocations.Any(relocation =>
                    relocation.RelocationSection == "DT_RELA" &&
                    relocation.TargetSection == "—" &&
                    relocation.Format == "RELA" &&
                    relocation.Offset == "0x0000000000400060" &&
                    relocation.Type == "R_X86_64_PC32" &&
                    relocation.Symbol == "sample_entry" &&
                    relocation.Addend == "-8") == true,
                "Sectionless ELF PT_DYNAMIC DT_RELA entries or dynamic symbol resolution were not decoded.");

            string elfRelocationPath = Path.Combine(tempDirectory, "sample-elf64-relocations");
            await File.WriteAllBytesAsync(elfRelocationPath, BuildElf64RelocationSample());
            var elfRelocationResult = await analyzer.AnalyzeAsync(elfRelocationPath);
            ElfMetadata elfRelocationMetadata = elfRelocationResult.Elf ??
                throw new InvalidOperationException("The ELF64 relocatable object was not inspected.");
            Require(elfRelocationMetadata.Relocations.Any(relocation =>
                    relocation.RelocationSection == ".rela.text" &&
                    relocation.TargetSection == ".text" &&
                    relocation.Format == "RELA" &&
                    relocation.Offset == "0x0000000000000004" &&
                    relocation.Type == "R_X86_64_PC32" &&
                    relocation.Symbol == "foo" &&
                    relocation.Addend == "-4"),
                "ELF64 RELA entry, linked symbol name, relocation type or signed addend was not decoded.");

            string elfRelPath = Path.Combine(tempDirectory, "sample-elf64-rel");
            byte[] elfRelBytes = BuildElf64RelocationSample();
            const int relaSectionHeader = 0x300 + 4 * 64;
            WriteUInt32(elfRelBytes, relaSectionHeader + 4, 9); // SHT_REL
            WriteUInt64(elfRelBytes, relaSectionHeader + 32, 16);
            WriteUInt64(elfRelBytes, relaSectionHeader + 56, 16);
            await File.WriteAllBytesAsync(elfRelPath, elfRelBytes);
            var elfRelResult = await analyzer.AnalyzeAsync(elfRelPath);
            Require(elfRelResult.Elf?.Relocations.Any(relocation =>
                    relocation.Format == "REL" &&
                    relocation.Type == "R_X86_64_PC32" &&
                    relocation.Symbol == "foo" &&
                    relocation.Addend == "In-place") == true,
                "ELF64 REL entry or in-place addend handling was not decoded.");

            string malformedElfRelocationPath = Path.Combine(tempDirectory, "malformed-elf-relocations");
            byte[] malformedElfRelocations = BuildElf64RelocationSample();
            WriteUInt64(malformedElfRelocations, 0x300 + 4 * 64 + 24, 0xFFFFFFF0);
            await File.WriteAllBytesAsync(malformedElfRelocationPath, malformedElfRelocations);
            var malformedElfRelocationResult = await analyzer.AnalyzeAsync(malformedElfRelocationPath);
            Require(malformedElfRelocationResult.Elf?.Relocations.Count == 0 &&
                    malformedElfRelocationResult.Elf.Notes.Any(note =>
                        note.Contains("relocation section", StringComparison.OrdinalIgnoreCase) &&
                        note.Contains("extends beyond the file", StringComparison.OrdinalIgnoreCase)),
                "An ELF relocation section outside the file was not rejected safely.");

            string relocationHtml = new ReportExporter().CreateHtml(elfRelocationResult);
            Require(relocationHtml.Contains("<h2>ELF relocations (REL / RELA)</h2>", StringComparison.Ordinal) &&
                    relocationHtml.Contains("R_X86_64_PC32", StringComparison.Ordinal) &&
                    relocationHtml.Contains("foo", StringComparison.Ordinal),
                "HTML report did not include ELF relocation entries and resolved symbol names.");
            Require(elf64.SecurityFindings.Any(finding => finding.RuleId == "UMV-ELF-001") &&
                    elf64.SecurityFindings.Any(finding => finding.RuleId == "UMV-ELF-005"),
                "Writable/executable load segment or executable stack was not flagged.");

            string gnuHashElf64Path = Path.Combine(tempDirectory, "gnu-hash-elf64");
            byte[] gnuHashElf64 = BuildElf64Sample();
            WriteUInt64(gnuHashElf64, 0x350, 0x6FFFFEF5); // DT_GNU_HASH
            WriteUInt32(gnuHashElf64, 0x3E0, 1); // bucket count
            WriteUInt32(gnuHashElf64, 0x3E4, 1); // first hashed symbol
            WriteUInt32(gnuHashElf64, 0x3E8, 1); // bloom word count
            WriteUInt32(gnuHashElf64, 0x3EC, 5); // bloom shift
            WriteUInt64(gnuHashElf64, 0x3F0, 0);
            WriteUInt32(gnuHashElf64, 0x3F8, 1); // bucket -> symbol 1
            WriteUInt32(gnuHashElf64, 0x3FC, 1); // chain terminator
            await File.WriteAllBytesAsync(gnuHashElf64Path, gnuHashElf64);
            var gnuHashElf64Result = await analyzer.AnalyzeAsync(gnuHashElf64Path);
            Require(gnuHashElf64Result.Elf?.DynamicSymbols.Any(symbol => symbol.Name == "sample_entry") == true,
                "ELF dynamic symbols were not decoded using the GNU hash table.");

            string extendedElf64Path = Path.Combine(tempDirectory, "extended-numbering-elf64");
            await File.WriteAllBytesAsync(extendedElf64Path, BuildElf64ExtendedNumberingSample());
            var extendedElf64Result = await analyzer.AnalyzeAsync(extendedElf64Path);
            var extendedElf64 = extendedElf64Result.Elf ??
                throw new InvalidOperationException("An ELF64 image with extended numbering was not inspected.");
            Require(extendedElf64.DeclaredSectionCount == 0xFF01 &&
                    extendedElf64.DeclaredProgramHeaderCount == 0xFFFF,
                "ELF64 extended section/program-header counts were not resolved from section header zero.");
            Require(extendedElf64.Sections.Count == 4096 &&
                    extendedElf64.ProgramHeaders.Count == 1024 &&
                    extendedElf64.Notes.Any(note => note.Contains("Extended ELF section-name-table index resolved to 65280", StringComparison.Ordinal)) &&
                    extendedElf64.Sections.Any(section => section.Name == ".text") &&
                    !extendedElf64.Notes.Any(note => note.Contains("outside the parsed section list", StringComparison.Ordinal)),
                "ELF64 extended numbering did not preserve bounded parsing or load the string table beyond the display cap.");

            string elf32Path = Path.Combine(tempDirectory, "sample-elf32-big-endian");
            await File.WriteAllBytesAsync(elf32Path, BuildElf32BigEndianSample());
            var elf32Result = await analyzer.AnalyzeAsync(elf32Path);
            var elf32 = elf32Result.Elf ??
                throw new InvalidOperationException("A valid ELF32 file was not inspected.");
            Require(elf32.Class == "ELF32" &&
                    elf32.Endianness == "Big-endian" &&
                    elf32Result.Architecture == "ARM (32-bit)",
                "ELF32 big-endian header or ARM machine type was not decoded.");
            Require(elf32Result.EntryPointDisplay == "0x00001000",
                "ELF32 entry point was not formatted as a 32-bit address.");

            string extendedElf32Path = Path.Combine(tempDirectory, "extended-numbering-elf32-big-endian");
            await File.WriteAllBytesAsync(extendedElf32Path, BuildElf32BigEndianExtendedProgramHeadersSample());
            var extendedElf32Result = await analyzer.AnalyzeAsync(extendedElf32Path);
            var extendedElf32 = extendedElf32Result.Elf ??
                throw new InvalidOperationException("An ELF32 big-endian image with extended program headers was not inspected.");
            Require(extendedElf32.Endianness == "Big-endian" &&
                    extendedElf32.DeclaredProgramHeaderCount == 0xFFFF &&
                    extendedElf32.ProgramHeaders.Count == 1024,
                "ELF32 big-endian extended program-header count was not resolved from sh_info.");

            string malformedElfPath = Path.Combine(tempDirectory, "malformed-elf");
            byte[] malformedElf = BuildElf64Sample();
            WriteUInt64(malformedElf, 32, 0xFFFFFFF0);
            await File.WriteAllBytesAsync(malformedElfPath, malformedElf);
            var malformedElfResult = await analyzer.AnalyzeAsync(malformedElfPath);
            Require(malformedElfResult.Elf?.SecurityFindings.Any(finding => finding.RuleId == "UMV-ELF-002") == true,
                "An ELF program-header table outside the file was not flagged.");

            string machO64Path = Path.Combine(tempDirectory, "sample-macho64");
            await File.WriteAllBytesAsync(machO64Path, BuildMachO64Sample(0x01000007));
            var machO64Result = await analyzer.AnalyzeAsync(machO64Path);
            var machO64 = machO64Result.MachO ??
                throw new InvalidOperationException("A valid thin Mach-O64 image was not inspected.");
            Require(machO64Result.DetectedFormat == "Mach-O Executable" &&
                    machO64.Class == "Mach-O64" &&
                    machO64.Endianness == "Little-endian" &&
                    machO64.Architecture == "x86_64",
                "Mach-O64 signature, endianness, file type or CPU architecture was not reported.");
            Require(machO64.EntryPoint == "0x0000000100000200" &&
                    machO64.Segments.Any(segment => segment.Name == "__TEXT") &&
                    machO64.Sections.Any(section => section.Name == "__text" && section.Segment == "__TEXT"),
                "Mach-O segment, section or LC_MAIN entry-point metadata was not decoded.");
            Require(machO64.LoadCommands.Any(command => command.Command == "LC_LOAD_DYLIB" &&
                    command.Summary.Contains("/usr/lib/libSystem.B.dylib", StringComparison.Ordinal)),
                "Mach-O dylib load-command name was not decoded.");
            Require(PortableNativeDisassembler.CanDisassemble(machO64Result),
                "A thin x86_64 Mach-O image with a file-backed LC_MAIN entry point was not enabled for disassembly.");
            string machODisassembly = await new PortableNativeDisassembler().DisassembleAsync(machO64Path, machO64Result);
            Require(machODisassembly.Contains("Format: Mach-O", StringComparison.Ordinal) &&
                    machODisassembly.Contains("Entry point: 0x100000200", StringComparison.OrdinalIgnoreCase) &&
                    machODisassembly.Contains("Decoded instructions:", StringComparison.Ordinal) &&
                    machODisassembly.Contains("RET", StringComparison.OrdinalIgnoreCase) &&
                    machODisassembly.Contains("BASIC BLOCKS (PARTIAL CFG)", StringComparison.Ordinal),
                "The Mach-O entry-point disassembly did not include instructions and a bounded CFG view.");

            Require(machO64.LoadCommands.Any(command => command.Command == "LC_SYMTAB" &&
                    command.Summary.Contains("1 symbol", StringComparison.Ordinal)) &&
                    machO64.Symbols.Any(symbol => symbol.Name == "_main" &&
                        symbol.Type == "Section" && symbol.Binding == "External" &&
                        symbol.Section == "Section #1" && symbol.Value == "0x0000000100000200"),
                "Mach-O LC_SYMTAB nlist64 entry or string-table symbol name was not decoded.");

            string machOSymbolPath = Path.Combine(tempDirectory, "sample-macho64-symbol-target");
            await File.WriteAllBytesAsync(machOSymbolPath, BuildMachO64WithHelperSymbolSample());
            var machOSymbolResult = await analyzer.AnalyzeAsync(machOSymbolPath);
            string machOSymbolListing = await new PortableNativeDisassembler().DisassembleAsync(
                machOSymbolPath, machOSymbolResult);
            Require(machOSymbolListing.Contains("Target: Mach-O section symbol _helper (inferred extent)", StringComparison.Ordinal) &&
                    machOSymbolListing.Contains("Entry point: 0x100000208", StringComparison.OrdinalIgnoreCase) &&
                    machOSymbolListing.Contains("mov       ecx,63h", StringComparison.OrdinalIgnoreCase) &&
                    machOSymbolListing.Contains("RET", StringComparison.OrdinalIgnoreCase),
                "Mach-O nlist section-symbol recovery did not produce a bounded symbol-target instruction preview. " +
                $"Symbols: {string.Join(" | ", machOSymbolResult.MachO?.Symbols.Select(symbol =>
                    $"{symbol.Name}:{symbol.Type}:{symbol.Section}:{symbol.Value}") ?? [])}. Listing: {machOSymbolListing}");

            string zeroFillMachOSymbolPath = Path.Combine(tempDirectory, "sample-macho64-zerofill-symbol");
            byte[] zeroFillMachO = BuildMachO64WithHelperSymbolSample();
            WriteUInt32(zeroFillMachO, 0x20 + 72 + 64, 0x1); // S_ZEROFILL
            await File.WriteAllBytesAsync(zeroFillMachOSymbolPath, zeroFillMachO);
            var zeroFillMachOResult = await analyzer.AnalyzeAsync(zeroFillMachOSymbolPath);
            string zeroFillMachOListing = await new PortableNativeDisassembler().DisassembleAsync(
                zeroFillMachOSymbolPath, zeroFillMachOResult);
            Require(!zeroFillMachOListing.Contains("section symbol _helper", StringComparison.Ordinal),
                "Mach-O symbol discovery treated a zero-fill __text section as file-backed code.");

            string mismappedMachOSymbolPath = Path.Combine(tempDirectory, "sample-macho64-mismapped-symbol");
            byte[] mismappedMachO = BuildMachO64WithHelperSymbolSample();
            WriteUInt32(mismappedMachO, 0x20 + 72 + 48, 0x220); // Offset no longer matches section VM address.
            await File.WriteAllBytesAsync(mismappedMachOSymbolPath, mismappedMachO);
            var mismappedMachOResult = await analyzer.AnalyzeAsync(mismappedMachOSymbolPath);
            string mismappedMachOListing = await new PortableNativeDisassembler().DisassembleAsync(
                mismappedMachOSymbolPath, mismappedMachOResult);
            Require(!mismappedMachOListing.Contains("section symbol _helper", StringComparison.Ordinal),
                "Mach-O symbol discovery accepted a __text section with inconsistent segment file mapping.");

            string changedElfPath = Path.Combine(tempDirectory, "changed-after-analysis-elf");
            byte[] changedElf = BuildElf64Sample();
            changedElf[0x140] ^= 0x01;
            await File.WriteAllBytesAsync(changedElfPath, changedElf);
            bool changedElfRejected = false;
            try
            {
                _ = await new PortableNativeDisassembler().DisassembleAsync(changedElfPath, elf64Result);
            }
            catch (InvalidDataException)
            {
                changedElfRejected = true;
            }
            Require(changedElfRejected,
                "Portable native disassembly did not reject an ELF file that changed after initial analysis.");

            string machO32Path = Path.Combine(tempDirectory, "sample-macho32-big-endian");
            await File.WriteAllBytesAsync(machO32Path, BuildMachO32BigEndianSample());
            var machO32Result = await analyzer.AnalyzeAsync(machO32Path);
            MachOMetadata? machO32 = machO32Result.MachO;
            Require(machO32 is { Class: "Mach-O32", Endianness: "Big-endian", Architecture: "x86" } &&
                    machO32.Sections.Any(section => section.Name == "__text") &&
                    machO32.Symbols.Any(symbol => symbol.Name == "_main32" &&
                        symbol.Type == "Section" && symbol.Binding == "External" &&
                        symbol.Value == "0x00001100"),
                "Mach-O32 big-endian nlist32 symbol metadata was not decoded.");

            string fatMachOPath = Path.Combine(tempDirectory, "sample-fat-macho");
            await File.WriteAllBytesAsync(fatMachOPath, BuildFatMachOSample());
            var fatMachOResult = await analyzer.AnalyzeAsync(fatMachOPath);
            Require(!PortableNativeDisassembler.CanDisassemble(fatMachOResult),
                "A universal Mach-O image was incorrectly enabled for the thin-slice disassembler.");
            MachOMetadata? fatMachO = fatMachOResult.MachO;
            Require(fatMachOResult.DetectedFormat == "Mach-O Universal Binary" &&
                    fatMachO is { IsUniversal: true, Class: "Fat32" } &&
                    fatMachO.Slices.Count == 2 &&
                    fatMachO.Architecture.Contains("x86_64", StringComparison.Ordinal) &&
                    fatMachO.Architecture.Contains("ARM64", StringComparison.Ordinal),
                "Fat/universal Mach-O architecture slices were not identified.");

            string fatMachO64Path = Path.Combine(tempDirectory, "sample-fat64-macho");
            await File.WriteAllBytesAsync(fatMachO64Path, BuildFatMachO64Sample());
            var fatMachO64Result = await analyzer.AnalyzeAsync(fatMachO64Path);
            MachOMetadata? fatMachO64 = fatMachO64Result.MachO;
            Require(fatMachO64 is { IsUniversal: true, Class: "Fat64" } &&
                    fatMachO64.Slices.Count == 2,
                "Fat64/universal Mach-O architecture records were not decoded.");

            string malformedMachOPath = Path.Combine(tempDirectory, "malformed-macho");
            byte[] malformedMachO = BuildMachO64Sample(0x01000007);
            WriteUInt32(malformedMachO, 0x20 + 4, 0);
            await File.WriteAllBytesAsync(malformedMachOPath, malformedMachO);
            var malformedMachOResult = await analyzer.AnalyzeAsync(malformedMachOPath);
            Require(malformedMachOResult.MachO?.Notes.Any(note => note.Contains("invalid cmdsize", StringComparison.Ordinal)) == true,
                "A Mach-O load command with an invalid cmdsize was not rejected safely.");

            string malformedMachOSymbolPath = Path.Combine(tempDirectory, "malformed-macho-symbols");
            byte[] malformedMachOSymbols = BuildMachO64Sample(0x01000007);
            WriteUInt32(malformedMachOSymbols, 0x20 + 152 + 24 + 56 + 8, 0x2F8);
            await File.WriteAllBytesAsync(malformedMachOSymbolPath, malformedMachOSymbols);
            var malformedMachOSymbolResult = await analyzer.AnalyzeAsync(malformedMachOSymbolPath);
            Require(malformedMachOSymbolResult.MachO?.Notes.Any(note =>
                    note.Contains("symbol-table entries extend beyond", StringComparison.Ordinal)) == true,
                "An out-of-slice Mach-O symbol table was not rejected safely.");
            string malformedMachOSignaturePath = Path.Combine(tempDirectory, "malformed-macho-signature");
            byte[] malformedMachOSignature = BuildMachO64Sample(0x01000007).Concat(new byte[16]).ToArray();
            WriteUInt32(malformedMachOSignature, 16, 5);
            WriteUInt32(malformedMachOSignature, 20, 152 + 24 + 56 + 24 + 16);
            const int malformedSignatureCommand = 0x20 + 152 + 24 + 56 + 24;
            WriteUInt32(malformedMachOSignature, malformedSignatureCommand, 0x1D); // LC_CODE_SIGNATURE
            WriteUInt32(malformedMachOSignature, malformedSignatureCommand + 4, 16);
            WriteUInt32(malformedMachOSignature, malformedSignatureCommand + 8, 0x2F0);
            WriteUInt32(malformedMachOSignature, malformedSignatureCommand + 12, 0x40);
            await File.WriteAllBytesAsync(malformedMachOSignaturePath, malformedMachOSignature);
            var malformedMachOSignatureResult = await analyzer.AnalyzeAsync(malformedMachOSignaturePath);
            Require(malformedMachOSignatureResult.MachO?.Notes.Any(note =>
                    note.Contains("LC_CODE_SIGNATURE data range", StringComparison.Ordinal) &&
                    note.Contains("extends beyond", StringComparison.Ordinal)) == true &&
                    malformedMachOSignatureResult.MachO.LoadCommands.Any(command =>
                        command.Command == "LC_CODE_SIGNATURE" &&
                        command.Summary.Contains("range invalid", StringComparison.Ordinal)),
                "An out-of-slice Mach-O code-signature blob was not reported.");

            string validMachOSignaturePath = Path.Combine(tempDirectory, "valid-macho-signature-range");
            byte[] validMachOSignature = BuildMachO64Sample(0x01000007).Concat(new byte[16]).ToArray();
            WriteUInt32(validMachOSignature, 16, 5);
            WriteUInt32(validMachOSignature, 20, 152 + 24 + 56 + 24 + 16);
            WriteUInt32(validMachOSignature, malformedSignatureCommand, 0x1D);
            WriteUInt32(validMachOSignature, malformedSignatureCommand + 4, 16);
            WriteUInt32(validMachOSignature, malformedSignatureCommand + 8, 0x2C0);
            WriteUInt32(validMachOSignature, malformedSignatureCommand + 12, 0x20);
            await File.WriteAllBytesAsync(validMachOSignaturePath, validMachOSignature);
            var validMachOSignatureResult = await analyzer.AnalyzeAsync(validMachOSignaturePath);
            Require(validMachOSignatureResult.MachO?.Notes.All(note =>
                    !note.Contains("LC_CODE_SIGNATURE data range", StringComparison.Ordinal)) == true &&
                    validMachOSignatureResult.MachO.LoadCommands.Any(command =>
                        command.Command == "LC_CODE_SIGNATURE" &&
                        command.Summary.Contains("range valid", StringComparison.Ordinal)),
                "A valid in-slice Mach-O code-signature range was incorrectly rejected.");

            string mismatchedMachOSectionPath = Path.Combine(tempDirectory, "mismatched-macho-section-segment");
            byte[] mismatchedMachOSection = BuildMachO64Sample(0x01000007);
            WriteAscii(mismatchedMachOSection, 0x20 + 72 + 16, "__DATA");
            await File.WriteAllBytesAsync(mismatchedMachOSectionPath, mismatchedMachOSection);
            var mismatchedMachOSectionResult = await analyzer.AnalyzeAsync(mismatchedMachOSectionPath);
            Require(mismatchedMachOSectionResult.MachO?.Notes.Any(note =>
                    note.Contains("declares segment __DATA but is contained by segment __TEXT", StringComparison.Ordinal)) == true,
                "A Mach-O section whose declared segment disagrees with its parent load command was not reported.");

            string outOfSegmentMachOSectionPath = Path.Combine(tempDirectory, "out-of-segment-macho-section");
            byte[] outOfSegmentMachOSection = BuildMachO64Sample(0x01000007);
            WriteUInt32(outOfSegmentMachOSection, 0x20 + 48, 0x280); // Shorten __TEXT file range, keeping section bytes inside the slice.
            WriteUInt32(outOfSegmentMachOSection, 0x20 + 72 + 48, 0x290); // Keep section range inside file but outside __TEXT.
            await File.WriteAllBytesAsync(outOfSegmentMachOSectionPath, outOfSegmentMachOSection);
            var outOfSegmentMachOSectionResult = await analyzer.AnalyzeAsync(outOfSegmentMachOSectionPath);
            Require(outOfSegmentMachOSectionResult.MachO?.Notes.Any(note =>
                    note.Contains("file range outside its segment", StringComparison.Ordinal)) == true,
                "A Mach-O section file range outside its parent segment was not reported.");

            string outOfSegmentVirtualMachOSectionPath = Path.Combine(tempDirectory, "out-of-virtual-segment-macho-section");
            byte[] outOfSegmentVirtualMachOSection = BuildMachO64Sample(0x01000007);
            WriteUInt64(outOfSegmentVirtualMachOSection, 0x20 + 72 + 32, 0x0000000100002000UL);
            await File.WriteAllBytesAsync(outOfSegmentVirtualMachOSectionPath, outOfSegmentVirtualMachOSection);
            var outOfSegmentVirtualMachOSectionResult = await analyzer.AnalyzeAsync(outOfSegmentVirtualMachOSectionPath);
            Require(outOfSegmentVirtualMachOSectionResult.MachO?.Notes.Any(note =>
                    note.Contains("virtual-address range outside its segment", StringComparison.Ordinal)) == true,
                "A Mach-O section virtual range outside its parent segment was not reported.");

            string javaClassPath = Path.Combine(tempDirectory, "sample-java.class");
            byte[] javaClassBytes = BuildJavaClassSample();
            await File.WriteAllBytesAsync(javaClassPath, javaClassBytes);
            var javaClassResult = await analyzer.AnalyzeAsync(javaClassPath);
            JavaClassMetadata javaMetadata = javaClassResult.JavaClass ??
                throw new InvalidOperationException("A valid Java class file was not structurally inspected.");
            Require(javaClassResult.DetectedFormat.StartsWith("Java Class File", StringComparison.Ordinal) &&
                    javaClassResult.MachO is null &&
                    javaMetadata.ClassName == "example.Sample" &&
                    javaMetadata.SuperClassName == "java.lang.Object",
                "Java class identity or CAFEBABE/Mach-O disambiguation failed.");
            Require(javaMetadata.MajorVersion == 61 && javaMetadata.MinorVersion == 0 &&
                    javaMetadata.SourceFile == "Sample.java" &&
                    javaMetadata.Methods.Any(method => method.Name == "<init>" &&
                        method.CodeLength == 7 && method.InstructionCount == 5) &&
                    javaMetadata.Methods.Any(method => method.Name == "callHelper") &&
                    javaMetadata.Methods.Any(method => method.Name == "helper"),
                "Java class versions, SourceFile or Code attribute instruction count were not decoded.");
            JavaBasicBlockInfo[] constructorBlocks = javaMetadata.BasicBlocks
                .Where(block => block.MethodName == "<init>")
                .OrderBy(block => block.BlockIndex)
                .ToArray();
            Require(javaMetadata.ConstantPoolTagCounts.Any(item => item.Tag == "Utf8" && item.Count >= 5) &&
                    javaMetadata.Attributes.Any(item => item.Name == "Code" && item.Scope == "Method") &&
                    javaMetadata.Instructions.Any(item => item.Opcode == "return") &&
                    constructorBlocks.Length == 3 &&
                    constructorBlocks[0].Successors == "1, EXC->2" &&
                    constructorBlocks[2].StartOffset == 5 &&
                    javaMetadata.ExceptionHandlers.Count == 1 &&
                    javaMetadata.ExceptionHandlers[0].StartOffset == 0 &&
                    javaMetadata.ExceptionHandlers[0].EndOffset == 4 &&
                    javaMetadata.ExceptionHandlers[0].HandlerOffset == 5 &&
                    javaMetadata.ExceptionHandlers[0].CatchType == "<any>",
                "Java constant-pool tags, method bytecode listing or basic block were not enumerated.");

            Require(javaMetadata.CallSites.Any(item => item.MethodName == "callHelper" &&
                        item.Opcode == "invokestatic" &&
                        item.Target == "Methodref example.Sample.helper()V") &&
                    javaMetadata.ResolvedCallGraph.Count == 1 &&
                    javaMetadata.ResolvedCallGraph[0].CallerName == "callHelper" &&
                    javaMetadata.ResolvedCallGraph[0].TargetOwner == "example.Sample" &&
                    javaMetadata.ResolvedCallGraph[0].TargetName == "helper" &&
                    javaMetadata.ResolvedCallGraph[0].TargetDescriptor == "()V" &&
                    javaMetadata.ResolvedCallGraph[0].Opcode == "invokestatic",
                "A same-class JVM Methodref call was not linked to its declared method.");

            byte[] branchCode = [0x03, 0x99, 0x00, 0x07, 0x04, 0xA7, 0x00, 0x04, 0x05, 0xAC];
            JavaCodeFlowResult branchFlow = JavaBytecodeFlowAnalyzer.Inspect(
                branchCode, "choose", "()I", _ => null);
            Require(branchFlow.InstructionCount == 6 &&
                    branchFlow.BasicBlocks.Count == 4 &&
                    branchFlow.Instructions.Any(item => item.Offset == 1 && item.Opcode == "ifeq" && item.BranchTargets == "8") &&
                    branchFlow.BasicBlocks[0].Successors == "1, 2" &&
                    branchFlow.BasicBlocks[^1].Successors.Length == 0 &&
                    branchFlow.BasicBlocks.All(block => block.IsReachable),
                "JVM conditional branch targets, successors or CFG reachability were not constructed correctly.");

            JavaCodeFlowResult deadCodeFlow = JavaBytecodeFlowAnalyzer.Inspect(
                [0xB1, 0x03, 0x57, 0xB1], "deadCode", "()V", _ => null);
            Require(deadCodeFlow.BasicBlocks.Count == 2 &&
                    deadCodeFlow.BasicBlocks[0].IsReachable &&
                    !deadCodeFlow.BasicBlocks[1].IsReachable &&
                    deadCodeFlow.Notes.Any(note =>
                        note.Contains("1 basic block(s) are unreachable", StringComparison.Ordinal)),
                "JVM code after a terminal return was not marked unreachable.");

            JavaCodeFlowResult fieldFlow = JavaBytecodeFlowAnalyzer.Inspect(
                [0xB2, 0x00, 0x01, 0xAC], "read", "()I", _ => null, null,
                index => index == 1 ? "Fieldref demo.Settings.count:I" : null);
            string fieldPseudo = JavaPseudoDecompiler.Build(fieldFlow.Instructions) ?? string.Empty;
            Require(fieldFlow.Instructions[0].Operand.Contains("demo.Settings.count:I", StringComparison.Ordinal) &&
                    fieldPseudo.Contains("return demo.Settings.count;", StringComparison.Ordinal),
                "JVM getstatic did not resolve the field owner/name/descriptor into pseudocode.");

            JavaCodeFlowResult castFlow = JavaBytecodeFlowAnalyzer.Inspect(
                [0x2A, 0xC0, 0x00, 0x01, 0xB0], "cast", "(Ljava/lang/Object;)Ldemo/Model;",
                _ => null, null, index => index == 1 ? "Class demo.Model" : null);
            string castPseudo = JavaPseudoDecompiler.Build(castFlow.Instructions) ?? string.Empty;
            Require(castFlow.Instructions[1].Operand == "#1 Class demo.Model" &&
                    castPseudo.Contains("((demo.Model)local_0)", StringComparison.Ordinal),
                "JVM checkcast did not resolve its class name into pseudocode.");

            JavaCodeFlowResult multiArrayFlow = JavaBytecodeFlowAnalyzer.Inspect(
                [0x04, 0x04, 0xC5, 0x00, 0x01, 0x02, 0xB0], "matrix", "()Ljava/lang/Object;",
                _ => null, null, index => index == 1 ? "Class demo.Matrix" : null);
            string multiArrayPseudo = JavaPseudoDecompiler.Build(multiArrayFlow.Instructions) ?? string.Empty;
            Require(multiArrayFlow.Instructions[2].Operand.Contains("Class demo.Matrix", StringComparison.Ordinal) &&
                    multiArrayPseudo.Contains("new demo.Matrix[1][1]", StringComparison.Ordinal),
                "JVM multianewarray did not resolve the declared class and dimensions.");

            JavaCodeFlowResult callFlow = JavaBytecodeFlowAnalyzer.Inspect(
                [0xB8, 0x00, 0x01, 0xB1], "call", "()V",
                index => index == 1 ? "Methodref demo.Helper.work()V" : null);
            Require(callFlow.CallSites.Count == 1 &&
                    callFlow.CallSites[0].Target.Contains("demo.Helper.work", StringComparison.Ordinal) &&
                    callFlow.Instructions[0].Opcode == "invokestatic",
                "JVM invocation call-site hint was not resolved from the constant pool.");

            bool invalidWideRejected = false;
            try
            {
                _ = JavaBytecodeFlowAnalyzer.Inspect([0xC4, 0x00, 0x00, 0x00], "bad", "()V", _ => null);
            }
            catch (InvalidDataException)
            {
                invalidWideRejected = true;
            }
            Require(invalidWideRejected, "An invalid JVM wide-prefixed opcode was accepted.");

            byte[] tableSwitchCode = [
                0xAA, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x14,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x14,
                0xB1
            ];
            JavaCodeFlowResult switchFlow = JavaBytecodeFlowAnalyzer.Inspect(
                tableSwitchCode, "select", "()V", _ => null);
            Require(switchFlow.InstructionCount == 2 &&
                    switchFlow.Instructions[0].Opcode == "tableswitch" &&
                    switchFlow.BasicBlocks[0].Successors == "1",
                "JVM tableswitch instruction or successor edge was not decoded.");

            byte[] malformedSwitchPadding = (byte[])tableSwitchCode.Clone();
            malformedSwitchPadding[1] = 0x01;
            bool invalidSwitchPaddingRejected = false;
            try
            {
                _ = JavaBytecodeFlowAnalyzer.Inspect(malformedSwitchPadding, "badSwitch", "()V", _ => null);
            }
            catch (InvalidDataException)
            {
                invalidSwitchPaddingRejected = true;
            }
            Require(invalidSwitchPaddingRejected, "Non-zero JVM switch padding was accepted.");

            string javaPseudo = JavaPseudoDecompiler.Build([
                new JavaInstructionInfo("sum", "(II)I", 0, 1, "iload_0", "", ""),
                new JavaInstructionInfo("sum", "(II)I", 1, 1, "iload_1", "", ""),
                new JavaInstructionInfo("sum", "(II)I", 2, 1, "iadd", "", ""),
                new JavaInstructionInfo("sum", "(II)I", 3, 1, "ireturn", "", "")
            ]) ?? throw new InvalidOperationException("Java pseudocode preview was not generated.");
            Require(javaPseudo.Contains("return (local_0 + local_1);", StringComparison.Ordinal) &&
                    javaPseudo.Contains("not guaranteed to compile", StringComparison.Ordinal),
                "Java stack-based pseudocode did not translate a simple arithmetic method or include its disclaimer.");
            string branchPseudo = JavaPseudoDecompiler.Build(branchFlow.Instructions) ?? string.Empty;
            Require(branchPseudo.Contains("if (", StringComparison.Ordinal) &&
                    branchPseudo.Contains("goto L8", StringComparison.Ordinal) &&
                    branchPseudo.Contains("operand-stack state at this control-flow boundary", StringComparison.Ordinal),
                "Java pseudocode did not expose a branch target and explicitly reset unknown stack state at a block boundary.");

            string malformedJavaPath = Path.Combine(tempDirectory, "malformed-java.class");
            byte[] malformedJava = javaClassBytes[..^3];
            await File.WriteAllBytesAsync(malformedJavaPath, malformedJava);
            var malformedJavaResult = await analyzer.AnalyzeAsync(malformedJavaPath);
            Require(malformedJavaResult.JavaClass is null &&
                    malformedJavaResult.DetectedFormat.StartsWith("Java class candidate", StringComparison.Ordinal),
                "A truncated Java class structure was not safely rejected.");

            string malformedReferencePath = Path.Combine(tempDirectory, "malformed-java-reference.class");
            byte[] malformedReference = (byte[])javaClassBytes.Clone();
            WriteUInt16BigEndian(malformedReference, 28, 0x7FFF);
            await File.WriteAllBytesAsync(malformedReferencePath, malformedReference);
            var malformedReferenceResult = await analyzer.AnalyzeAsync(malformedReferencePath);
            Require(malformedReferenceResult.JavaClass is null,
                "An invalid Java constant-pool reference was accepted.");

            string malformedJavaHandlerPath = Path.Combine(tempDirectory, "malformed-java-handler.class");
            await File.WriteAllBytesAsync(malformedJavaHandlerPath, BuildJavaClassSample(malformedExceptionHandler: true));
            var malformedJavaHandlerResult = await analyzer.AnalyzeAsync(malformedJavaHandlerPath);
            Require(malformedJavaHandlerResult.JavaClass is null,
                "A JVM exception handler targeting a non-instruction or out-of-range offset was accepted.");

            string pycPath = Path.Combine(tempDirectory, "sample-python.pyc");
            byte[] pycBytes = BuildPycSample(flags: 0);
            await File.WriteAllBytesAsync(pycPath, pycBytes);
            var pycResult = await analyzer.AnalyzeAsync(pycPath);
            PythonBytecodeMetadata pycMetadata = pycResult.PythonBytecode ??
                throw new InvalidOperationException("A valid PEP 552 Python bytecode header was not inspected.");
            Require(pycResult.DetectedFormat.StartsWith("CPython bytecode", StringComparison.Ordinal) &&
                    pycMetadata.MagicNumber == 3439 &&
                    pycMetadata.PythonVersion == "CPython 3.10" &&
                    !pycMetadata.IsHashBased &&
                    pycMetadata.SourceTimestamp == 1_700_000_000 &&
                    pycMetadata.SourceSize == 123 &&
                    pycMetadata.MarshalRootTag == 0xE3,
                "Python bytecode magic, timestamp cache fields or marshal code-object marker were not decoded.");

            string hashPycPath = Path.Combine(tempDirectory, "sample-hash-python.pyc");
            byte[] hashPycBytes = BuildPycSample(flags: 3);
            await File.WriteAllBytesAsync(hashPycPath, hashPycBytes);
            var hashPycResult = await analyzer.AnalyzeAsync(hashPycPath);
            Require(hashPycResult.PythonBytecode is { IsHashBased: true, CheckSource: true, SourceHash.Length: 16 },
                "PEP 552 checked hash-based cache flags or source hash were not decoded.");

            string invalidFlagsPycPath = Path.Combine(tempDirectory, "invalid-flags.pyc");
            byte[] invalidFlagsPyc = BuildPycSample(flags: 4);
            await File.WriteAllBytesAsync(invalidFlagsPycPath, invalidFlagsPyc);
            var invalidFlagsPycResult = await analyzer.AnalyzeAsync(invalidFlagsPycPath);
            Require(invalidFlagsPycResult.PythonBytecode is null &&
                    invalidFlagsPycResult.DetectedFormat.StartsWith("Python bytecode candidate", StringComparison.Ordinal),
                "Invalid PEP 552 flags were accepted.");

            string truncatedPycPath = Path.Combine(tempDirectory, "truncated.pyc");
            await File.WriteAllBytesAsync(truncatedPycPath, pycBytes[..12]);
            var truncatedPycResult = await analyzer.AnalyzeAsync(truncatedPycPath);
            Require(truncatedPycResult.PythonBytecode is null,
                "A truncated Python bytecode header was accepted.");

            string invalidMarshalTagPath = Path.Combine(tempDirectory, "invalid-marshal-root.pyc");
            byte[] invalidMarshalTag = (byte[])pycBytes.Clone();
            invalidMarshalTag[16] = 0x01;
            await File.WriteAllBytesAsync(invalidMarshalTagPath, invalidMarshalTag);
            var invalidMarshalTagResult = await analyzer.AnalyzeAsync(invalidMarshalTagPath);
            Require(invalidMarshalTagResult.PythonBytecode is null,
                "A non-code-object marshal root marker was accepted.");

            string javaHtml = new ReportExporter().CreateHtml(javaClassResult);
            Require(javaHtml.Contains("<h2>Java bytecode instructions</h2>", StringComparison.Ordinal) &&
                    javaHtml.Contains("<h2>Java basic blocks</h2>", StringComparison.Ordinal) &&
                    javaHtml.Contains("<h2>Java call-site hints</h2>", StringComparison.Ordinal),
                "HTML report did not include JVM instruction, CFG and call-site information.");

            string pythonHtml = new ReportExporter().CreateHtml(pycResult);
            Require(pythonHtml.Contains("<h2>Python bytecode header</h2>", StringComparison.Ordinal) &&
                    pythonHtml.Contains("CPython 3.10", StringComparison.Ordinal) &&
                    pythonHtml.Contains("marshal payload", StringComparison.Ordinal),
                "HTML report did not include Python bytecode header metadata and safety notes.");

            string detailedPycPath = Path.Combine(tempDirectory, "sample-python-311.pyc");
            byte[] detailedPyc = BuildPycMarshalSample();
            await File.WriteAllBytesAsync(detailedPycPath, detailedPyc);
            var detailedPycResult = await analyzer.AnalyzeAsync(detailedPycPath);
            PythonCodeInspection pythonCode = detailedPycResult.PythonCode ??
                throw new InvalidOperationException("The CPython 3.11 marshal code object was not decoded.");
            Require(pythonCode.RootName == "module" &&
                    pythonCode.RootQualifiedName == "module" &&
                    pythonCode.RootFileName == "sample.py" &&
                    pythonCode.RootFirstLine == 1 &&
                    pythonCode.CodeObjects.Count == 1 &&
                    pythonCode.CodeObjects[0].CodeBytes == 6 &&
                    pythonCode.Instructions.Count == 3,
                "CPython 3.11 code-object metadata or instruction boundaries were not decoded.");
            Require(pythonCode.Instructions[0].Opcode == "RESUME" &&
                    pythonCode.Instructions[1].Opcode == "LOAD_CONST" &&
                    pythonCode.Instructions[1].Operand == "42" &&
                    pythonCode.Instructions[2].Opcode == "RETURN_VALUE",
                "CPython 3.11 bytecode instruction names or constant operands were not resolved.");
            Require(pythonCode.CodeObjects[0].PseudoCode?.Contains("return 42", StringComparison.Ordinal) == true,
                "CPython 3.11 method did not produce a best-effort Python-like pseudocode preview.");

            foreach (var versionFixture in new[]
            {
                (Magic: (ushort)3531, Version: "CPython 3.12", Code: new byte[] { 151, 0, 100, 0, 121, 0 },
                    Expected: new[] { "RESUME", "LOAD_CONST", "RETURN_CONST" }),
                (Magic: (ushort)3571, Version: "CPython 3.13", Code: new byte[] { 149, 0, 83, 0, 103, 0 },
                    Expected: new[] { "RESUME", "LOAD_CONST", "RETURN_CONST" })
            })
            {
                string versionPath = Path.Combine(tempDirectory, $"sample-{versionFixture.Magic}.pyc");
                byte[] versionPyc = BuildPycMarshalSample(versionFixture.Magic, versionFixture.Code);
                await File.WriteAllBytesAsync(versionPath, versionPyc);
                var versionResult = await analyzer.AnalyzeAsync(versionPath);
                PythonCodeInspection versionCode = versionResult.PythonCode ??
                    throw new InvalidOperationException($"{versionFixture.Version} code-object/opcode listing was not decoded.");
                Require(versionCode.Instructions.Count == 3 &&
                        versionCode.Instructions.Select(item => item.Opcode)
                            .SequenceEqual(versionFixture.Expected) &&
                        versionCode.BasicBlocks.Count == 0 &&
                        versionCode.ExceptionHandlers.Count == 0 &&
                        versionCode.CodeObjects.Count == 1 &&
                        versionCode.CodeObjects[0].PseudoCode is null &&
                        versionCode.Notes.Any(note =>
                            note.Contains(versionFixture.Version, StringComparison.Ordinal) &&
                            note.Contains("raw numeric arguments", StringComparison.Ordinal)),
                    $"{versionFixture.Version} must use its own opcode map while keeping unimplemented CFG semantics disabled.");
                string versionHtml = new ReportExporter().CreateHtml(versionResult);
                Require(versionHtml.Contains("<h2>Python instructions</h2>", StringComparison.Ordinal) &&
                        versionHtml.Contains("RETURN_CONST", StringComparison.Ordinal),
                    $"{versionFixture.Version} versioned opcode names were not written to the HTML report.");
            }

            foreach (var extendedFixture in new[]
            {
                (Magic: (ushort)3531, Version: "CPython 3.12", Code: new byte[] { 144, 1, 100, 1, 121, 0 }),
                (Magic: (ushort)3571, Version: "CPython 3.13", Code: new byte[] { 71, 1, 83, 1, 103, 0 })
            })
            {
                string extendedPath = Path.Combine(tempDirectory, $"extended-{extendedFixture.Magic}.pyc");
                await File.WriteAllBytesAsync(extendedPath,
                    BuildPycMarshalSample(extendedFixture.Magic, extendedFixture.Code));
                var extendedResult = await analyzer.AnalyzeAsync(extendedPath);
                PythonCodeInspection extendedCode = extendedResult.PythonCode ??
                    throw new InvalidOperationException($"{extendedFixture.Version} EXTENDED_ARG fixture was not decoded.");
                Require(extendedCode.Instructions.Count == 3 &&
                        extendedCode.Instructions[0].Opcode == "EXTENDED_ARG" &&
                        extendedCode.Instructions[1].Opcode == "LOAD_CONST" &&
                        extendedCode.Instructions[1].Argument == 257 &&
                        extendedCode.Instructions[1].Operand == "raw-arg=257",
                    $"{extendedFixture.Version} EXTENDED_ARG was not combined into the following raw operand.");
            }

            foreach (var unknownFixture in new[]
            {
                (Magic: (ushort)3531, Version: "CPython 3.12", Code: new byte[] { 250, 7, 121, 0 }),
                (Magic: (ushort)3571, Version: "CPython 3.13", Code: new byte[] { 250, 7, 103, 0 })
            })
            {
                string unknownPath = Path.Combine(tempDirectory, $"unknown-{unknownFixture.Magic}.pyc");
                await File.WriteAllBytesAsync(unknownPath,
                    BuildPycMarshalSample(unknownFixture.Magic, unknownFixture.Code));
                var unknownResult = await analyzer.AnalyzeAsync(unknownPath);
                PythonCodeInspection unknownCode = unknownResult.PythonCode ??
                    throw new InvalidOperationException($"{unknownFixture.Version} unknown-opcode fixture was not decoded.");
                Require(unknownCode.Instructions[0].Opcode == "UNKNOWN_250" &&
                        unknownCode.Instructions[0].Operand == "raw-arg=7" &&
                        unknownCode.Notes.Any(note => note.Contains("unmapped", StringComparison.Ordinal)),
                    $"{unknownFixture.Version} unknown opcodes must remain visible with their raw operands.");
            }

            string danglingExtendedPath = Path.Combine(tempDirectory, "dangling-extended.pyc");
            await File.WriteAllBytesAsync(danglingExtendedPath,
                BuildPycMarshalSample(3531, new byte[] { 144, 1 }));
            var danglingExtendedResult = await analyzer.AnalyzeAsync(danglingExtendedPath);
            Require(danglingExtendedResult.PythonBytecode is not null &&
                    danglingExtendedResult.PythonCode is null,
                "A CPython 3.12 bytecode stream ending in EXTENDED_ARG was accepted as complete.");

            string pythonPseudo = PythonPseudoDecompiler.Build([
                new PythonInstructionInfo("module", 0, "RESUME", 0, string.Empty),
                new PythonInstructionInfo("module", 2, "LOAD_CONST", 0, "42"),
                new PythonInstructionInfo("module", 4, "RETURN_VALUE", null, string.Empty)
            ]) ?? throw new InvalidOperationException("Python pseudocode preview was not generated.");
            Require(pythonPseudo.Contains("return 42", StringComparison.Ordinal) &&
                    pythonPseudo.Contains("not original source", StringComparison.Ordinal),
                "Python-like pseudocode did not render a simple return or include the source disclaimer.");

            string emptyStackPseudo = PythonPseudoDecompiler.Build([
                new PythonInstructionInfo("module", 0, "COPY", 1, string.Empty),
                new PythonInstructionInfo("module", 2, "RETURN_VALUE", null, string.Empty)
            ]) ?? throw new InvalidOperationException("Python empty-stack pseudocode was not generated.");
            Require(emptyStackPseudo.Contains("return <unknown>", StringComparison.Ordinal),
                "Python pseudocode failed to handle a malformed stack copy conservatively.");

            string oversizedPythonPseudo = PythonPseudoDecompiler.Build([
                new PythonInstructionInfo("module", 0, "LOAD_CONST", 0, new string('x', 20_000)),
                new PythonInstructionInfo("module", 2, "RETURN_VALUE", null, string.Empty)
            ]) ?? throw new InvalidOperationException("Bounded Python pseudocode was not generated.");
            Require(oversizedPythonPseudo.Length <= 12 * 1024 &&
                    oversizedPythonPseudo.Contains("expression-size limit", StringComparison.Ordinal),
                "Python pseudocode did not enforce its expression/output size bounds.");

            string badMarshalPath = Path.Combine(tempDirectory, "bad-marshal.pyc");
            byte[] badMarshal = (byte[])detailedPyc.Clone();
            Array.Fill(badMarshal, (byte)0xFF, 17, 4); // negative argcount is invalid, while the header and root tag remain valid
            await File.WriteAllBytesAsync(badMarshalPath, badMarshal);
            var badMarshalResult = await analyzer.AnalyzeAsync(badMarshalPath);
            Require(badMarshalResult.PythonBytecode is not null && badMarshalResult.PythonCode is null &&
                    badMarshalResult.Notes.Any(note => note.Contains("marshal payload", StringComparison.OrdinalIgnoreCase)),
                "Malformed marshal payload was not rejected while preserving header metadata.");

            string detailedPythonHtml = new ReportExporter().CreateHtml(detailedPycResult);
            Require(detailedPythonHtml.Contains("<h2>Python code objects</h2>", StringComparison.Ordinal) &&
                    detailedPythonHtml.Contains("<h2>Python-like pseudocode preview", StringComparison.Ordinal) &&
                    detailedPythonHtml.Contains("return 42", StringComparison.Ordinal) &&
                    detailedPythonHtml.Contains("<h2>Python instructions</h2>", StringComparison.Ordinal) &&
                    detailedPythonHtml.Contains("LOAD_CONST", StringComparison.Ordinal),
                "HTML report did not include decoded Python code-object and instruction tables.");

            string controlFlowPycPath = Path.Combine(tempDirectory, "sample-python-flow.pyc");
            byte[] controlFlowPyc = BuildPycControlFlowSample();
            await File.WriteAllBytesAsync(controlFlowPycPath, controlFlowPyc);
            var controlFlowResult = await analyzer.AnalyzeAsync(controlFlowPycPath);
            PythonCodeInspection controlFlow = controlFlowResult.PythonCode ??
                throw new InvalidOperationException("The CPython 3.11 control-flow fixture was not decoded.");
            Require(controlFlow.Instructions.Count == 14 &&
                    controlFlow.Instructions[4].Opcode == "POP_JUMP_FORWARD_IF_FALSE" &&
                    controlFlow.Instructions[4].JumpTarget == 14 &&
                    controlFlow.ExceptionHandlers.Count == 1 &&
                    controlFlow.ExceptionHandlers[0].StartOffset == 2 &&
                    controlFlow.ExceptionHandlers[0].EndOffset == 10 &&
                    controlFlow.ExceptionHandlers[0].TargetOffset == 18 &&
                    controlFlow.ExceptionHandlers[0].StackDepth == 1 &&
                    controlFlow.ExceptionHandlers[0].PushLastInstruction,
                "Python 3.11 conditional branch target was not calculated correctly.");
            PythonBasicBlockInfo protectedBlock = controlFlow.BasicBlocks.Single(block => block.StartOffset == 2);
            Require(controlFlow.BasicBlocks.Count == 6 &&
                    protectedBlock.Terminator == "POP_JUMP_FORWARD_IF_FALSE" &&
                    protectedBlock.Successors == "10, 14, EXC->18" &&
                    controlFlow.BasicBlocks.Single(block => block.StartOffset == 10).Successors == "16" &&
                    controlFlow.BasicBlocks.Single(block => block.StartOffset == 14).Successors == "16" &&
                    controlFlow.BasicBlocks.Single(block => block.StartOffset == 16).Successors.Length == 0 &&
                    controlFlow.BasicBlocks.Single(block => block.StartOffset == 18).Terminator == "RETURN_VALUE" &&
                    controlFlow.BasicBlocks.All(block => block.IsReachable == true),
                "Python basic-block leaders, successor edges or exception-aware reachability were not constructed correctly.");

            string deadPythonFlowPath = Path.Combine(tempDirectory, "dead-python-flow.pyc");
            byte[] deadPythonFlowBytes = BuildPycControlFlowSample(includeUnreachableBlock: true);
            await File.WriteAllBytesAsync(deadPythonFlowPath, deadPythonFlowBytes);
            var deadPythonFlowResult = await analyzer.AnalyzeAsync(deadPythonFlowPath);
            PythonCodeInspection deadPythonFlow = deadPythonFlowResult.PythonCode ??
                throw new InvalidOperationException("The CPython unreachable-block fixture was not decoded.");
            Require(deadPythonFlow.BasicBlocks.Count == 2 &&
                    deadPythonFlow.BasicBlocks[0].IsReachable == true &&
                    deadPythonFlow.BasicBlocks[1].IsReachable == false &&
                    deadPythonFlow.Notes.Any(note =>
                        note.Contains("1 basic block(s) are unreachable", StringComparison.Ordinal)),
                "CPython bytecode after RETURN_VALUE was not marked unreachable.");
            Require(controlFlow.CallSites.Count == 1 &&
                    controlFlow.CallSites[0].Opcode == "CALL" &&
                    controlFlow.CallSites[0].TargetHint.Contains("print", StringComparison.Ordinal) &&
                    controlFlow.CallSites[0].Evidence.Contains("not a resolved call edge", StringComparison.Ordinal),
                "Python call-site name hints were not produced with an explicit uncertainty label.");
            Require(controlFlow.CodeObjects[0].PseudoCode is { } flowPythonPseudo &&
                    flowPythonPseudo.Contains("goto L14", StringComparison.Ordinal) &&
                    flowPythonPseudo.Contains("stack state at this control-flow boundary", StringComparison.Ordinal),
                "Python-like pseudocode did not show branch targets and explicitly mark unknown stack state at block boundaries.");

            string malformedExceptionPycPath = Path.Combine(tempDirectory, "malformed-python-exception-table.pyc");
            byte[] malformedExceptionPyc = BuildPycControlFlowSample(malformedExceptionTable: true);
            await File.WriteAllBytesAsync(malformedExceptionPycPath, malformedExceptionPyc);
            var malformedExceptionResult = await analyzer.AnalyzeAsync(malformedExceptionPycPath);
            Require(malformedExceptionResult.PythonBytecode is not null && malformedExceptionResult.PythonCode is null,
                "A CPython exception-table entry without its required start marker was accepted.");

            string flowHtml = new ReportExporter().CreateHtml(controlFlowResult);
            Require(flowHtml.Contains("<h2>Python control-flow blocks</h2>", StringComparison.Ordinal) &&
                    flowHtml.Contains("<h2>Python exception handlers (CPython 3.11)</h2>", StringComparison.Ordinal) &&
                    flowHtml.Contains("<h2>Python call-site hints</h2>", StringComparison.Ordinal) &&
                    flowHtml.Contains("POP_JUMP_FORWARD_IF_FALSE", StringComparison.Ordinal),
                "HTML report did not include Python control-flow blocks and call-site hints.");
            Require(flowHtml.Contains("<th>Reachable</th>", StringComparison.Ordinal) &&
                    flowHtml.Contains("Reachable", StringComparison.Ordinal),
                "HTML report did not include Python block reachability.");




            Console.WriteLine("PASS: Mach-O32/64 thin images, endianness, segments, sections and LC_MAIN entry point.");
            Console.WriteLine("PASS: Fat/universal Mach-O slices and Java CAFEBABE signature disambiguation.");
            Console.WriteLine("PASS: Java class version, constant pool, members, attributes and bounded bytecode decoding.");
            Console.WriteLine("PASS: JVM CFG reachability marks unreachable blocks and includes conservative exception edges.");
            Console.WriteLine("PASS: Truncated Java class files and invalid constant-pool references are rejected.");
            Console.WriteLine("PASS: PEP 552 Python .pyc magic, flags, timestamp/hash metadata and root marshal tag.");
            Console.WriteLine("PASS: Invalid and truncated Python bytecode headers are rejected without unmarshalling.");
            Console.WriteLine("PASS: CPython 3.11 semantic wordcode/CFG plus version-matched raw opcode-name views for CPython 3.12 and 3.13.");
            Console.WriteLine("PASS: CPython 3.11 basic blocks, branch successors, exception-aware reachability and low-confidence call-site hints.");
            Console.WriteLine("PASS: Bounded Python-like pseudocode for supported CPython 3.11 wordcode patterns.");
            Console.WriteLine("PASS: Malformed marshal payloads are rejected without losing valid PEP 552 header data.");
            string machOHtml = new ReportExporter().CreateHtml(machO64Result);
            Require(machOHtml.Contains("<h2>Mach-O symbols (LC_SYMTAB)</h2>", StringComparison.Ordinal) &&
                    machOHtml.Contains("_main", StringComparison.Ordinal),
                "HTML report did not include Mach-O nlist symbols.");

            Console.WriteLine("PASS: Mach-O malformed load-command bounds, nlist symbol parsing and HTML report export.");

            Console.WriteLine("PASS: ELF32/ELF64 headers, endianness, architecture, sections and segments.");
            Console.WriteLine("PASS: ELF extended numbering, full table bounds and bounded parsing limits.");
            Console.WriteLine("PASS: ELF PT_DYNAMIC dependencies and dynamic symbols with hash-bounded enumeration.");
            Console.WriteLine("PASS: ELF RELA relocation records, linked symbol resolution, signed addends and malformed-range rejection.");
            Console.WriteLine("PASS: Bounded embedded-string extraction through the Rust engine or managed fallback.");
            Console.WriteLine("PASS: ELF writable/executable memory and executable-stack review.");
            Console.WriteLine("PASS: Malformed ELF program-header offsets are rejected.");

            Console.WriteLine("PASS: PE32/PE32+ headers, sections, imports and exports.");
            Console.WriteLine("PASS: Static API indicators, decorated names and ordinal filtering.");
            Console.WriteLine("PASS: Invalid import RVAs and malformed PE offsets are rejected.");

            string sourcePath = Path.Combine(tempDirectory, "review-sample.py");
            await File.WriteAllTextAsync(sourcePath, """
                import subprocess
                import yaml
                password = "secret-value-123"
                latest_token = "prod-secret-value-456"
                subprocess.run(user_command, shell=True)
                result = yaml.load(payload)
                cursor.execute("SELECT * FROM accounts WHERE name = " + user_name)
                eval(user_input)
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
            Require(sourceResult.SourceFindings.Any(finding =>
                    finding.RuleId == "UMV-SRC-005" && finding.Evidence.Contains("latest_token", StringComparison.Ordinal)),
                "A real secret assigned to a variable containing the word 'test' was incorrectly ignored.");
            Require(sourceResult.SourceFindings.Any(finding => finding.RuleId == "UMV-SRC-002"),
                "Python dynamic eval/exec heuristic was not triggered.");
            Require(sourceResult.SourceFindings.Any(finding => finding.RuleId == "UMV-SRC-007"),
                "Dynamic SQL heuristic was not triggered.");

            string taintedCommandPath = Path.Combine(tempDirectory, "tainted-command-flow.py");
            await File.WriteAllTextAsync(taintedCommandPath, """
                def run_user_command():
                    raw = request.args.get("cmd")
                    alias = raw
                    command = alias
                    subprocess.run(command, shell=True)
                """);
            var taintedCommandResult = new SourceCodeAnalyzer().Analyze(taintedCommandPath);
            SourceFinding commandFlowFinding = taintedCommandResult.Findings.SingleOrDefault(
                finding => finding.RuleId == "UMV-SRC-009") ??
                throw new InvalidOperationException("Request-controlled data flowing through Python aliases into subprocess.run was not detected.");
            Require(commandFlowFinding.LineNumber == 5 &&
                    commandFlowFinding.Description.Contains("request.args", StringComparison.OrdinalIgnoreCase) &&
                    commandFlowFinding.Description.Contains("raw", StringComparison.Ordinal) &&
                    commandFlowFinding.Description.Contains("alias", StringComparison.Ordinal) &&
                    commandFlowFinding.Description.Contains("command", StringComparison.Ordinal) &&
                    commandFlowFinding.Confidence == "Medium",
                "Python command-injection flow evidence did not preserve the source-to-sink assignment path.");

            string taintedSqlPath = Path.Combine(tempDirectory, "tainted-sql-flow.py");
            await File.WriteAllTextAsync(taintedSqlPath, """
                def find_user():
                    supplied_name = request.form.get("name")
                    query_name = supplied_name
                    cursor.execute("SELECT * FROM users WHERE name = '" + query_name + "'")
                """);
            var taintedSqlResult = new SourceCodeAnalyzer().Analyze(taintedSqlPath);
            Require(taintedSqlResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-010" &&
                    finding.LineNumber == 4 &&
                    finding.Description.Contains("request.form", StringComparison.OrdinalIgnoreCase) &&
                    finding.Description.Contains("query_name", StringComparison.Ordinal)),
                "Request-controlled data flowing through aliases into a Python SQL execution call was not detected.");

            string taintedCSharpPath = Path.Combine(tempDirectory, "tainted-command-flow.cs");
            await File.WriteAllTextAsync(taintedCSharpPath, """
                public sealed class Handler
                {
                    public void Run()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        if (command.Length > 0)
                        {
                            System.Diagnostics.Process.Start(command);
                        }
                    }
                }
                """);
            string csharpCompilerSource = await File.ReadAllTextAsync(taintedCSharpPath);
            SyntaxTree csharpCompilerTree = CSharpSyntaxTree.ParseText(csharpCompilerSource, path: taintedCSharpPath);
            string? trustedPlatformAssemblies = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string;
            Require(!string.IsNullOrWhiteSpace(trustedPlatformAssemblies),
                "The self-test runtime did not expose its trusted platform assembly list.");
            MetadataReference[] csharpPlatformReferences = trustedPlatformAssemblies!
                .Split(Path.PathSeparator)
                .Where(File.Exists)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(512)
                .Select(assemblyPath => MetadataReference.CreateFromFile(assemblyPath))
                .ToArray();
            CSharpCompilation csharpCompilerCompilation = CSharpCompilation.Create(
                "Umveil.ProcessSinkBindingTest",
                [csharpCompilerTree],
                csharpPlatformReferences,
                new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
            SemanticModel csharpCompilerModel = csharpCompilerCompilation.GetSemanticModel(csharpCompilerTree);
            InvocationExpressionSyntax bclProcessStart = csharpCompilerTree.GetRoot()
                .DescendantNodes()
                .OfType<InvocationExpressionSyntax>()
                .Single(invocation => invocation.Expression.ToString().EndsWith("Process.Start", StringComparison.Ordinal));
            SymbolInfo bclProcessStartInfo = csharpCompilerModel.GetSymbolInfo(bclProcessStart);
            IMethodSymbol? bclProcessStartSymbol = bclProcessStartInfo.Symbol as IMethodSymbol;
            IInvocationOperation? bclProcessStartOperation =
                csharpCompilerModel.GetOperation(bclProcessStart) as IInvocationOperation;
            string processBindingEvidence =
                $"symbol={bclProcessStartSymbol?.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat) ?? "<null>"}; " +
                $"containingType={bclProcessStartSymbol?.ContainingType.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat) ?? "<null>"}; " +
                $"assembly={bclProcessStartSymbol?.ContainingAssembly.Identity.Name ?? "<null>"}; " +
                $"parameter0={bclProcessStartSymbol?.Parameters.FirstOrDefault()?.Type.ToDisplayString() ?? "<null>"}; " +
                $"argumentBindings={string.Join(", ", bclProcessStartOperation?.Arguments.Select(argument => $"ordinal={argument.Parameter?.Ordinal}, kind={argument.ArgumentKind}, syntax={argument.Syntax}") ?? [])}; " +
                $"errors={string.Join(" | ", csharpCompilerCompilation.GetDiagnostics().Where(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error).Select(diagnostic => diagnostic.ToString()).Take(8))}";
            Require(bclProcessStartSymbol is not null &&
                    bclProcessStartSymbol.Name == "Start" &&
                    bclProcessStartSymbol.ContainingType.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat) ==
                        "global::System.Diagnostics.Process" &&
                    bclProcessStartSymbol.Parameters.FirstOrDefault()?.Type.SpecialType == SpecialType.System_String &&
                    bclProcessStartOperation?.Arguments.Any(argument =>
                        argument.Parameter?.Ordinal == 0 &&
                        argument.ArgumentKind != ArgumentKind.DefaultValue &&
                        argument.Syntax is ArgumentSyntax) == true,
                "Roslyn did not bind the expected framework Process.Start(string fileName) overload: " +
                processBindingEvidence);
            Console.WriteLine("PASS: Roslyn binds Process.Start to the framework type and its string fileName argument.");

            string pythonAstFlowPath = Path.Combine(tempDirectory, "python-ast-flow.py");
            await File.WriteAllTextAsync(pythonAstFlowPath, """
                import subprocess

                def launch(command):
                    subprocess.run(
                        command,
                        shell=True,
                    )

                def handle():
                    raw = request.args.get("cmd")
                    alias = raw
                    if alias:
                        command = alias.strip()
                    else:
                        command = "fixed-command"
                    launch(command)
                """);
            var pythonAstFlowResult = new SourceCodeAnalyzer().Analyze(pythonAstFlowPath);
            Require(pythonAstFlowResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("request.args.get", StringComparison.Ordinal) &&
                    finding.Description.Contains("launch(command)", StringComparison.Ordinal)),
                "Python AST data-flow did not propagate request input through a branch, a string transformation and a local function argument.");
            Require(pythonAstFlowResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-001"),
                "Python AST process-call detection did not report subprocess.run.");
            Console.WriteLine("PASS: Python AST tracks request data through branch joins, local aliases, helper arguments and subprocess.run.");

            string pythonAstFStringPath = Path.Combine(tempDirectory, "python-ast-fstring.py");
            await File.WriteAllTextAsync(pythonAstFStringPath, """
                import subprocess

                def handle():
                    command = f"echo {request.args.get('cmd')}"
                    subprocess.run(command, shell=True)
                """);
            var pythonAstFStringResult = new SourceCodeAnalyzer().Analyze(pythonAstFStringPath);
            Require(pythonAstFStringResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("request.args.get", StringComparison.Ordinal)),
                "Python AST did not inspect interpolated expressions inside an f-string.");
            Console.WriteLine("PASS: Python AST preserves taint inside f-string expressions.");

            string pythonAstDictionaryPath = Path.Combine(tempDirectory, "python-ast-dictionary.py");
            await File.WriteAllTextAsync(pythonAstDictionaryPath, """
                import subprocess

                def handle():
                    options = {"command": request.args.get("cmd")}
                    subprocess.run(options["command"], shell=True)
                """);
            var pythonAstDictionaryResult = new SourceCodeAnalyzer().Analyze(pythonAstDictionaryPath);
            Require(pythonAstDictionaryResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("request.args.get", StringComparison.Ordinal)),
                "Python AST did not preserve taint stored in a dictionary and read through a subscript.");
            Console.WriteLine("PASS: Python AST carries taint through dictionary values and subscript reads.");


            string pythonAstSqlPath = Path.Combine(tempDirectory, "python-ast-sql.py");
            await File.WriteAllTextAsync(pythonAstSqlPath, """
                def lookup():
                    query_value = request.args.get("name")
                    query = "SELECT * FROM users WHERE name = '" + query_value
                    cursor.execute(query)
                """);
            var pythonAstSqlResult = new SourceCodeAnalyzer().Analyze(pythonAstSqlPath);
            Require(pythonAstSqlResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-010" &&
                    finding.Description.Contains("request.args.get", StringComparison.Ordinal)),
                "Python AST did not detect tainted SQL text passed to cursor.execute.");
            Console.WriteLine("PASS: Python AST tracks request data into a SQL execution call.");

            string pythonAstCommentPath = Path.Combine(tempDirectory, "python-ast-comment-string.py");
            await File.WriteAllTextAsync(pythonAstCommentPath, """
                def harmless():
                    example = "subprocess.run(request.args.get('cmd'), shell=True)"
                    # subprocess.run(request.args.get("cmd"), shell=True)
                    message = "eval(user_input)"
                """);
            var pythonAstCommentResult = new SourceCodeAnalyzer().Analyze(pythonAstCommentPath);
            Require(!pythonAstCommentResult.Findings.Any(finding =>
                    finding.RuleId is "UMV-SRC-001" or "UMV-SRC-002" or "UMV-SRC-009"),
                "Python AST reported command or evaluation findings from comments or string literals.");
            Console.WriteLine("PASS: Python AST ignores command and eval examples inside comments and string literals.");

            string pythonAstEvalPath = Path.Combine(tempDirectory, "python-ast-eval.py");
            await File.WriteAllTextAsync(pythonAstEvalPath, """
                def handle():
                    expression = request.args.get("expression")
                    eval(expression)
                """);
            var pythonAstEvalResult = new SourceCodeAnalyzer().Analyze(pythonAstEvalPath);
            Require(pythonAstEvalResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-002" &&
                    finding.Description.Contains("eval", StringComparison.Ordinal)) &&
                    pythonAstEvalResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("request.args.get", StringComparison.Ordinal)),
                "Python AST did not report dynamic evaluation or the tainted input reaching eval.");
            Console.WriteLine("PASS: Python AST reports dynamic evaluation and tainted data reaching eval.");

            string pythonAstOverwritePath = Path.Combine(tempDirectory, "python-ast-overwrite.py");
            await File.WriteAllTextAsync(pythonAstOverwritePath, """
                import subprocess

                def handle():
                    command = request.args.get("cmd")
                    command = "fixed-tool"
                    subprocess.run(command, shell=True)
                """);
            var pythonAstOverwriteResult = new SourceCodeAnalyzer().Analyze(pythonAstOverwritePath);
            Require(!pythonAstOverwriteResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009"),
                "Python AST retained taint after a local variable was overwritten with a constant.");
            Console.WriteLine("PASS: Python AST kills stale taint when a variable is overwritten.");

            string pythonAstNamedCallPath = Path.Combine(tempDirectory, "python-ast-named-call.py");
            await File.WriteAllTextAsync(pythonAstNamedCallPath, """
                import subprocess

                def launch(command):
                    subprocess.run(command, shell=True)

                def handle():
                    command = request.args.get("cmd")
                    launch(command=command)
                """);
            var pythonAstNamedCallResult = new SourceCodeAnalyzer().Analyze(pythonAstNamedCallPath);
            Require(pythonAstNamedCallResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("request.args.get", StringComparison.Ordinal) &&
                    finding.Description.Contains("launch(command=command)", StringComparison.Ordinal)),
                "Python AST did not bind a tainted named argument to a local function parameter.");
            Console.WriteLine("PASS: Python AST binds named arguments across direct local-function calls.");

            string pythonAstImportAliasesPath = Path.Combine(tempDirectory, "python-ast-import-aliases.py");
            await File.WriteAllTextAsync(pythonAstImportAliasesPath, """
                from flask import request as incoming
                from subprocess import run as run_process
                import subprocess as process_tools

                def handle():
                    command = incoming.args.get("cmd")
                    run_process(command, shell=True)
                    process_tools.run(command, shell=True)
                """);
            var pythonAstImportAliasesResult = new SourceCodeAnalyzer().Analyze(pythonAstImportAliasesPath);
            Require(pythonAstImportAliasesResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("incoming.args.get", StringComparison.Ordinal) &&
                    (finding.Description.Contains("run_process(command", StringComparison.Ordinal) ||
                     finding.Description.Contains("process_tools.run(command", StringComparison.Ordinal))),
                "Python AST did not resolve aliased Flask request and subprocess imports.");
            Console.WriteLine("PASS: Python AST resolves top-level import aliases for source and process APIs.");



            var taintedCSharpResult = new SourceCodeAnalyzer().Analyze(taintedCSharpPath);
            Require(taintedCSharpResult.ControlFlowGraphs is { Count: > 0 } &&
                    taintedCSharpResult.ControlFlowGraphs.Any(graph =>
                        graph.BlockCount >= 3 &&
                        graph.Blocks.Any(block => block.ConditionalSuccessor is not null)),
                "C# syntax analysis did not produce a Roslyn control-flow graph with conditional edges.");
            Require(taintedCSharpResult.Note?.Contains("project-wide cross-file resolution", StringComparison.Ordinal) == true &&
                    taintedCSharpResult.Note.Contains("named arguments", StringComparison.Ordinal) &&
                    taintedCSharpResult.Note.Contains("virtual/abstract/override dispatch", StringComparison.Ordinal),
                "C# analysis did not disclose its semantic interprocedural resolution limits.");
            Require(taintedCSharpResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.LineNumber == 8 &&
                    finding.Description.Contains("Request.Query", StringComparison.OrdinalIgnoreCase)),
                "C# request-to-Process.Start data-flow was not detected. Findings=[" +
                string.Join(" || ", taintedCSharpResult.Findings.Select(finding =>
                    $"{finding.RuleId}@{finding.LineNumber} {finding.Title}: {finding.Description}")) +
                "]. Note=" + taintedCSharpResult.Note);

            string fakeProcessPath = Path.Combine(tempDirectory, "fake-process-type.cs");
            await File.WriteAllTextAsync(fakeProcessPath, """
                namespace FakeProcessNamespace;

                public static class Process
                {
                    public static void Start(string fileName) { }
                }

                public sealed class Handler
                {
                    public void Run()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        Process.Start(command);
                    }
                }
                """);
            var fakeProcessResult = new SourceCodeAnalyzer().Analyze(fakeProcessPath);
            Require(!fakeProcessResult.Findings.Any(finding =>
                    finding.RuleId is "UMV-SRC-001" or "UMV-SRC-009"),
                "A user-defined Process.Start method was incorrectly classified as the .NET process-execution API.");
            Console.WriteLine("PASS: C# sink recognition rejects a user-defined Process.Start method with the same name.");

            string shadowedSystemProcessPath = Path.Combine(tempDirectory, "shadowed-system-diagnostics-process.cs");
            await File.WriteAllTextAsync(shadowedSystemProcessPath, """
                namespace System.Diagnostics
                {
                    public static class Process
                    {
                        public static void Start(string fileName) { }
                    }
                }

                public sealed class Handler
                {
                    public void Run()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        System.Diagnostics.Process.Start(command);
                    }
                }
                """);
            var shadowedSystemProcessResult = new SourceCodeAnalyzer().Analyze(shadowedSystemProcessPath);
            Require(!shadowedSystemProcessResult.Findings.Any(finding =>
                    finding.RuleId is "UMV-SRC-001" or "UMV-SRC-009"),
                "A source-defined System.Diagnostics.Process type was incorrectly classified as the .NET framework API.");
            Console.WriteLine("PASS: C# sink recognition rejects a source-defined type that shadows the full framework type name.");

            string argumentsOnlyPath = Path.Combine(tempDirectory, "process-arguments-only-flow.cs");
            await File.WriteAllTextAsync(argumentsOnlyPath, """
                public sealed class ArgumentsOnlyHandler
                {
                    public void Run()
                    {
                        string arguments = HttpContext.Request.Query["args"];
                        System.Diagnostics.Process.Start("fixed-tool", arguments);
                    }
                }
                """);
            var argumentsOnlyResult = new SourceCodeAnalyzer().Analyze(argumentsOnlyPath);
            Require(!argumentsOnlyResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "Tainted Process.Start arguments were incorrectly treated as tainted fileName.");
            Console.WriteLine("PASS: C# Process.Start analysis distinguishes fileName from the separate arguments parameter.");

            string namedFileNamePath = Path.Combine(tempDirectory, "process-named-file-name-flow.cs");
            await File.WriteAllTextAsync(namedFileNamePath, """
                public sealed class NamedFileNameHandler
                {
                    public void Run()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        System.Diagnostics.Process.Start(fileName: command);
                    }
                }
                """);
            var namedFileNameResult = new SourceCodeAnalyzer().Analyze(namedFileNamePath);
            Require(namedFileNameResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("fileName", StringComparison.Ordinal)),
                "A tainted named fileName argument was not bound to the Process.Start sink.");
            Console.WriteLine("PASS: C# Process.Start analysis recognizes a named fileName argument.");

            string processStartInfoFlowPath = Path.Combine(tempDirectory, "process-start-info-file-name-flow.cs");
            await File.WriteAllTextAsync(processStartInfoFlowPath, """
                public sealed class ProcessStartInfoFlowHandler
                {
                    public void TaintedFileName()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        var startInfo = new System.Diagnostics.ProcessStartInfo();
                        startInfo.FileName = command;
                        System.Diagnostics.Process.Start(startInfo);
                    }

                    public void SafeConstantFileName()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        var startInfo = new System.Diagnostics.ProcessStartInfo();
                        startInfo.FileName = command;
                        startInfo.FileName = "trusted-tool.exe";
                        System.Diagnostics.Process.Start(startInfo);
                    }

                    public void DifferentInstancesDoNotShareState()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        var untrustedInfo = new System.Diagnostics.ProcessStartInfo();
                        untrustedInfo.FileName = command;
                        var trustedInfo = new System.Diagnostics.ProcessStartInfo();
                        trustedInfo.FileName = "trusted-tool.exe";
                        System.Diagnostics.Process.Start(trustedInfo);
                    }

                    public void ArgumentsAreNotTheExecutablePath()
                    {
                        string arguments = HttpContext.Request.Query["args"];
                        var startInfo = new System.Diagnostics.ProcessStartInfo();
                        startInfo.FileName = "trusted-tool.exe";
                        startInfo.Arguments = arguments;
                        System.Diagnostics.Process.Start(startInfo);
                    }

                    public void ReassignedInstanceDropsOldState()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        var startInfo = new System.Diagnostics.ProcessStartInfo();
                        startInfo.FileName = command;
                        startInfo = new System.Diagnostics.ProcessStartInfo();
                        System.Diagnostics.Process.Start(startInfo);
                    }

                    public void UnknownMutationInvalidatesState()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        var startInfo = new System.Diagnostics.ProcessStartInfo();
                        startInfo.FileName = command;
                        Mutate(startInfo);
                        System.Diagnostics.Process.Start(startInfo);
                    }

                    private static void Mutate(System.Diagnostics.ProcessStartInfo value) { }
                }
                """);
            var processStartInfoFlowResult = new SourceCodeAnalyzer().Analyze(processStartInfoFlowPath);
            SourceFinding[] processStartInfoFindings = processStartInfoFlowResult.Findings
                .Where(finding => finding.RuleId == "UMV-SRC-009")
                .ToArray();
            Require(processStartInfoFindings.Length == 1 &&
                    processStartInfoFindings[0].Description.Contains("startInfo.FileName", StringComparison.Ordinal) &&
                    processStartInfoFindings[0].Description.Contains("ProcessStartInfo overload", StringComparison.Ordinal),
                "C# ProcessStartInfo.FileName flow was not detected or a safe overwrite, unrelated instance, arguments-only taint, reassignment, or unknown mutation produced a false positive.");
            Console.WriteLine("PASS: C# ProcessStartInfo.FileName flow detects a direct local and rejects safe/unrelated/reassigned/unknown-mutated state.");


            var csharpAnalysisResult = await analyzer.AnalyzeAsync(taintedCSharpPath);
            Require(csharpAnalysisResult.CSharpControlFlowGraphs is { Count: > 0 } &&
                    new ReportExporter().CreateHtml(csharpAnalysisResult)
                        .Contains("C# control-flow graphs (Roslyn)", StringComparison.Ordinal),
                "C# CFG evidence was not retained in the analysis result and HTML report.");

            string interproceduralCSharpPath = Path.Combine(tempDirectory, "interprocedural-command-flow.cs");
            await File.WriteAllTextAsync(interproceduralCSharpPath, """
                public sealed class InterproceduralHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        Execute(command);
                    }

                    private static void Execute(string suppliedCommand)
                    {
                        Launch(suppliedCommand);
                    }

                    private static void Launch(string argument)
                    {
                        System.Diagnostics.Process.Start(argument);
                    }
                }
                """);
            var interproceduralCSharpResult = new SourceCodeAnalyzer().Analyze(interproceduralCSharpPath);
            SourceFinding interproceduralFinding = interproceduralCSharpResult.Findings.SingleOrDefault(finding =>
                finding.RuleId == "UMV-SRC-009" && finding.LineNumber == 16) ??
                throw new InvalidOperationException("C# request taint was not propagated through two local method calls to Process.Start.");
            Require(interproceduralFinding.Description.Contains("HttpContext.Request.Query", StringComparison.Ordinal) &&
                    interproceduralFinding.Description.Contains("Execute(suppliedCommand)", StringComparison.Ordinal) &&
                    interproceduralFinding.Description.Contains("Launch(argument)", StringComparison.Ordinal) &&
                    interproceduralFinding.Description.Contains("interprocedural AST flow trace", StringComparison.Ordinal),
                "C# interprocedural evidence did not preserve the source, parameter and call-chain path.");
            Require(interproceduralFinding.Confidence == "Medium",
                "Roslyn-resolved local calls were not marked Medium confidence.");

            string returnValueFlowPath = Path.Combine(tempDirectory, "interprocedural-return-value-flow.cs");
            await File.WriteAllTextAsync(returnValueFlowPath, """
                public sealed class ReturningHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        System.Diagnostics.Process.Start(Return(command));
                    }

                    private static string Return(string value)
                    {
                        return value.Trim();
                    }
                }
                """);
            var returnValueFlowResult = new SourceCodeAnalyzer().Analyze(returnValueFlowPath);
            SourceFinding returnValueFinding = returnValueFlowResult.Findings.SingleOrDefault(finding =>
                finding.RuleId == "UMV-SRC-009" && finding.LineNumber == 6) ??
                throw new InvalidOperationException("C# taint was not propagated through a returned value into Process.Start.");
            Require(returnValueFinding.Description.Contains("Return(value)", StringComparison.Ordinal) &&
                    returnValueFinding.Description.Contains("Return returned", StringComparison.Ordinal),
                "C# return-value evidence did not preserve the helper argument and returned-value path.");

            string nestedReturnFlowPath = Path.Combine(tempDirectory, "interprocedural-nested-return-flow.cs");
            await File.WriteAllTextAsync(nestedReturnFlowPath, """
                public sealed class NestedReturnHandler
                {
                    public void Handle()
                    {
                        System.Diagnostics.Process.Start(GetCommand());
                    }

                    private static string GetCommand() => ReadInput();
                    private static string ReadInput() => Console.ReadLine();
                }
                """);
            var nestedReturnFlowResult = new SourceCodeAnalyzer().Analyze(nestedReturnFlowPath);
            SourceFinding nestedReturnFinding = nestedReturnFlowResult.Findings.SingleOrDefault(finding =>
                finding.RuleId == "UMV-SRC-009" && finding.LineNumber == 5) ??
                throw new InvalidOperationException("C# input returned through bounded no-argument helpers was not detected.");
            Require(nestedReturnFinding.Description.Contains("Console.ReadLine", StringComparison.Ordinal) &&
                    nestedReturnFinding.Description.Contains("ReadInput returned", StringComparison.Ordinal) &&
                    nestedReturnFinding.Description.Contains("GetCommand returned", StringComparison.Ordinal),
                "C# nested return-value evidence did not preserve both helper boundaries and the input source.");

            string safeReturnFlowPath = Path.Combine(tempDirectory, "interprocedural-safe-return-flow.cs");
            await File.WriteAllTextAsync(safeReturnFlowPath, """
                public sealed class SafeReturnHandler
                {
                    public void Handle()
                    {
                        System.Diagnostics.Process.Start(FixedCommand());
                    }

                    private static string FixedCommand() => "fixed.exe";
                }
                """);
            var safeReturnFlowResult = new SourceCodeAnalyzer().Analyze(safeReturnFlowPath);
            Require(!safeReturnFlowResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "A constant returned by a local helper was incorrectly treated as untrusted input.");

            string interproceduralSwitchPath = Path.Combine(tempDirectory, "interprocedural-switch-flow.cs");
            await File.WriteAllTextAsync(interproceduralSwitchPath, """
                public sealed class SwitchFlowHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        Execute(command);
                    }

                    private static void Execute(string suppliedCommand)
                    {
                        switch (suppliedCommand.Length)
                        {
                            case 0:
                                System.Diagnostics.Process.Start(suppliedCommand);
                                break;
                            default:
                                System.Diagnostics.Process.Start(suppliedCommand);
                                break;
                        }
                    }
                }
                """);
            var interproceduralSwitchResult = new SourceCodeAnalyzer().Analyze(interproceduralSwitchPath);
            SourceFinding[] interproceduralSwitchFindings = interproceduralSwitchResult.Findings
                .Where(finding => finding.RuleId == "UMV-SRC-009")
                .ToArray();
            Require(interproceduralSwitchFindings.Length == 2 &&
                    interproceduralSwitchFindings.All(finding =>
                        finding.Description.Contains("interprocedural AST flow trace", StringComparison.Ordinal)),
                "C# taint did not reach sinks in separate switch branches inside a called helper method. " +
                $"Observed findings: {string.Join(" | ", interproceduralSwitchResult.Findings.Select(finding =>
                    $"{finding.RuleId}@{finding.LineNumber}: {finding.Description}"))}");

            string wrappedControlFlowPath = Path.Combine(tempDirectory, "wrapped-control-flow.cs");
            await File.WriteAllTextAsync(wrappedControlFlowPath, """
                public sealed class WrappedControlFlowHandler
                {
                    private readonly object gate = new object();

                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        Execute(command);
                    }

                    private void Execute(string suppliedCommand)
                    {
                        lock (gate)
                        {
                            checked
                            {
                                System.Diagnostics.Process.Start(suppliedCommand);
                            }
                        }
                    }
                }
                """);
            var wrappedControlFlowResult = new SourceCodeAnalyzer().Analyze(wrappedControlFlowPath);
            Require(wrappedControlFlowResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("interprocedural AST flow trace", StringComparison.Ordinal)),
                "C# interprocedural taint was lost inside lock/checked statement wrappers.");

            string ambiguousOverloadPath = Path.Combine(tempDirectory, "ambiguous-overload-flow.cs");
            await File.WriteAllTextAsync(ambiguousOverloadPath, """
                public sealed class AmbiguousHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        Launch(command);
                    }

                    private static void Launch(string argument)
                    {
                        System.Diagnostics.Process.Start(argument);
                    }

                    private static void Launch(object argument)
                    {
                        System.Diagnostics.Process.Start(argument.ToString());
                    }
                }
                """);
            var ambiguousOverloadResult = new SourceCodeAnalyzer().Analyze(ambiguousOverloadPath);
            Require(ambiguousOverloadResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("Launch(argument)", StringComparison.Ordinal)),
                "Roslyn semantic binding did not select the string overload for a tainted string argument.");

            string namedArgumentFlowPath = Path.Combine(tempDirectory, "named-argument-flow.cs");
            await File.WriteAllTextAsync(namedArgumentFlowPath, """
                public sealed class NamedArgumentHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        Execute(suppliedCommand: command);
                    }

                    private static void Execute(string suppliedCommand)
                    {
                        System.Diagnostics.Process.Start(suppliedCommand);
                    }
                }
                """);
            var namedArgumentFlowResult = new SourceCodeAnalyzer().Analyze(namedArgumentFlowPath);
            Require(namedArgumentFlowResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("Execute(suppliedCommand)", StringComparison.Ordinal)),
                "Roslyn semantic binding did not propagate taint through a named argument.");

            string unrelatedReceiverFlowPath = Path.Combine(tempDirectory, "unrelated-receiver-flow.cs");
            await File.WriteAllTextAsync(unrelatedReceiverFlowPath, """
                public sealed class ReceiverFlowHandler
                {
                    public void Handle(dynamic remote)
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        remote.Execute(command);
                    }
                }

                public sealed class UnrelatedFlowHelper
                {
                    private static void Execute(string supplied)
                    {
                        System.Diagnostics.Process.Start(supplied);
                    }
                }
                """);
            var unrelatedReceiverFlowResult = new SourceCodeAnalyzer().Analyze(unrelatedReceiverFlowPath);
            Require(!unrelatedReceiverFlowResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "A dynamic call through an unrelated receiver was incorrectly linked to a same-name method in another class.");

            string staticImportFlowPath = Path.Combine(tempDirectory, "static-import-cross-type-flow.cs");
            await File.WriteAllTextAsync(staticImportFlowPath, """
                using static UnrelatedStaticFlowHelper;

                public sealed class StaticImportFlowHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        Execute(command);
                    }
                }

                public static class UnrelatedStaticFlowHelper
                {
                    public static void Execute(string supplied)
                    {
                        System.Diagnostics.Process.Start(supplied);
                    }
                }
                """);
            var staticImportFlowResult = new SourceCodeAnalyzer().Analyze(staticImportFlowPath);
            Require(staticImportFlowResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("Execute(supplied)", StringComparison.Ordinal)),
                "Roslyn semantic binding did not resolve a using-static call to its declared helper.");

            string typedReceiverFlowPath = Path.Combine(tempDirectory, "typed-receiver-cross-type-flow.cs");
            await File.WriteAllTextAsync(typedReceiverFlowPath, """
                public sealed class TypedReceiverFlowHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        var executor = new LocalCommandExecutor();
                        executor.Execute(command);
                    }
                }

                public sealed class LocalCommandExecutor
                {
                    public void Execute(string supplied)
                    {
                        System.Diagnostics.Process.Start(supplied);
                    }
                }
                """);
            var typedReceiverFlowResult = new SourceCodeAnalyzer().Analyze(typedReceiverFlowPath);
            Require(typedReceiverFlowResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("executor.Execute(supplied)", StringComparison.Ordinal)),
                "Roslyn semantic binding did not follow a typed receiver into another class in the same source file.");

            string virtualDispatchFlowPath = Path.Combine(tempDirectory, "virtual-dispatch-flow.cs");
            await File.WriteAllTextAsync(virtualDispatchFlowPath, """
                public class VirtualCommandExecutor
                {
                    public virtual void Execute(string supplied)
                    {
                        System.Diagnostics.Process.Start(supplied);
                    }
                }

                public sealed class VirtualDispatchHandler
                {
                    public void Handle(VirtualCommandExecutor executor)
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        executor.Execute(command);
                    }
                }
                """);
            var virtualDispatchFlowResult = new SourceCodeAnalyzer().Analyze(virtualDispatchFlowPath);
            Require(!virtualDispatchFlowResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "Semantic source flow assumed a concrete target for a virtual call.");
            Console.WriteLine("PASS: Semantic C# flow follows typed cross-type receivers and conservatively skips virtual dispatch.");

            var projectCallGraph = CSharpProjectCallGraphAnalyzer.Analyze(
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["Caller.cs"] = """
                        using ProjectGraphDemo;

                        namespace ProjectGraphDemo;

                        public sealed class ProjectGraphCaller
                        {
                            public void Handle(string input)
                            {
                                ProjectGraphHelper.Run(value: input);
                            }

                            public void HandleDynamic(dynamic executor, string input)
                            {
                                executor.Run(input);
                            }

                            public void HandleVirtual(ProjectGraphBase baseExecutor, string input)
                            {
                                baseExecutor.Run(input);
                            }

                            public void HandleExternal(string input)
                            {
                                System.Console.WriteLine(input);
                            }

                            public void HandleAmbiguous()
                            {
                                ProjectGraphHelper.Run(value: null);
                            }
                        }
                        """,
                    ["Helpers.cs"] = """
                        namespace ProjectGraphDemo;

                        public static class ProjectGraphHelper
                        {
                            public static void Run(string value) { }
                            public static void Run(System.Uri value) { }
                        }

                        public class ProjectGraphBase
                        {
                            public virtual void Run(string value) { }
                        }
                        """
                });

            CSharpProjectCallEdge projectResolvedCall = projectCallGraph.Edges.Single(edge =>
                edge.CallerFile == "Caller.cs" &&
                edge.Call.Contains("ProjectGraphHelper.Run(value: input)", StringComparison.Ordinal));
            Require(projectCallGraph.AnalyzedFiles.Count == 2 &&
                    projectResolvedCall.Resolution == CSharpProjectCallResolution.Resolved &&
                    projectResolvedCall.TargetFile == "Helpers.cs" &&
                    projectResolvedCall.TargetMethod?.Contains("Run(string)", StringComparison.Ordinal) == true,
                $"The explicit multi-file C# compilation did not resolve the named-argument overload to its exact declaration in another file. Files=[{string.Join(", ", projectCallGraph.AnalyzedFiles)}]; Edges=[{string.Join(" || ", projectCallGraph.Edges.Select(edge => $"{edge.CallerFile}:{edge.LineNumber} {edge.Call} => {edge.Resolution} target={edge.TargetFile ?? "<none>"} symbol={edge.TargetMethod ?? "<none>"} ({edge.Detail})"))}]; Notes=[{string.Join(" | ", projectCallGraph.Notes)}]");

            Require(projectCallGraph.Edges.Any(edge =>
                        edge.Call.Contains("executor.Run(input)", StringComparison.Ordinal) &&
                        edge.Resolution == CSharpProjectCallResolution.Dynamic) &&
                    !projectCallGraph.Edges.Any(edge =>
                        edge.Call.Contains("executor.Run(input)", StringComparison.Ordinal) &&
                        edge.Resolution == CSharpProjectCallResolution.VirtualDispatch),
                "A dynamic invocation was not preserved as a dynamic, unresolved call reference.");

            Require(projectCallGraph.Edges.Any(edge =>
                        edge.CallerFile == "Caller.cs" &&
                        edge.Resolution == CSharpProjectCallResolution.VirtualDispatch &&
                        edge.Call.Contains("baseExecutor.Run(input)", StringComparison.Ordinal)) &&
                    projectCallGraph.Edges.Any(edge =>
                        edge.Resolution == CSharpProjectCallResolution.External &&
                        edge.Call.Contains("System.Console.WriteLine", StringComparison.Ordinal)) &&
                    projectCallGraph.Edges.Any(edge =>
                        edge.Resolution == CSharpProjectCallResolution.Ambiguous &&
                        edge.Call.Contains("ProjectGraphHelper.Run(value: null)", StringComparison.Ordinal)),
                "The project call graph did not preserve virtual, external and ambiguous call references separately.");


            var crossFileFlow = CSharpProjectSourceAnalyzer.Analyze(
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["Handler.cs"] = """
                        namespace CrossFileFlow;

                        public sealed class CrossFileHandler
                        {
                            public void Handle()
                            {
                                string command = HttpContext.Request.Query["cmd"];
                                CrossFileHelper.Execute(supplied: command);
                            }
                        }
                        """,
                    ["CrossFileHelper.cs"] = """
                        namespace CrossFileFlow;

                        public static class CrossFileHelper
                        {
                            public static void Execute(string supplied)
                            {
                                Launch(Normalize(supplied));
                            }

                            private static string Normalize(string value) => value.Trim();

                            private static void Launch(string argument)
                            {
                                System.Diagnostics.Process.Start(argument);
                            }
                        }
                        """
                });
            SourceFinding crossFileFinding = crossFileFlow.Findings.SingleOrDefault(finding =>
                finding.RuleId == "UMV-SRC-009" &&
                finding.SourceFile == "CrossFileHelper.cs" &&
                finding.LineNumber == 14) ??
                throw new InvalidOperationException(
                    $"Cross-file C# taint did not reach the sink or did not retain sink-file coordinates. Findings=[{string.Join(" || ", crossFileFlow.Findings.Select(finding => $"{finding.SourceFile}:{finding.LineNumber} {finding.RuleId} {finding.Description}"))}]; Edges=[{string.Join(" || ", crossFileFlow.CallEdges.Select(edge => $"{edge.CallerFile}:{edge.LineNumber} {edge.Call} => {edge.Resolution} {edge.TargetFile} ({edge.Detail})"))}]; Notes=[{string.Join(" | ", crossFileFlow.Notes)}]");
            Require(crossFileFlow.AnalyzedFiles.Count == 2 &&
                    crossFileFlow.CallEdges.Any(edge =>
                        edge.CallerFile == "Handler.cs" &&
                        edge.TargetFile == "CrossFileHelper.cs" &&
                        edge.Resolution == CSharpProjectCallResolution.Resolved) &&
                    crossFileFinding.Description.Contains("Handler.cs", StringComparison.Ordinal) &&
                    crossFileFinding.Description.Contains("Normalize(value)", StringComparison.Ordinal) &&
                    crossFileFinding.Confidence == "Medium",
                "Cross-file taint propagation did not retain source, named-argument, return-value and sink evidence.");
            Console.WriteLine("PASS: C# project analysis propagates taint across files, named parameters and returned values with correct sink-file coordinates.");

            var partialFieldFlow = CSharpProjectSourceAnalyzer.Analyze(
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["FieldHandler.cs"] = """
                        namespace CrossFileFieldFlow;

                        public partial class FieldHandler
                        {
                            private string _command = string.Empty;

                            public void Handle()
                            {
                                this._command = HttpContext.Request.Query["cmd"];
                                this.Launch();
                            }
                        }
                        """,
                    ["FieldLaunch.cs"] = """
                        namespace CrossFileFieldFlow;

                        public partial class FieldHandler
                        {
                            private void Launch()
                            {
                                System.Diagnostics.Process.Start(this._command);
                            }
                        }
                        """
                });
            Require(partialFieldFlow.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.SourceFile == "FieldLaunch.cs" &&
                    finding.LineNumber == 7 &&
                    finding.Description.Contains("FieldHandler.cs", StringComparison.Ordinal)),
                "Taint stored in a this-qualified field was not transferred through a same-instance partial-class call.");
            Console.WriteLine("PASS: C# project flow tracks this-qualified field state across partial-class files.");

            var partialAliasFlow = CSharpProjectSourceAnalyzer.Analyze(
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["AliasHandler.cs"] = """
                        namespace CrossFileAliasFlow;

                        public partial class AliasHandler
                        {
                            private string Command { get; set; } = string.Empty;

                            public void Handle()
                            {
                                string command = HttpContext.Request.Query["cmd"];
                                this.Command = command;
                                var self = this;
                                var alias = (self);
                                alias.Launch();
                            }
                        }
                        """,
                    ["AliasLaunch.cs"] = """
                        namespace CrossFileAliasFlow;

                        public partial class AliasHandler
                        {
                            private void Launch()
                            {
                                System.Diagnostics.Process.Start(this.Command);
                            }
                        }
                        """
                });
            Require(partialAliasFlow.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.SourceFile == "AliasLaunch.cs" &&
                    finding.Description.Contains("AliasHandler.cs", StringComparison.Ordinal) &&
                    finding.Description.Contains("alias.Launch", StringComparison.Ordinal) &&
                    finding.Description.Contains("this.Command", StringComparison.Ordinal)) &&
                    partialAliasFlow.CallEdges.Any(edge =>
                        edge.CallerFile == "AliasHandler.cs" &&
                        edge.TargetFile == "AliasLaunch.cs" &&
                        edge.Resolution == CSharpProjectCallResolution.Resolved),
                "The project source-set analyzer did not preserve this-member taint through a local alias call across partial-class files.");
            Console.WriteLine("PASS: C# project flow carries property state through a bounded local alias across partial-class files.");


            var overLimitSources = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["01-Handler.cs"] = """
                    namespace CrossFileLimit;
                    public static class Handler
                    {
                        public static void Run()
                        {
                            string command = HttpContext.Request.Query["cmd"];
                            Helper.Start(supplied: command);
                        }
                    }
                    """,
                ["02-Helper.cs"] = """
                    namespace CrossFileLimit;
                    public static class Helper
                    {
                        public static void Start(string supplied)
                        {
                            System.Diagnostics.Process.Start(supplied);
                        }
                    }
                    """
            };
            for (int index = 0; index < 127; index++)
                overLimitSources[$"zz-Filler-{index:D3}.cs"] =
                    $"namespace CrossFileLimit; public sealed class Filler{index:D3} {{ }}";
            CSharpProjectSourceAnalysisResult overLimitResult =
                CSharpProjectSourceAnalyzer.Analyze(overLimitSources);
            Require(overLimitResult.LimitReached &&
                    overLimitResult.AnalyzedFiles.Count == 128 &&
                    overLimitResult.Findings.Any(finding =>
                        finding.RuleId == "UMV-SRC-009" &&
                        finding.SourceFile == "02-Helper.cs"),
                "The project source-set limit discarded all findings instead of preserving the first 128 path-sorted files.");
            Console.WriteLine("PASS: C# project analysis preserves taint findings while marking a source-file-count-limited result partial.");

            string projectSourcePath = Path.Combine(tempDirectory, "ProjectSourceLoader.cs");
            await File.WriteAllTextAsync(projectSourcePath,
                "namespace ProjectSourceLoader; public static class Entry { public static void Start() { } }");
            CSharpProjectSourceAnalysisResult loadedProject = await
                CSharpProjectSourceAnalyzer.AnalyzeFilesAsync([projectSourcePath]);
            Require(loadedProject.AnalyzedFiles.Count == 1 &&
                    string.Equals(loadedProject.AnalyzedFiles[0], Path.GetFullPath(projectSourcePath),
                        StringComparison.OrdinalIgnoreCase),
                "The explicit C# file loader did not preserve a selected source file.");
            Console.WriteLine("PASS: C# project source loading reads only explicitly selected UTF-8 files.");

            string invalidUtf8SourcePath = Path.Combine(tempDirectory, "InvalidUtf8Source.cs");
            await File.WriteAllBytesAsync(invalidUtf8SourcePath, [0xFF, 0xFE, 0xFD]);
            CSharpProjectSourceAnalysisResult partialProject = await
                CSharpProjectSourceAnalyzer.AnalyzeFilesAsync([projectSourcePath, invalidUtf8SourcePath]);
            Require(partialProject.AnalyzedFiles.Count == 1 &&
                    partialProject.LimitReached &&
                    partialProject.Notes.Any(note => note.Contains("not valid UTF-8", StringComparison.Ordinal)),
                "The explicit C# source loader did not reject invalid UTF-8 or report partial analysis.");
            Console.WriteLine("PASS: C# project source loading rejects invalid UTF-8 and marks partial results.");

            const string allowedProjectSource = """
                public static class BoundedProjectSample
                {
                    public static void Target() { }
                    public static void Run() { Target(); }
                }
                """;
            string oversizedProjectSource = "// " + new string('x', 8 * 1024 * 1024);
            var partialProjectGraph = CSharpProjectCallGraphAnalyzer.Analyze(
                new Dictionary<string, string>
                {
                    ["A.cs"] = allowedProjectSource,
                    ["Z-oversized.cs"] = oversizedProjectSource
                });
            Require(partialProjectGraph.LimitReached &&
                    partialProjectGraph.AnalyzedFiles.SequenceEqual(["A.cs"]) &&
                    partialProjectGraph.Edges.Any(edge =>
                        edge.Resolution == CSharpProjectCallResolution.Resolved &&
                        edge.TargetFile == "A.cs") &&
                    partialProjectGraph.Notes.Any(note => note.Contains("per-file limit", StringComparison.Ordinal)),
                "A per-file source limit discarded already accepted files or failed to report a partial result.");

            Console.WriteLine("PASS: The project call graph preserves bounded partial results when an oversized source file is skipped.");
            Console.WriteLine("PASS: Explicit multi-file C# call graph resolves exact cross-file symbols and retains dynamic, virtual, external and ambiguous calls.");

            string explicitThisFlowPath = Path.Combine(tempDirectory, "explicit-this-command-flow.cs");
            await File.WriteAllTextAsync(explicitThisFlowPath, """
                public sealed class ExplicitThisHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        this.Execute(command);
                    }

                    private void Execute(string supplied)
                    {
                        System.Diagnostics.Process.Start(supplied);
                    }
                }
                """);
            var explicitThisFlowResult = new SourceCodeAnalyzer().Analyze(explicitThisFlowPath);
            Require(explicitThisFlowResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("this.Execute", StringComparison.Ordinal) &&
                    finding.Description.Contains("interprocedural AST flow trace", StringComparison.Ordinal)),
                "A supported explicit this.Method call did not preserve its same-type taint path.");
            Console.WriteLine("PASS: Interprocedural method resolution stays within the containing type and rejects unrelated receivers.");

            string thisAliasPropertyPath = Path.Combine(tempDirectory, "this-alias-property-flow.cs");
            await File.WriteAllTextAsync(thisAliasPropertyPath, """
                public sealed class ThisAliasPropertyHandler
                {
                    private string Command { get; set; } = string.Empty;

                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        this.Command = command;
                        var self = this;
                        var alias = (self);
                        alias.Launch();
                    }

                    private void Launch()
                    {
                        System.Diagnostics.Process.Start(this.Command);
                    }
                }
                """);
            var thisAliasPropertyResult = new SourceCodeAnalyzer().Analyze(thisAliasPropertyPath);
            Require(thisAliasPropertyResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("HttpContext.Request.Query", StringComparison.Ordinal) &&
                    finding.Description.Contains("alias.Launch", StringComparison.Ordinal) &&
                    finding.Description.Contains("this.Command", StringComparison.Ordinal)),
                "Taint stored in a this-qualified property was not preserved through a local alias chain to the same-instance method. Findings=[" +
                string.Join(" || ", thisAliasPropertyResult.Findings.Select(finding =>
                    $"{finding.RuleId}@{finding.LineNumber} {finding.Title}: {finding.Description}")) +
                "]. Note=" + thisAliasPropertyResult.Note);
            Console.WriteLine("PASS: C# instance field/property state follows a bounded local alias chain initialized from this.");

            string unrelatedInstancePath = Path.Combine(tempDirectory, "unrelated-instance-member-flow.cs");
            await File.WriteAllTextAsync(unrelatedInstancePath, """
                public sealed class UnrelatedInstanceHandler
                {
                    private string Command { get; set; } = string.Empty;

                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        this.Command = command;
                        var other = new UnrelatedInstanceHandler();
                        other.Launch();
                    }

                    private void Launch()
                    {
                        System.Diagnostics.Process.Start(this.Command);
                    }
                }
                """);
            var unrelatedInstanceResult = new SourceCodeAnalyzer().Analyze(unrelatedInstancePath);
            Require(!unrelatedInstanceResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "Taint from the current instance was incorrectly transferred to a newly constructed, separate instance.");
            Console.WriteLine("PASS: C# instance-member propagation does not cross to an unrelated newly constructed instance.");

            string reassignedThisAliasPath = Path.Combine(tempDirectory, "reassigned-this-alias-flow.cs");
            await File.WriteAllTextAsync(reassignedThisAliasPath, """
                public sealed class ReassignedThisAliasHandler
                {
                    private string Command { get; set; } = string.Empty;

                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        this.Command = command;
                        var alias = this;
                        alias = new ReassignedThisAliasHandler();
                        alias.Launch();
                    }

                    private void Launch()
                    {
                        System.Diagnostics.Process.Start(this.Command);
                    }
                }
                """);
            var reassignedThisAliasResult = new SourceCodeAnalyzer().Analyze(reassignedThisAliasPath);
            Require(!reassignedThisAliasResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "A reassigned local alias was still treated as a reference to the original this instance.");
            Console.WriteLine("PASS: C# this-alias propagation stops when the local reference is reassigned before the call.");




            string delegateShadowFlowPath = Path.Combine(tempDirectory, "delegate-shadow-flow.cs");
            await File.WriteAllTextAsync(delegateShadowFlowPath, """
                public sealed class DelegateShadowHandler
                {
                    public void Handle(System.Func<string, string> Execute)
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        _ = Execute(command);
                    }

                    private string Execute(string supplied)
                    {
                        System.Diagnostics.Process.Start(supplied);
                        return supplied;
                    }
                }
                """);
            var delegateShadowFlowResult = new SourceCodeAnalyzer().Analyze(delegateShadowFlowPath);
            Require(!delegateShadowFlowResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "An unqualified delegate parameter shadowing a same-name method was incorrectly resolved as a local method call.");
            Console.WriteLine("PASS: Interprocedural C# resolution rejects unqualified calls shadowed by callable parameters.");

            string localDelegateShadowFlowPath = Path.Combine(tempDirectory, "local-delegate-shadow-flow.cs");
            await File.WriteAllTextAsync(localDelegateShadowFlowPath, """
                public sealed class LocalDelegateShadowHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        System.Func<string, string> Execute = value => value;
                        _ = Execute(command);
                    }

                    private string Execute(string supplied)
                    {
                        System.Diagnostics.Process.Start(supplied);
                        return supplied;
                    }
                }
                """);
            var localDelegateShadowFlowResult = new SourceCodeAnalyzer().Analyze(localDelegateShadowFlowPath);
            Require(!localDelegateShadowFlowResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "A local delegate variable shadowing a same-name method was incorrectly resolved as a local method call.");
            Console.WriteLine("PASS: Interprocedural C# resolution rejects calls shadowed by parameters or local delegate variables.");

            string outOfScopeLocalFunctionPath = Path.Combine(tempDirectory, "out-of-scope-local-function.cs");
            await File.WriteAllTextAsync(outOfScopeLocalFunctionPath, """
                public sealed class LocalFunctionScopeHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        Execute(command);
                    }

                    private void OtherMethod()
                    {
                        void Execute(string supplied)
                        {
                            System.Diagnostics.Process.Start(supplied);
                        }
                    }
                }
                """);
            var outOfScopeLocalFunctionResult = new SourceCodeAnalyzer().Analyze(outOfScopeLocalFunctionPath);
            Require(!outOfScopeLocalFunctionResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "A local function declared in another method was incorrectly resolved as a same-type method call.");

            string inScopeLocalFunctionPath = Path.Combine(tempDirectory, "in-scope-local-function.cs");
            await File.WriteAllTextAsync(inScopeLocalFunctionPath, """
                public sealed class LocalFunctionScopeHandler
                {
                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        Execute(command);

                        void Execute(string supplied)
                        {
                            System.Diagnostics.Process.Start(supplied);
                        }
                    }
                }
                """);
            var inScopeLocalFunctionResult = new SourceCodeAnalyzer().Analyze(inScopeLocalFunctionPath);
            Require(inScopeLocalFunctionResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("Execute(supplied)", StringComparison.Ordinal)),
                "A local function declared and called inside the same lexical block was not followed.");
            Console.WriteLine("PASS: C# local-function resolution respects lexical scope and preserves in-scope flows.");

            string inheritedOverloadFlowPath = Path.Combine(tempDirectory, "inherited-overload-flow.cs");
            await File.WriteAllTextAsync(inheritedOverloadFlowPath, """
                public class BaseOverloadHandler
                {
                    protected void Execute(string value)
                    {
                        Console.WriteLine(value);
                    }
                }

                public sealed class DerivedOverloadHandler : BaseOverloadHandler
                {
                    private void Execute(int supplied)
                    {
                        System.Diagnostics.Process.Start(supplied.ToString());
                    }

                    public void Handle()
                    {
                        string command = HttpContext.Request.Query["cmd"];
                        this.Execute(command);
                    }
                }
                """);
            var inheritedOverloadFlowResult = new SourceCodeAnalyzer().Analyze(inheritedOverloadFlowPath);
            Require(!inheritedOverloadFlowResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "C# same-name/same-arity syntax matching guessed a derived overload instead of the inherited string overload.");
            Console.WriteLine("PASS: Interprocedural C# flow skips types whose explicit inheritance can change overload resolution.");

            string localInputMethodFlowPath = Path.Combine(tempDirectory, "local-input-methods-flow.cs");
            await File.WriteAllTextAsync(localInputMethodFlowPath, """
                public sealed class LocalInputMethodHandler
                {
                    public void Handle()
                    {
                        System.Diagnostics.Process.Start(input());
                        System.Diagnostics.Process.Start(ReadLine());
                    }

                    private static string input() => "fixed command";
                    private static string ReadLine() => "fixed command";
                }
                """);
            var localInputMethodFlowResult = new SourceCodeAnalyzer().Analyze(localInputMethodFlowPath);
            Require(!localInputMethodFlowResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "Ordinary local methods named input or ReadLine were incorrectly treated as untrusted input sources.");
            Console.WriteLine("PASS: C# source detection distinguishes Console input APIs from ordinary methods named input or ReadLine.");

            string shadowedInputApiPath = Path.Combine(tempDirectory, "shadowed-input-api.cs");
            await File.WriteAllTextAsync(shadowedInputApiPath, """
                public sealed class FakeConsole
                {
                    public string ReadLine() => "fixed command";
                }

                public sealed class FakeEnvironment
                {
                    public string[] GetCommandLineArgs() => new[] { "fixed command" };
                }

                public sealed class ShadowedInputApiHandler
                {
                    public void Handle(FakeConsole Console, FakeEnvironment Environment)
                    {
                        System.Diagnostics.Process.Start(Console.ReadLine());
                        System.Diagnostics.Process.Start(Environment.GetCommandLineArgs()[0]);
                        System.Diagnostics.Process.Start(System.Console.ReadLine());
                        System.Diagnostics.Process.Start(System.Environment.GetCommandLineArgs()[0]);
                    }

                    public void HandleLocals()
                    {
                        var Console = new FakeConsole();
                        var Environment = new FakeEnvironment();
                        System.Diagnostics.Process.Start(Console.ReadLine());
                        System.Diagnostics.Process.Start(Environment.GetCommandLineArgs()[0]);
                    }
                }

                public sealed class ShadowedInputMemberHandler
                {
                    public FakeConsole Console { get; } = new();
                    public FakeEnvironment Environment { get; } = new();

                    public void Handle()
                    {
                        System.Diagnostics.Process.Start(Console.ReadLine());
                        System.Diagnostics.Process.Start(Environment.GetCommandLineArgs()[0]);
                    }
                }
                """);
            var shadowedInputApiResult = new SourceCodeAnalyzer().Analyze(shadowedInputApiPath);
            SourceFinding[] qualifiedRuntimeFindings = shadowedInputApiResult.Findings
                .Where(finding => finding.RuleId == "UMV-SRC-009")
                .ToArray();
            Require(qualifiedRuntimeFindings.Length == 2 &&
                    qualifiedRuntimeFindings.All(finding =>
                        finding.Description.Contains("System.", StringComparison.Ordinal)),
                "Shadowed Console/Environment parameters, locals or members were treated as system APIs, or fully qualified System APIs stopped being recognized.");

            string aliasedInputApiPath = Path.Combine(tempDirectory, "aliased-input-api.cs");
            await File.WriteAllTextAsync(aliasedInputApiPath, """
                using Console = FakeConsole;
                using Environment = FakeEnvironment;

                public sealed class AliasInputApiHandler
                {
                    public void Handle()
                    {
                        System.Diagnostics.Process.Start(Console.ReadLine());
                        System.Diagnostics.Process.Start(Environment.GetCommandLineArgs()[0]);
                    }
                }
                """);
            var aliasedInputApiResult = new SourceCodeAnalyzer().Analyze(aliasedInputApiPath);
            Require(!aliasedInputApiResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "Using aliases named Console or Environment were incorrectly treated as system input APIs.");
            string namespaceAliasInputApiPath = Path.Combine(tempDirectory, "namespace-alias-input-api.cs");
            await File.WriteAllTextAsync(namespaceAliasInputApiPath, """
                public sealed class FakeConsole
                {
                    public string ReadLine() => "fixed command";
                }

                public sealed class FakeEnvironment
                {
                    public string[] GetCommandLineArgs() => new[] { "fixed command" };
                }

                namespace AliasedScope
                {
                    using Console = FakeConsole;
                    using Environment = FakeEnvironment;

                    public sealed class AliasHandler
                    {
                        public void Handle()
                        {
                            System.Diagnostics.Process.Start(Console.ReadLine());
                            System.Diagnostics.Process.Start(Environment.GetCommandLineArgs()[0]);
                        }
                    }
                }

                namespace RealRuntimeScope
                {
                    public sealed class RealApiHandler
                    {
                        public void Handle()
                        {
                            System.Diagnostics.Process.Start((string)Console.ReadLine());
                            System.Diagnostics.Process.Start((string)Environment.GetCommandLineArgs()[0]);
                        }
                    }
                }
                """);
            var namespaceAliasInputApiResult = new SourceCodeAnalyzer().Analyze(namespaceAliasInputApiPath);
            SourceFinding[] namespaceAliasFindings = namespaceAliasInputApiResult.Findings
                .Where(finding => finding.RuleId == "UMV-SRC-009")
                .ToArray();
            Require(namespaceAliasFindings.Length == 2 &&
                    namespaceAliasFindings.Any(finding =>
                        finding.Description.Contains("Console.ReadLine", StringComparison.Ordinal)) &&
                    namespaceAliasFindings.Any(finding =>
                        finding.Description.Contains("Environment.GetCommandLineArgs", StringComparison.Ordinal)),
                "A namespace-local using alias either became an input source or suppressed real runtime APIs in a separate namespace.");
            Console.WriteLine("PASS: C# input-source alias checks respect namespace scope instead of scanning unrelated directives.");

            Console.WriteLine("PASS: C# input API recognition rejects shadowed Console/Environment parameters, locals, members and aliases while retaining fully qualified System APIs.");

            string branchFlowPath = Path.Combine(tempDirectory, "branch-command-flow.cs");
            await File.WriteAllTextAsync(branchFlowPath, """
                public sealed class BranchHandler
                {
                    public void Run(bool chooseUser)
                    {
                        var raw = HttpContext.Request.Query["cmd"];
                        string command;
                        if (chooseUser)
                        {
                            command = raw;
                        }
                        else
                        {
                            command = "fixed";
                        }
                        System.Diagnostics.Process.Start(command);
                    }
                }
                """);
            var branchFlowResult = new SourceCodeAnalyzer().Analyze(branchFlowPath);
            SourceFinding branchFlowFinding = branchFlowResult.Findings.SingleOrDefault(
                finding => finding.RuleId == "UMV-SRC-009") ??
                throw new InvalidOperationException("C# taint from one if-branch was not preserved at the control-flow join.");
            Require(branchFlowFinding.LineNumber == 15 &&
                    branchFlowFinding.Description.Contains("Request.Query", StringComparison.Ordinal) &&
                    branchFlowFinding.Description.Contains("raw (line 5)", StringComparison.Ordinal) &&
                    branchFlowFinding.Description.Contains("command (line 9)", StringComparison.Ordinal) &&
                    branchFlowFinding.Description.Contains("AST flow trace", StringComparison.Ordinal),
                "C# AST flow did not report the request-to-process path across an if/else join.");

            string taintedGoCommandPath = Path.Combine(tempDirectory, "tainted-command-flow.go");
            await File.WriteAllTextAsync(taintedGoCommandPath, """
                package handler
                func run(w http.ResponseWriter, r *http.Request) {
                    command := r.FormValue("cmd")
                    exec.Command("sh", "-c", command)
                }
                """);
            var taintedGoCommandResult = new SourceCodeAnalyzer().Analyze(taintedGoCommandPath);
            Require(taintedGoCommandResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.LineNumber == 4 &&
                    finding.Description.Contains("FormValue", StringComparison.Ordinal)),
                "Go request FormValue data flowing into exec.Command was not detected.");

            string taintedPowerShellPath = Path.Combine(tempDirectory, "tainted-command-flow.ps1");
            await File.WriteAllTextAsync(taintedPowerShellPath, """
                $command = Read-Host
                Start-Process $command
                """);
            var taintedPowerShellResult = new SourceCodeAnalyzer().Analyze(taintedPowerShellPath);
            Require(taintedPowerShellResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.LineNumber == 2 &&
                    finding.Description.Contains("Read-Host", StringComparison.OrdinalIgnoreCase) &&
                    finding.Description.Contains("$command", StringComparison.Ordinal)),
                "PowerShell Read-Host data flowing into Start-Process was not detected.");

            string safeCSharpCommandPath = Path.Combine(tempDirectory, "safe-command-flow.cs");
            await File.WriteAllTextAsync(safeCSharpCommandPath, """
                public sealed class SafeHandler
                {
                    public void Run()
                    {
                        System.Diagnostics.Process.Start("fixed-tool --version");
                    }
                }
                """);
            var safeCSharpCommandResult = new SourceCodeAnalyzer().Analyze(safeCSharpCommandPath);
            Require(!safeCSharpCommandResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "A fixed C# command literal was incorrectly reported as request-tainted.");

            string safeCommandPath = Path.Combine(tempDirectory, "safe-command-flow.py");
            await File.WriteAllTextAsync(safeCommandPath, """
                def run_fixed_command():
                    command = "fixed-tool --version"
                    subprocess.run(command)
                """);
            var safeCommandResult = new SourceCodeAnalyzer().Analyze(safeCommandPath);
            Require(!safeCommandResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "A fixed literal command was incorrectly reported as request-tainted.");

            string commentedFlowPath = Path.Combine(tempDirectory, "commented-command-flow.py");
            await File.WriteAllTextAsync(commentedFlowPath, """
                # request.args.get("cmd")
                def run_fixed_command():
                    command = "request.args.get('cmd')"
                    subprocess.run(command)
                """);
            var commentedFlowResult = new SourceCodeAnalyzer().Analyze(commentedFlowPath);
            Require(!commentedFlowResult.Findings.Any(finding => finding.RuleId == "UMV-SRC-009"),
                "Comments or string literals were incorrectly treated as taint sources.");

            string invalidUtf8Path = Path.Combine(tempDirectory, "invalid-encoding.py");
            await File.WriteAllBytesAsync(invalidUtf8Path, [0x66, 0x80, 0x67]);
            var invalidEncodingResult = new SourceCodeAnalyzer().Analyze(invalidUtf8Path);
            Require(invalidEncodingResult.Note?.Contains("could not be decoded", StringComparison.Ordinal) == true &&
                    invalidEncodingResult.Findings.Count == 0,
                "Invalid UTF-8 source was not rejected with a clear diagnostic.");

            string lineFloodPath = Path.Combine(tempDirectory, "line-flood.py");
            await File.WriteAllTextAsync(lineFloodPath, new string('\n', 250_001));
            var lineFloodResult = new SourceCodeAnalyzer().Analyze(lineFloodPath);
            Require(lineFloodResult.Note?.Contains("Line limit reached", StringComparison.Ordinal) == true,
                "A newline-heavy source file was not stopped at the configured line limit.");

            string javascriptPath = Path.Combine(tempDirectory, "review-sample.js");
            await File.WriteAllTextAsync(javascriptPath, "const result = eval(untrustedInput);");
            var javascriptResult = await analyzer.AnalyzeAsync(javascriptPath);
            Require(javascriptResult.SourceFindings.Any(finding => finding.RuleId == "UMV-SRC-002"),
                "JavaScript eval was not inspected by the dynamic-code rule.");

            string javascriptAstPath = Path.Combine(tempDirectory, "javascript-ast-flow.js");
            await File.WriteAllTextAsync(javascriptAstPath, """
                import { exec as run } from "child_process";
                const launch = (value) => {
                    run(value);
                };

                function handleRequest(flag) {
                    const command = req.query.cmd;
                    let selected = "safe";
                    if (flag) {
                        selected = command;
                    } else {
                        selected = "safe";
                    }
                    launch(selected);
                }

                const child = require("child_process");
                function handleArguments() {
                    const command = process.argv[2];
                    child.execSync(command);
                }

                function handleSql() {
                    const input = req.body.query;
                    db.query(`SELECT * FROM records WHERE name = '${input}'`);
                }

                function handleWrapper() {
                    const command = req.query.cmd;
                    const normalized = command.trim();
                    child.exec(normalized);
                }

                function safeOverwrite() {
                    let command = req.query.cmd;
                    command = "fixed";
                    run(command);
                }

                // exec(req.query.ignored);
                const inertExample = "eval(req.query.ignored)";
                """);
            var javascriptAstResult = new SourceCodeAnalyzer().Analyze(javascriptAstPath);
            SourceFinding[] javascriptAstFindings = javascriptAstResult.Findings
                .Where(finding => finding.RuleId is "UMV-SRC-009" or "UMV-SRC-010")
                .ToArray();
            Require(javascriptAstFindings.Count(finding => finding.RuleId == "UMV-SRC-009") == 3 &&
                    javascriptAstFindings.Count(finding => finding.RuleId == "UMV-SRC-010") == 1 &&
                    javascriptAstFindings.Any(finding =>
                        finding.Description.Contains("command.trim()", StringComparison.Ordinal)) &&
                    javascriptAstFindings.Any(finding =>
                        finding.Description.Contains("JavaScript/TypeScript AST data-flow", StringComparison.Ordinal) &&
                        finding.Description.Contains("launch(selected)", StringComparison.Ordinal) &&
                        finding.Description.Contains("child_process.exec", StringComparison.Ordinal)) &&
                    javascriptAstFindings.Any(finding =>
                        finding.Description.Contains("process.argv", StringComparison.Ordinal)) &&
                    javascriptAstFindings.All(finding =>
                        !finding.Description.Contains("inertExample", StringComparison.Ordinal)),
                "JavaScript AST did not propagate aliased imports, arrow-function parameters, branch joins, require/process.argv, SQL templates, or safe-overwrite/comment boundaries.");
            Require(javascriptAstResult.Note?.Contains("JavaScript/TypeScript AST subset analysis completed", StringComparison.Ordinal) == true,
                "JavaScript AST analysis did not report its frontend status.");
            Console.WriteLine("PASS: JavaScript AST tracks aliased child_process imports, arrow helpers, branch joins, process.argv and SQL templates while ignoring clean overwrites/comments/strings.");

            string typeScriptAstPath = Path.Combine(tempDirectory, "typescript-ast-flow.ts");
            await File.WriteAllTextAsync(typeScriptAstPath, """
                import * as childProcess from "child_process";

                function handleRequest(req: Request): void {
                    const command: string = req.query.command;
                    childProcess.exec(command);
                }
                """);
            var typeScriptAstResult = new SourceCodeAnalyzer().Analyze(typeScriptAstPath);
            Require(typeScriptAstResult.Findings.Any(finding =>
                    finding.RuleId == "UMV-SRC-009" &&
                    finding.Description.Contains("child_process.exec", StringComparison.Ordinal) &&
                    finding.Description.Contains("req.query.command", StringComparison.Ordinal)) &&
                    typeScriptAstResult.Note?.Contains("JavaScript/TypeScript AST subset analysis completed", StringComparison.Ordinal) == true,
                "TypeScript type annotations or namespace imports prevented source-to-sink tracking.");

            string malformedJavaScriptPath = Path.Combine(tempDirectory, "malformed-javascript.js");
            await File.WriteAllTextAsync(malformedJavaScriptPath, """
                function handleRequest() {
                    const command = req.query.command;
                    child_process.exec(command);
                """);
            var malformedJavaScriptResult = new SourceCodeAnalyzer().Analyze(malformedJavaScriptPath);
            Require(malformedJavaScriptResult.Note?.Contains("JavaScript/TypeScript AST analysis is partial", StringComparison.Ordinal) == true,
                "Malformed JavaScript was not marked as a partial AST analysis.");
            Console.WriteLine("PASS: TypeScript annotations and malformed JavaScript partial-analysis notes are handled.");

            string nestedArchiveBytes;
            using (var nestedMemory = new MemoryStream())
            {
                using (var nestedZip = new ZipArchive(nestedMemory, ZipArchiveMode.Create, leaveOpen: true))
                using (var writer = new StreamWriter(nestedZip.CreateEntry("inside.txt").Open()))
                    writer.Write("nested content");
                nestedArchiveBytes = Convert.ToBase64String(nestedMemory.ToArray());
            }

            string archivePath = Path.Combine(tempDirectory, "review-sample.zip");
            using (var archiveStream = File.Create(archivePath))
            using (var zip = new ZipArchive(archiveStream, ZipArchiveMode.Create))
            {
                using (var writer = new StreamWriter(zip.CreateEntry("../escape.txt").Open()))
                    writer.Write("unsafe path sample");
                using (var writer = new StreamWriter(zip.CreateEntry("safe/module.py").Open()))
                    writer.Write("print('safe')");
                using (var nestedWriter = zip.CreateEntry("nested/inner.zip").Open())
                {
                    byte[] nestedBytes = Convert.FromBase64String(nestedArchiveBytes);
                    nestedWriter.Write(nestedBytes, 0, nestedBytes.Length);
                }
            }

            var archiveResult = await analyzer.AnalyzeAsync(archivePath);
            Require(archiveResult.DetectedFormat == "ZIP archive",
                "ZIP archive format was not identified.");
            Require(archiveResult.ArchiveEntries.Count == 4 &&
                    archiveResult.ArchiveEntries.Any(entry => entry.Path == "nested/inner.zip!/inside.txt") &&
                    archiveResult.Notes.Any(note => note.Contains("Inspected nested ZIP archive", StringComparison.Ordinal)),
                "Nested ZIP central-directory entries were not listed within their bounded in-memory inspection limits.");
            Require(archiveResult.ArchiveEntries.Any(entry => entry.IsUnsafePath),
                "Archive path traversal entry was not flagged.");

            byte[] oversizedClassicZip = new byte[22];
            BinaryPrimitives.WriteUInt32LittleEndian(oversizedClassicZip.AsSpan(0, 4), 0x06054B50);
            BinaryPrimitives.WriteUInt16LittleEndian(oversizedClassicZip.AsSpan(8, 2), 10_001);
            BinaryPrimitives.WriteUInt16LittleEndian(oversizedClassicZip.AsSpan(10, 2), 10_001);
            string oversizedArchivePath = Path.Combine(tempDirectory, "oversized-entry-count.zip");
            await File.WriteAllBytesAsync(oversizedArchivePath, oversizedClassicZip);
            var oversizedArchiveResult = new ArchiveInspector().Inspect(oversizedArchivePath);
            Require(oversizedArchiveResult.Note?.Contains("declares 10,001 entries", StringComparison.Ordinal) == true &&
                    oversizedArchiveResult.Entries.Count == 0,
                "ZIP entry-count preflight did not stop an over-limit archive before opening its central directory.");

            byte[] oversizedZip64 = new byte[98];
            BinaryPrimitives.WriteUInt32LittleEndian(oversizedZip64.AsSpan(0, 4), 0x06064B50);
            BinaryPrimitives.WriteUInt64LittleEndian(oversizedZip64.AsSpan(4, 8), 44);
            BinaryPrimitives.WriteUInt16LittleEndian(oversizedZip64.AsSpan(12, 2), 45);
            BinaryPrimitives.WriteUInt16LittleEndian(oversizedZip64.AsSpan(14, 2), 45);
            BinaryPrimitives.WriteUInt64LittleEndian(oversizedZip64.AsSpan(24, 8), 10_001);
            BinaryPrimitives.WriteUInt64LittleEndian(oversizedZip64.AsSpan(32, 8), 10_001);
            BinaryPrimitives.WriteUInt32LittleEndian(oversizedZip64.AsSpan(56, 4), 0x07064B50);
            BinaryPrimitives.WriteUInt64LittleEndian(oversizedZip64.AsSpan(64, 8), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(oversizedZip64.AsSpan(72, 4), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(oversizedZip64.AsSpan(76, 4), 0x06054B50);
            BinaryPrimitives.WriteUInt16LittleEndian(oversizedZip64.AsSpan(84, 2), ushort.MaxValue);
            BinaryPrimitives.WriteUInt16LittleEndian(oversizedZip64.AsSpan(86, 2), ushort.MaxValue);
            BinaryPrimitives.WriteUInt32LittleEndian(oversizedZip64.AsSpan(88, 4), uint.MaxValue);
            BinaryPrimitives.WriteUInt32LittleEndian(oversizedZip64.AsSpan(92, 4), uint.MaxValue);
            // Simulate a self-extracting ZIP64 payload whose locator offset is
            // relative to the embedded ZIP payload rather than the physical file.
            byte[] selfExtractingZip64 = new byte[oversizedZip64.Length + 8];
            System.Text.Encoding.ASCII.GetBytes("UMVEIL!!").CopyTo(selfExtractingZip64, 0);
            Buffer.BlockCopy(oversizedZip64, 0, selfExtractingZip64, 8, oversizedZip64.Length);
            string nestedOversizedArchivePath = Path.Combine(tempDirectory, "nested-oversized-entry-count.zip");
            using (var nestedOversizedStream = File.Create(nestedOversizedArchivePath))
            using (var nestedOversizedZip = new ZipArchive(nestedOversizedStream, ZipArchiveMode.Create))
            using (var nestedOversizedEntry = nestedOversizedZip.CreateEntry("oversized/inner.zip").Open())
                nestedOversizedEntry.Write(selfExtractingZip64, 0, selfExtractingZip64.Length);
            var nestedOversizedResult = new ArchiveInspector().Inspect(nestedOversizedArchivePath);
            Require(nestedOversizedResult.Note?.Contains("declares 10,001 entries", StringComparison.Ordinal) == true &&
                    nestedOversizedResult.Entries.Count == 1,
                "ZIP64 entry-count preflight did not stop an over-limit nested archive before opening its central directory.");

            var reportExporter = new ReportExporter();
            var hostileReportResult = result with
            {
                FileName = "<script>alert('xss')</script>.exe",
                Notes = ["<img src=x onerror=alert(1)>"],
                BinaryStrings = new BinaryStringScanInfo(
                    "C# managed fallback", 32, false,
                    [new BinaryStringInfo(0, "ASCII", "<svg/onload=alert(1)>")])
            };
            string hostileHtmlReport = reportExporter.CreateHtml(hostileReportResult);
            Require(!hostileHtmlReport.Contains("<script>", StringComparison.OrdinalIgnoreCase) &&
                    !hostileHtmlReport.Contains("<img src=x", StringComparison.OrdinalIgnoreCase) &&
                    !hostileHtmlReport.Contains("<svg/onload", StringComparison.OrdinalIgnoreCase) &&
                    hostileHtmlReport.Contains("&lt;script&gt;", StringComparison.Ordinal) &&
                    hostileHtmlReport.Contains("&lt;img", StringComparison.Ordinal) &&
                    hostileHtmlReport.Contains("&lt;svg", StringComparison.Ordinal),
                "Untrusted file names, notes or embedded strings were not safely HTML-encoded in the report.");
            Console.WriteLine("PASS: Untrusted report metadata, notes and embedded strings are HTML-encoded.");

            using (var shrinkingStream = new ShrinkingMemoryStream(new byte[512 * 1024]))
            {
                BinaryStringScanInfo shrinkingScan = BinaryStringExtractor.ExtractManaged(
                    shrinkingStream, CancellationToken.None);
                Require(shrinkingScan.Truncated && shrinkingScan.ScannedBytes < 512 * 1024,
                    "The C# fallback did not mark a stream truncated when its length shrank during scanning.");
            }
            Console.WriteLine("PASS: Managed string scanning reports streams that shrink during an active scan.");

            string oversizedArchiveSizePath = Path.Combine(tempDirectory, "oversized-archive-size.zip");
            await using (var oversizedArchiveSizeStream = new FileStream(
                oversizedArchiveSizePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                oversizedArchiveSizeStream.SetLength(128L * 1024 * 1024 + 1);
            }
            var oversizedArchiveSizeResult = new ArchiveInspector().Inspect(oversizedArchiveSizePath);
            Require(oversizedArchiveSizeResult.Entries.Count == 0 &&
                    oversizedArchiveSizeResult.Note?.Contains("opened archive exceeds", StringComparison.Ordinal) == true,
                "Archive inspection did not enforce its input limit against the opened file handle.");
            Console.WriteLine("PASS: Archive input-size limits are checked on the opened stream.");

            byte[] nestedJarBytes;
            byte[] archivedClassBytes = BuildJavaClassSample();
            byte[] crossClassCallerBytes = BuildJavaCrossClassCallerSample();
            byte[] crossClassTargetBytes = BuildJavaCrossClassTargetSample();
            using (var nestedJarMemory = new MemoryStream())
            {
                using (var nestedJar = new ZipArchive(nestedJarMemory, ZipArchiveMode.Create, leaveOpen: true))
                {
                    using Stream classStream = nestedJar.CreateEntry("example/Nested.class").Open();
                    classStream.Write(archivedClassBytes, 0, archivedClassBytes.Length);
                }
                nestedJarBytes = nestedJarMemory.ToArray();
            }

            string jarPath = Path.Combine(tempDirectory, "sample-classes.jar");
            using (var jarStream = File.Create(jarPath))
            using (var jar = new ZipArchive(jarStream, ZipArchiveMode.Create))
            {
                using (var manifest = new StreamWriter(jar.CreateEntry("META-INF/MANIFEST.MF").Open()))
                    manifest.Write("Manifest-Version: 1.0\r\n");
                using (Stream classStream = jar.CreateEntry("example/Sample.class").Open())
                    classStream.Write(archivedClassBytes, 0, archivedClassBytes.Length);
                using (Stream callerStream = jar.CreateEntry("app/Caller.class").Open())
                    callerStream.Write(crossClassCallerBytes, 0, crossClassCallerBytes.Length);
                using (Stream targetStream = jar.CreateEntry("app/Target.class").Open())
                    targetStream.Write(crossClassTargetBytes, 0, crossClassTargetBytes.Length);
                using Stream nestedJarStream = jar.CreateEntry("lib/nested.jar").Open();
                nestedJarStream.Write(nestedJarBytes, 0, nestedJarBytes.Length);
            }

            var jarResult = await analyzer.AnalyzeAsync(jarPath);
            Require(jarResult.DetectedFormat == "Java JAR archive" &&
                    jarResult.ArchiveClasses is { Count: 4 } &&
                    jarResult.ArchiveClasses.Any(item =>
                        item.EntryPath == "example/Sample.class" &&
                        item.ClassName == "example.Sample" &&
                        item.SuperClassName == "java.lang.Object" &&
                        item.Version == "61.0" &&
                        item.MethodCount == 3 &&
                        item.SourceFile == "Sample.java") &&
                    jarResult.ArchiveClasses.Any(item =>
                        item.EntryPath == "lib/nested.jar!/example/Nested.class" &&
                        item.ClassName == "example.Sample") &&
                    jarResult.ArchiveJavaCallGraph is { Count: 1 } &&
                    jarResult.ArchiveJavaCallGraph[0].CallerClassName == "example.Caller" &&
                    jarResult.ArchiveJavaCallGraph[0].CallerMethodName == "invoke" &&
                    jarResult.ArchiveJavaCallGraph[0].TargetClassName == "example.Target" &&
                    jarResult.ArchiveJavaCallGraph[0].TargetMethodName == "run" &&
                    jarResult.ArchiveJavaCallGraph[0].Opcode == "invokestatic",
                "Java class metadata or exact cross-class JAR call resolution was incorrect.");

            string jarHtmlReport = reportExporter.CreateHtml(jarResult);
            string jarJsonReport = reportExporter.CreateJson(jarResult);
            Require(jarHtmlReport.Contains("<h2>Java classes in archives</h2>", StringComparison.Ordinal) &&
                    jarHtmlReport.Contains("<h2>Java cross-class call graph (archive scope)</h2>", StringComparison.Ordinal) &&
                    jarHtmlReport.Contains("app/Target.class", StringComparison.Ordinal) &&
                    jarHtmlReport.Contains("lib/nested.jar!/example/Nested.class", StringComparison.Ordinal) &&
                    jarJsonReport.Contains("ArchiveClasses", StringComparison.Ordinal) &&
                    jarJsonReport.Contains("ArchiveJavaCallGraph", StringComparison.Ordinal),
                "Archive Java class metadata or cross-class call evidence was omitted from the HTML and JSON reports.");

            string ambiguousJarPath = Path.Combine(tempDirectory, "ambiguous-java-targets.jar");
            using (var ambiguousJarStream = File.Create(ambiguousJarPath))
            using (var ambiguousJar = new ZipArchive(ambiguousJarStream, ZipArchiveMode.Create))
            {
                using (Stream callerStream = ambiguousJar.CreateEntry("app/Caller.class").Open())
                    callerStream.Write(crossClassCallerBytes, 0, crossClassCallerBytes.Length);
                using (Stream firstTarget = ambiguousJar.CreateEntry("lib-a/Target.class").Open())
                    firstTarget.Write(crossClassTargetBytes, 0, crossClassTargetBytes.Length);
                using (Stream secondTarget = ambiguousJar.CreateEntry("lib-b/Target.class").Open())
                    secondTarget.Write(crossClassTargetBytes, 0, crossClassTargetBytes.Length);
            }
            var ambiguousJarResult = new ArchiveInspector().Inspect(ambiguousJarPath);
            Require(ambiguousJarResult.JavaCallGraph is { Count: 0 } &&
                    ambiguousJarResult.Note?.Contains("duplicated/ambiguous", StringComparison.Ordinal) == true,
                "Duplicate class names in one archive scope must not be guessed as a unique cross-class target.");

            byte[] nestedDependencyJarBytes;
            using (var dependencyMemory = new MemoryStream())
            {
                using (var dependencyJar = new ZipArchive(dependencyMemory, ZipArchiveMode.Create, leaveOpen: true))
                using (Stream targetStream = dependencyJar.CreateEntry("example/Target.class").Open())
                    targetStream.Write(crossClassTargetBytes, 0, crossClassTargetBytes.Length);
                nestedDependencyJarBytes = dependencyMemory.ToArray();
            }

            string isolatedScopeJarPath = Path.Combine(tempDirectory, "isolated-java-archive-scopes.jar");
            using (var isolatedScopeStream = File.Create(isolatedScopeJarPath))
            using (var isolatedScopeJar = new ZipArchive(isolatedScopeStream, ZipArchiveMode.Create))
            {
                using (Stream callerStream = isolatedScopeJar.CreateEntry("app/Caller.class").Open())
                    callerStream.Write(crossClassCallerBytes, 0, crossClassCallerBytes.Length);
                using Stream nestedDependencyStream = isolatedScopeJar.CreateEntry("lib/dependency.jar").Open();
                nestedDependencyStream.Write(nestedDependencyJarBytes, 0, nestedDependencyJarBytes.Length);
            }
            var isolatedScopeResult = new ArchiveInspector().Inspect(isolatedScopeJarPath);
            Require(isolatedScopeResult.JavaCallGraph is { Count: 0 } &&
                    isolatedScopeResult.Note?.Contains("unresolved", StringComparison.OrdinalIgnoreCase) == true,
                "A class inside a nested JAR must not satisfy a root-archive cross-class reference.");

            using (var cancelledSource = new CancellationTokenSource())
            {
                cancelledSource.Cancel();
                bool cancellationObserved = false;
                try
                {
                    _ = new SourceCodeAnalyzer().Analyze(sourcePath, cancelledSource.Token);
                }
                catch (OperationCanceledException)
                {
                    cancellationObserved = true;
                }
                Require(cancellationObserved, "Source analysis ignored a pre-cancelled token.");
            }

            using (var cancelledArchive = new CancellationTokenSource())
            {
                cancelledArchive.Cancel();
                bool cancellationObserved = false;
                try
                {
                    _ = new ArchiveInspector().Inspect(archivePath, cancelledArchive.Token);
                }
                catch (OperationCanceledException)
                {
                    cancellationObserved = true;
                }
                Require(cancellationObserved, "Archive analysis ignored a pre-cancelled token.");
            }

            string jsonReport = reportExporter.CreateJson(archiveResult);
            string htmlReport = reportExporter.CreateHtml(archiveResult);
            Require(jsonReport.Contains("ArchiveEntries", StringComparison.Ordinal),
                "JSON report did not include archive metadata.");

            AnalysisResult sourceReportResult = archiveResult with
            {
                SourceFindings =
                [
                    new SourceFinding("UMV-SRC-009", "High", "Untrusted input reaches Process.Start",
                        16, "Process.Start(argument);",
                        "C# interprocedural AST flow trace: request input -> Execute -> Launch -> Process.Start.",
                        "Validate input and avoid shell execution.", "Medium", "CrossFileHelper.cs")
                ]
            };
            string sourceJsonReport = reportExporter.CreateJson(sourceReportResult);
            string sourceHtmlReport = reportExporter.CreateHtml(sourceReportResult);
            Require(sourceJsonReport.Contains("Confidence", StringComparison.Ordinal) &&
                    sourceJsonReport.Contains("interprocedural AST flow trace", StringComparison.Ordinal) &&
                    sourceJsonReport.Contains("CrossFileHelper.cs", StringComparison.Ordinal),
                "JSON source findings omitted confidence, file attribution or source-to-sink evidence.");
            Require(sourceHtmlReport.Contains("<th>Confidence</th>", StringComparison.Ordinal) &&
                    sourceHtmlReport.Contains(">Medium</td>", StringComparison.Ordinal) &&
                    sourceHtmlReport.Contains("CrossFileHelper.cs", StringComparison.Ordinal) &&
                    sourceHtmlReport.Contains("Line 16", StringComparison.Ordinal) &&
                    sourceHtmlReport.Contains("interprocedural AST flow trace", StringComparison.Ordinal),
                "HTML source findings omitted confidence, sink-file attribution or source-to-sink evidence.");
            Require(htmlReport.Contains("UMVEIL / STATIC INSPECTION REPORT", StringComparison.Ordinal),
                "HTML report header was not generated.");
            Require(htmlReport.Contains("Unsafe path", StringComparison.Ordinal) &&
                    htmlReport.Contains("nested/inner.zip!/inside.txt", StringComparison.Ordinal),
                "HTML report did not include archive path warnings and nested entries.");
            string peHtmlReport = reportExporter.CreateHtml(nativeCodeResult);
            Require(peHtmlReport.Contains("<h2>Embedded strings</h2>", StringComparison.Ordinal),
                "HTML report did not include extracted binary strings.");
            Require(peHtmlReport.Contains("<h2>PE sections</h2>", StringComparison.Ordinal) &&
                    peHtmlReport.Contains("<h2>PE structural review</h2>", StringComparison.Ordinal) &&
                    peHtmlReport.Contains("<h2>PE imports</h2>", StringComparison.Ordinal) &&
                    peHtmlReport.Contains("<h2>PE exports</h2>", StringComparison.Ordinal),
                "HTML report did not include PE sections, structural review, imports and exports.");
            string javaHtmlReport = reportExporter.CreateHtml(javaClassResult);
            Require(javaHtmlReport.Contains("<h2>Java class metadata</h2>", StringComparison.Ordinal) &&
                    javaHtmlReport.Contains("<th>Reachable</th>", StringComparison.Ordinal) &&
                    javaHtmlReport.Contains("<h2>Java methods and bytecode</h2>", StringComparison.Ordinal) &&
                    javaHtmlReport.Contains("<h2>Java same-class symbolic call graph</h2>", StringComparison.Ordinal) &&
                    javaHtmlReport.Contains("callHelper", StringComparison.Ordinal) &&
                    javaHtmlReport.Contains("example.Sample", StringComparison.Ordinal),
                "HTML report did not include Java class structure and methods.");
            string elfHtmlReport = reportExporter.CreateHtml(elf64Result);
            Require(elfHtmlReport.Contains("<h2>ELF metadata</h2>", StringComparison.Ordinal) &&
                    elfHtmlReport.Contains("<h2>ELF sections</h2>", StringComparison.Ordinal) &&
                    elfHtmlReport.Contains("<h2>ELF program headers</h2>", StringComparison.Ordinal) &&
                    elfHtmlReport.Contains("<h2>ELF dependencies</h2>", StringComparison.Ordinal) &&
                    elfHtmlReport.Contains("<h2>ELF dynamic symbols</h2>", StringComparison.Ordinal) &&
                    elfHtmlReport.Contains("libsample.so", StringComparison.Ordinal) &&
                    elfHtmlReport.Contains("sample_entry", StringComparison.Ordinal) &&
                    elfHtmlReport.Contains("<h2>ELF structural review</h2>", StringComparison.Ordinal),
                "HTML report did not include ELF metadata, dependencies, symbols and structural review.");

            string machOHtmlReport = reportExporter.CreateHtml(machO64Result);
            Require(machOHtmlReport.Contains("<h2>Mach-O metadata</h2>", StringComparison.Ordinal) &&
                    machOHtmlReport.Contains("libSystem.B.dylib", StringComparison.Ordinal) &&
                    machOHtmlReport.Contains("__TEXT", StringComparison.Ordinal) &&
                    machOHtmlReport.Contains("__text", StringComparison.Ordinal),
                "HTML report did not include Mach-O slices, load commands, segments and sections.");

            // Deterministic mutation smoke corpus: preserve each format signature while
            // mutating bounded structural fields. This is not a substitute for coverage-guided fuzzing.
            var mutationRandom = new Random(0x554D564C);
            var mutationSeeds = new (string Name, byte[] Bytes, int SignatureLength)[]
            {
                ("pe", BuildNativePeSample(), 2),
                ("elf", BuildElf64Sample(), 4),
                ("macho", BuildMachO64Sample(0x01000007), 4),
                ("java", BuildJavaClassSample(), 4),
                ("pyc", BuildPycMarshalSample(), 16),
                ("zip", File.ReadAllBytes(jarPath), 4)
            };
            for (int sampleIndex = 0; sampleIndex < 300; sampleIndex++)
            {
                var seed = mutationSeeds[sampleIndex % mutationSeeds.Length];
                byte[] mutated = (byte[])seed.Bytes.Clone();
                int mutationCount = 1 + mutationRandom.Next(4);
                for (int mutation = 0; mutation < mutationCount && mutated.Length > seed.SignatureLength; mutation++)
                {
                    int offset = mutationRandom.Next(seed.SignatureLength, mutated.Length);
                    mutated[offset] = (byte)mutationRandom.Next(256);
                }

                string mutatedPath = Path.Combine(tempDirectory, $"mutation-{seed.Name}-{sampleIndex:D2}.{seed.Name switch
                {
                    "pe" => "exe",
                    "elf" => "elf",
                    "macho" => "macho",
                    "java" => "class",
                    "zip" => "zip",
                    _ => "pyc"
                }}");
                await File.WriteAllBytesAsync(mutatedPath, mutated);
                _ = await analyzer.AnalyzeAsync(mutatedPath);
            }

            Console.WriteLine("PASS: Deterministic 300-case malformed-input mutation smoke corpus (PE/ELF/Mach-O/JVM/pyc/ZIP) completed without parser exceptions.");
            Console.WriteLine("PASS: Source heuristics report evidence for risky code patterns.");
            Console.WriteLine("PASS: ZIP/JAR/APK listing, unsafe paths, and bounded Java class parsing from nested JAR entries.");
            Console.WriteLine("PASS: Classic ZIP and ZIP64 entry-count preflight rejects oversized root and nested archives before central-directory materialization.");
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

    private static byte[] BuildElf32LittleEndianX86Sample()
    {
        byte[] bytes = new byte[0x200];
        bytes[0] = 0x7F;
        bytes[1] = (byte)'E';
        bytes[2] = (byte)'L';
        bytes[3] = (byte)'F';
        bytes[4] = 1; // ELF32
        bytes[5] = 1; // Little-endian
        bytes[6] = 1; // Current ELF version

        WriteUInt16(bytes, 16, 2); // ET_EXEC
        WriteUInt16(bytes, 18, 3); // EM_386
        WriteUInt32(bytes, 20, 1);
        WriteUInt32(bytes, 24, 0x08048080);
        WriteUInt32(bytes, 28, 52);
        WriteUInt32(bytes, 32, 0);
        WriteUInt32(bytes, 36, 0);
        WriteUInt16(bytes, 40, 52);
        WriteUInt16(bytes, 42, 32);
        WriteUInt16(bytes, 44, 1);
        WriteUInt16(bytes, 46, 40);
        WriteUInt16(bytes, 48, 0);
        WriteUInt16(bytes, 50, 0);

        // One executable PT_LOAD maps RVA 0x08048000 to file offset 0x100.
        WriteUInt32(bytes, 52, 1); // PT_LOAD
        WriteUInt32(bytes, 56, 0x100);
        WriteUInt32(bytes, 60, 0x08048000);
        WriteUInt32(bytes, 64, 0x08048000);
        WriteUInt32(bytes, 68, 0x100);
        WriteUInt32(bytes, 72, 0x100);
        WriteUInt32(bytes, 76, 5); // PF_R | PF_X
        WriteUInt32(bytes, 80, 0x1000);

        // Small x86 entry-point instruction sequence: mov eax, 42; ret.
        bytes[0x180] = 0xB8;
        bytes[0x181] = 0x2A;
        bytes[0x182] = 0x00;
        bytes[0x183] = 0x00;
        bytes[0x184] = 0x00;
        bytes[0x185] = 0xC3;
        return bytes;
    }

    private static byte[] BuildElf64StaticSymtabSample()
    {
        byte[] source = BuildElf64Sample();
        byte[] bytes = new byte[0x600];
        source.CopyTo(bytes, 0);
        // Keep the static-symbol test independent from .dynsym and PT_DYNAMIC.
        WriteUInt32(bytes, 176, 0); // PT_NULL instead of PT_DYNAMIC.

        // Expand the .text range to include a second local function at 0x400060.
        WriteUInt64(bytes, 0x1E0, 0x30);
        bytes[0x160] = 0xBA; // mov edx, 7
        bytes[0x161] = 0x07;
        bytes[0x162] = 0x00;
        bytes[0x163] = 0x00;
        bytes[0x164] = 0x00;
        bytes[0x165] = 0xC3; // ret

        const string sectionNames = "\0.text\0.shstrtab\0.strtab\0.symtab\0";
        const string symbolNames = "\0local_helper\0";
        WriteAscii(bytes, 0x400, sectionNames);
        WriteAscii(bytes, 0x430, symbolNames);

        // ELF64 symbol table: null entry followed by a local/global STT_FUNC symbol.
        WriteUInt32(bytes, 0x458, 1);       // st_name
        bytes[0x45C] = 0x12;                // STB_GLOBAL | STT_FUNC
        WriteUInt16(bytes, 0x45E, 1);       // shndx = .text
        WriteUInt64(bytes, 0x460, 0x400060);
        WriteUInt64(bytes, 0x468, 16);

        // Move the section header table to a bounded region after the mapped load segment.
        WriteUInt64(bytes, 40, 0x480);
        WriteUInt16(bytes, 60, 5);
        WriteUInt16(bytes, 62, 2);

        // Section 1: executable .text.
        WriteUInt32(bytes, 0x4C0, 1);
        WriteUInt32(bytes, 0x4C4, 1); // SHT_PROGBITS
        WriteUInt64(bytes, 0x4C8, 0x6); // SHF_ALLOC | SHF_EXECINSTR
        WriteUInt64(bytes, 0x4D0, 0x400040);
        WriteUInt64(bytes, 0x4D8, 0x140);
        WriteUInt64(bytes, 0x4E0, 0x30);
        WriteUInt64(bytes, 0x4F0, 16);

        // Section 2: .shstrtab.
        WriteUInt32(bytes, 0x500, 7);
        WriteUInt32(bytes, 0x504, 3); // SHT_STRTAB
        WriteUInt64(bytes, 0x518, 0x400);
        WriteUInt64(bytes, 0x520, (ulong)System.Text.Encoding.ASCII.GetByteCount(sectionNames));
        WriteUInt64(bytes, 0x530, 1);

        // Section 3: .strtab.
        WriteUInt32(bytes, 0x540, 17);
        WriteUInt32(bytes, 0x544, 3);
        WriteUInt64(bytes, 0x558, 0x430);
        WriteUInt64(bytes, 0x560, (ulong)System.Text.Encoding.ASCII.GetByteCount(symbolNames));
        WriteUInt64(bytes, 0x570, 1);

        // Section 4: .symtab linked to section 3 (.strtab).
        WriteUInt32(bytes, 0x580, 25);
        WriteUInt32(bytes, 0x584, 2); // SHT_SYMTAB
        WriteUInt64(bytes, 0x598, 0x440);
        WriteUInt64(bytes, 0x5A0, 48);
        WriteUInt32(bytes, 0x5A8, 3); // sh_link
        WriteUInt32(bytes, 0x5AC, 1); // sh_info: one local symbol before the global function
        WriteUInt64(bytes, 0x5B0, 8);
        WriteUInt64(bytes, 0x5B8, 24);
        return bytes;
    }

    private static byte[] BuildElf64Sample()
    {
        byte[] bytes = new byte[0x480];
        bytes[0] = 0x7F;
        bytes[1] = (byte)'E';
        bytes[2] = (byte)'L';
        bytes[3] = (byte)'F';
        bytes[4] = 2; // ELF64
        bytes[5] = 1; // Little-endian
        bytes[6] = 1; // Current ELF version
        bytes[7] = 3; // Linux OS ABI

        WriteUInt16(bytes, 16, 2); // ET_EXEC
        WriteUInt16(bytes, 18, 62); // x86-64
        WriteUInt32(bytes, 20, 1);
        WriteUInt64(bytes, 24, 0x0000000000400040);
        WriteUInt64(bytes, 32, 64);
        WriteUInt64(bytes, 40, 0x180);
        WriteUInt32(bytes, 48, 0);
        WriteUInt16(bytes, 52, 64);
        WriteUInt16(bytes, 54, 56);
        WriteUInt16(bytes, 56, 3);
        WriteUInt16(bytes, 58, 64);
        WriteUInt16(bytes, 60, 3);
        WriteUInt16(bytes, 62, 2);

        // PT_LOAD: R|W|X, with the entry point inside its executable virtual range.
        WriteUInt32(bytes, 64, 1);
        WriteUInt32(bytes, 68, 7);
        WriteUInt64(bytes, 72, 0x100);
        WriteUInt64(bytes, 80, 0x400000);
        WriteUInt64(bytes, 88, 0x400000);
        WriteUInt64(bytes, 96, 0x380);
        WriteUInt64(bytes, 104, 0x380);
        WriteUInt64(bytes, 112, 0x1000);

        // PT_GNU_STACK explicitly requests execute permission.
        WriteUInt32(bytes, 120, 0x6474E551);
        WriteUInt32(bytes, 124, 7);
        WriteUInt64(bytes, 128, 0);
        WriteUInt64(bytes, 136, 0);
        WriteUInt64(bytes, 144, 0);
        WriteUInt64(bytes, 152, 0);
        WriteUInt64(bytes, 160, 0);
        WriteUInt64(bytes, 168, 16);

        // PT_DYNAMIC at file offset 0x300, backed by the PT_LOAD mapping.
        WriteUInt32(bytes, 176, 2);
        WriteUInt32(bytes, 180, 4);
        WriteUInt64(bytes, 184, 0x300);
        WriteUInt64(bytes, 192, 0x400200);
        WriteUInt64(bytes, 200, 0x400200);
        WriteUInt64(bytes, 208, 7 * 16);
        WriteUInt64(bytes, 216, 7 * 16);
        WriteUInt64(bytes, 224, 8);

        // Dynamic table: DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SYMTAB, DT_SYMENT, DT_HASH and DT_NULL.
        WriteUInt64(bytes, 0x300, 1); WriteUInt64(bytes, 0x308, 1);
        WriteUInt64(bytes, 0x310, 5); WriteUInt64(bytes, 0x318, 0x400280);
        WriteUInt64(bytes, 0x320, 10); WriteUInt64(bytes, 0x328, 27);
        WriteUInt64(bytes, 0x330, 6); WriteUInt64(bytes, 0x338, 0x4002A0);
        WriteUInt64(bytes, 0x340, 11); WriteUInt64(bytes, 0x348, 24);
        WriteUInt64(bytes, 0x350, 4); WriteUInt64(bytes, 0x358, 0x4002E0);
        WriteUInt64(bytes, 0x360, 0); WriteUInt64(bytes, 0x368, 0);

        // Dynamic string table and two ELF64 symbols (null + exported function).
        WriteAscii(bytes, 0x380, "\0libsample.so\0sample_entry\0");
        WriteUInt32(bytes, 0x3B8, 14);
        bytes[0x3BC] = 0x12; // GLOBAL | FUNC
        WriteUInt16(bytes, 0x3BE, 1);
        WriteUInt64(bytes, 0x3C0, 0x400040);
        WriteUInt64(bytes, 0x3C8, 16);
        WriteUInt32(bytes, 0x3E0, 1); // DT_HASH nbucket
        WriteUInt32(bytes, 0x3E4, 2); // DT_HASH nchain (symbol count)

        // Small x86-64 entry-point instruction sequence: mov eax, 42; ret.
        bytes[0x140] = 0xB8;
        bytes[0x141] = 0x2A;
        bytes[0x142] = 0x00;
        bytes[0x143] = 0x00;
        bytes[0x144] = 0x00;
        bytes[0x145] = 0xC3;

        // Section-name string table.
        WriteAscii(bytes, 0x160, "\0.text\0.shstrtab\0");

        // Section 1: executable .text.
        WriteUInt32(bytes, 0x1C0, 1);
        WriteUInt32(bytes, 0x1C4, 1);
        WriteUInt64(bytes, 0x1C8, 0x6); // SHF_ALLOC | SHF_EXECINSTR
        WriteUInt64(bytes, 0x1D0, 0x400040);
        WriteUInt64(bytes, 0x1D8, 0x140);
        WriteUInt64(bytes, 0x1E0, 0x10);
        WriteUInt64(bytes, 0x1F0, 16);

        // Section 2: .shstrtab.
        WriteUInt32(bytes, 0x200, 7);
        WriteUInt32(bytes, 0x204, 3); // SHT_STRTAB
        WriteUInt64(bytes, 0x218, 0x160);
        WriteUInt64(bytes, 0x220, 17);
        WriteUInt64(bytes, 0x230, 1);
        return bytes;
    }

    private static byte[] BuildElf64SectionlessDynamicRelocationSample()
    {
        byte[] bytes = BuildElf64Sample();

        // Remove section headers: dynamic relocations must remain discoverable via PT_DYNAMIC.
        WriteUInt64(bytes, 40, 0);
        WriteUInt16(bytes, 58, 0);
        WriteUInt16(bytes, 60, 0);
        WriteUInt16(bytes, 62, 0);

        // Expand PT_DYNAMIC from 7 to 10 entries.
        WriteUInt64(bytes, 208, 10 * 16);
        WriteUInt64(bytes, 216, 10 * 16);

        // Dynamic tags: NEEDED, STRTAB, STRSZ, SYMTAB, SYMENT, HASH,
        // RELA, RELASZ, RELAENT, NULL.
        WriteUInt64(bytes, 0x300, 1);  WriteUInt64(bytes, 0x308, 1);
        WriteUInt64(bytes, 0x310, 5);  WriteUInt64(bytes, 0x318, 0x4002C0);
        WriteUInt64(bytes, 0x320, 10); WriteUInt64(bytes, 0x328, 27);
        WriteUInt64(bytes, 0x330, 6);  WriteUInt64(bytes, 0x338, 0x400300);
        WriteUInt64(bytes, 0x340, 11); WriteUInt64(bytes, 0x348, 24);
        WriteUInt64(bytes, 0x350, 4);  WriteUInt64(bytes, 0x358, 0x400340);
        WriteUInt64(bytes, 0x360, 7);  WriteUInt64(bytes, 0x368, 0x400350);
        WriteUInt64(bytes, 0x370, 8);  WriteUInt64(bytes, 0x378, 24);
        WriteUInt64(bytes, 0x380, 9);  WriteUInt64(bytes, 0x388, 24);
        WriteUInt64(bytes, 0x390, 0);  WriteUInt64(bytes, 0x398, 0);

        // Dynamic strings, null + one global function symbol, and SysV hash header.
        WriteAscii(bytes, 0x3C0, "\0libsample.so\0sample_entry\0");
        WriteUInt32(bytes, 0x418, 14);
        bytes[0x41C] = 0x12; // GLOBAL | FUNC
        WriteUInt16(bytes, 0x41E, 1);
        WriteUInt64(bytes, 0x420, 0x400040);
        WriteUInt64(bytes, 0x428, 16);
        WriteUInt32(bytes, 0x440, 1); // DT_HASH nbucket
        WriteUInt32(bytes, 0x444, 2); // DT_HASH nchain

        // One ELF64 RELA entry referencing dynamic symbol #1.
        WriteUInt64(bytes, 0x450, 0x400060);
        WriteUInt64(bytes, 0x458, (1UL << 32) | 2UL);
        WriteUInt64(bytes, 0x460, unchecked((ulong)(long)-8));
        return bytes;
    }

    private static byte[] BuildElf64RelocationSample()
    {
        byte[] bytes = new byte[0x500];
        bytes[0] = 0x7F;
        bytes[1] = (byte)'E';
        bytes[2] = (byte)'L';
        bytes[3] = (byte)'F';
        bytes[4] = 2; // ELF64
        bytes[5] = 1; // Little-endian
        bytes[6] = 1; // Current ELF version

        WriteUInt16(bytes, 16, 1); // ET_REL
        WriteUInt16(bytes, 18, 62); // x86-64
        WriteUInt32(bytes, 20, 1);
        WriteUInt64(bytes, 40, 0x300); // section-header table
        WriteUInt16(bytes, 52, 64);
        WriteUInt16(bytes, 58, 64);
        WriteUInt16(bytes, 60, 6);
        WriteUInt16(bytes, 62, 5);

        // Section contents: .text, .symtab, .strtab, .rela.text and .shstrtab.
        WriteAscii(bytes, 0x100, "sample text section");
        WriteUInt32(bytes, 0x178, 1); // symbol #1 name -> "foo"
        bytes[0x17C] = 0x12; // STB_GLOBAL | STT_FUNC
        WriteUInt16(bytes, 0x17E, 1); // .text section index
        WriteUInt64(bytes, 0x180, 0);
        WriteUInt64(bytes, 0x188, 4);
        WriteAscii(bytes, 0x1C0, "\0foo\0");
        
        byte[] sectionNames = System.Text.Encoding.ASCII.GetBytes("\0.text\0.symtab\0.strtab\0.rela.text\0.shstrtab\0");
        sectionNames.CopyTo(bytes, 0x1D0);

        const int sectionHeader = 0x300;
        // [0] SHT_NULL remains zeroed.

        // [1] .text (SHT_PROGBITS)
        WriteUInt32(bytes, sectionHeader + 64, 1);
        WriteUInt32(bytes, sectionHeader + 68, 1);
        WriteUInt64(bytes, sectionHeader + 64 + 8, 0x6); // SHF_ALLOC | SHF_EXECINSTR
        WriteUInt64(bytes, sectionHeader + 64 + 24, 0x100);
        WriteUInt64(bytes, sectionHeader + 64 + 32, 0x20);
        WriteUInt64(bytes, sectionHeader + 64 + 48, 16);

        // [2] .symtab (SHT_SYMTAB), linked to [3] .strtab.
        WriteUInt32(bytes, sectionHeader + 128, 7);
        WriteUInt32(bytes, sectionHeader + 132, 2);
        WriteUInt64(bytes, sectionHeader + 128 + 24, 0x160);
        WriteUInt64(bytes, sectionHeader + 128 + 32, 48);
        WriteUInt32(bytes, sectionHeader + 128 + 40, 3); // sh_link
        WriteUInt32(bytes, sectionHeader + 128 + 44, 1); // first non-local symbol
        WriteUInt64(bytes, sectionHeader + 128 + 48, 8);
        WriteUInt64(bytes, sectionHeader + 128 + 56, 24);

        // [3] .strtab
        WriteUInt32(bytes, sectionHeader + 192, 15);
        WriteUInt32(bytes, sectionHeader + 196, 3);
        WriteUInt64(bytes, sectionHeader + 192 + 24, 0x1C0);
        WriteUInt64(bytes, sectionHeader + 192 + 32, 5);
        WriteUInt64(bytes, sectionHeader + 192 + 48, 1);

        // [4] .rela.text (SHT_RELA), linked to [2] .symtab, targeting [1] .text.
        WriteUInt32(bytes, sectionHeader + 256, 23);
        WriteUInt32(bytes, sectionHeader + 260, 4);
        WriteUInt64(bytes, sectionHeader + 256 + 24, 0x1A0);
        WriteUInt64(bytes, sectionHeader + 256 + 32, 24);
        WriteUInt32(bytes, sectionHeader + 256 + 40, 2); // sh_link
        WriteUInt32(bytes, sectionHeader + 256 + 44, 1); // sh_info
        WriteUInt64(bytes, sectionHeader + 256 + 48, 8);
        WriteUInt64(bytes, sectionHeader + 256 + 56, 24);

        // [5] .shstrtab
        WriteUInt32(bytes, sectionHeader + 320, 34);
        WriteUInt32(bytes, sectionHeader + 324, 3);
        WriteUInt64(bytes, sectionHeader + 320 + 24, 0x1D0);
        WriteUInt64(bytes, sectionHeader + 320 + 32, (ulong)sectionNames.Length);
        WriteUInt64(bytes, sectionHeader + 320 + 48, 1);

        // Correct the relocation record placement after table data has been laid out.
        WriteUInt64(bytes, 0x1A0, 4);
        WriteUInt64(bytes, 0x1A8, (1UL << 32) | 2UL);
        WriteUInt64(bytes, 0x1B0, unchecked((ulong)(long)-4));
        return bytes;
    }

    private static byte[] BuildElf64ExtendedNumberingSample()
    {
        const int programHeaderCount = 0xFFFF;
        const int sectionHeaderCount = 0xFF01;
        const int programHeaderOffset = 64;
        const int programHeaderEntrySize = 56;
        const int sectionHeaderEntrySize = 64;
        int sectionHeaderOffset = checked(programHeaderOffset + programHeaderCount * programHeaderEntrySize);
        int sectionNameDataOffset = checked(sectionHeaderOffset + sectionHeaderCount * sectionHeaderEntrySize);
        byte[] sectionNameBytes = System.Text.Encoding.ASCII.GetBytes("\0.text\0");
        int fileLength = checked(sectionNameDataOffset + sectionNameBytes.Length);
        byte[] bytes = new byte[fileLength];

        bytes[0] = 0x7F;
        bytes[1] = (byte)'E';
        bytes[2] = (byte)'L';
        bytes[3] = (byte)'F';
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;

        WriteUInt16(bytes, 16, 2);
        WriteUInt16(bytes, 18, 62);
        WriteUInt32(bytes, 20, 1);
        WriteUInt64(bytes, 32, programHeaderOffset);
        WriteUInt64(bytes, 40, (ulong)sectionHeaderOffset);
        WriteUInt16(bytes, 52, 64);
        WriteUInt16(bytes, 54, programHeaderEntrySize);
        WriteUInt16(bytes, 56, ushort.MaxValue);
        WriteUInt16(bytes, 58, sectionHeaderEntrySize);
        WriteUInt16(bytes, 60, 0);
        WriteUInt16(bytes, 62, ushort.MaxValue);

        // Extended values live in section header zero: sh_size, sh_link and sh_info.
        WriteUInt64(bytes, sectionHeaderOffset + 32, sectionHeaderCount);
        WriteUInt32(bytes, sectionHeaderOffset + 40, 0xFF00);
        WriteUInt32(bytes, sectionHeaderOffset + 44, programHeaderCount);

        // Keep section zero null, make the other entries ordinary PROGBITS,
        // and place the string table at index 0xFF00 (outside the display cap).
        for (int sectionIndex = 1; sectionIndex < sectionHeaderCount; sectionIndex++)
            WriteUInt32(bytes, sectionHeaderOffset + sectionIndex * sectionHeaderEntrySize + 4, 1);

        int textSectionHeader = sectionHeaderOffset + sectionHeaderEntrySize;
        WriteUInt32(bytes, textSectionHeader, 1);

        int stringTableHeader = sectionHeaderOffset + 0xFF00 * sectionHeaderEntrySize;
        WriteUInt32(bytes, stringTableHeader + 4, 3); // SHT_STRTAB
        WriteUInt64(bytes, stringTableHeader + 24, (ulong)sectionNameDataOffset);
        WriteUInt64(bytes, stringTableHeader + 32, (ulong)sectionNameBytes.Length);
        WriteUInt64(bytes, stringTableHeader + 48, 1);
        sectionNameBytes.CopyTo(bytes, sectionNameDataOffset);
        return bytes;
    }

    private static byte[] BuildElf32BigEndianExtendedProgramHeadersSample()
    {
        const int programHeaderCount = 0xFFFF;
        const int programHeaderOffset = 52;
        const int programHeaderEntrySize = 32;
        const int sectionHeaderEntrySize = 40;
        int sectionHeaderOffset = checked(programHeaderOffset + programHeaderCount * programHeaderEntrySize);
        byte[] bytes = new byte[checked(sectionHeaderOffset + sectionHeaderEntrySize)];

        bytes[0] = 0x7F;
        bytes[1] = (byte)'E';
        bytes[2] = (byte)'L';
        bytes[3] = (byte)'F';
        bytes[4] = 1;
        bytes[5] = 2;
        bytes[6] = 1;

        WriteUInt16BigEndian(bytes, 16, 3);
        WriteUInt16BigEndian(bytes, 18, 40);
        WriteUInt32BigEndian(bytes, 20, 1);
        WriteUInt32BigEndian(bytes, 24, 0x1000);
        WriteUInt32BigEndian(bytes, 28, programHeaderOffset);
        WriteUInt32BigEndian(bytes, 32, checked((uint)sectionHeaderOffset));
        WriteUInt16BigEndian(bytes, 40, 52);
        WriteUInt16BigEndian(bytes, 42, programHeaderEntrySize);
        WriteUInt16BigEndian(bytes, 44, ushort.MaxValue);
        WriteUInt16BigEndian(bytes, 46, sectionHeaderEntrySize);
        WriteUInt16BigEndian(bytes, 48, 1);
        WriteUInt16BigEndian(bytes, 50, 0);

        // In ELF32, section header zero's big-endian sh_info contains e_phnum.
        WriteUInt32BigEndian(bytes, sectionHeaderOffset + 28, programHeaderCount);
        return bytes;
    }

    private static byte[] BuildElf32BigEndianSample()
    {
        byte[] bytes = new byte[52];
        bytes[0] = 0x7F;
        bytes[1] = (byte)'E';
        bytes[2] = (byte)'L';
        bytes[3] = (byte)'F';
        bytes[4] = 1; // ELF32
        bytes[5] = 2; // Big-endian
        bytes[6] = 1;

        WriteUInt16BigEndian(bytes, 16, 3); // ET_DYN
        WriteUInt16BigEndian(bytes, 18, 40); // ARM
        WriteUInt32BigEndian(bytes, 20, 1);
        WriteUInt32BigEndian(bytes, 24, 0x1000);
        WriteUInt32BigEndian(bytes, 28, 0);
        WriteUInt32BigEndian(bytes, 32, 0);
        WriteUInt32BigEndian(bytes, 36, 0);
        WriteUInt16BigEndian(bytes, 40, 52);
        WriteUInt16BigEndian(bytes, 42, 32);
        WriteUInt16BigEndian(bytes, 44, 0);
        WriteUInt16BigEndian(bytes, 46, 40);
        WriteUInt16BigEndian(bytes, 48, 0);
        WriteUInt16BigEndian(bytes, 50, 0);
        return bytes;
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

    private static byte[] BuildManagedPeSample()
    {
        byte[] bytes = BuildNativePeSample();
        const int optional = 0x98;
        const int cliDirectory = optional + 112 + (14 * 8);
        WriteUInt32(bytes, cliDirectory, 0x1280);
        WriteUInt32(bytes, cliDirectory + 4, 0x48);

        // IMAGE_COR20_HEADER at RVA 0x1280 / file offset 0x480.
        const int cliHeader = 0x480;
        WriteUInt32(bytes, cliHeader, 0x48);
        WriteUInt16(bytes, cliHeader + 4, 2);
        WriteUInt16(bytes, cliHeader + 6, 5);
        WriteUInt32(bytes, cliHeader + 8, 0x12C0);
        WriteUInt32(bytes, cliHeader + 12, 0x60);
        WriteUInt32(bytes, cliHeader + 16, 1);

        // Bounded metadata root with a valid #~ tables stream and #Strings heap.
        const int metadata = 0x4C0;
        WriteUInt32(bytes, metadata, 0x424A5342);
        WriteUInt16(bytes, metadata + 4, 1);
        WriteUInt16(bytes, metadata + 6, 1);
        WriteUInt32(bytes, metadata + 8, 0);
        WriteUInt32(bytes, metadata + 12, 12);
        WriteAscii(bytes, metadata + 16, "v4.0.30319");
        bytes[metadata + 26] = 0;
        WriteUInt16(bytes, metadata + 28, 0);
        WriteUInt16(bytes, metadata + 30, 2);
        WriteUInt32(bytes, metadata + 32, 0x40);
        WriteUInt32(bytes, metadata + 36, 0x18);
        WriteAscii(bytes, metadata + 40, "#~");
        WriteUInt32(bytes, metadata + 44, 0x58);
        WriteUInt32(bytes, metadata + 48, 0x08);
        WriteAscii(bytes, metadata + 52, "#Strings");
        bytes[metadata + 60] = 0;
        return bytes;
    }

    private static byte[] BuildPeWithVirtualOnlySectionOverlap()
    {
        byte[] bytes = BuildNativePeSample();
        WriteUInt16(bytes, 0x86, 2);

        const int secondSection = 0x188 + 40;
        WriteAscii(bytes, secondSection, ".bss");
        WriteUInt32(bytes, secondSection + 8, 0x200); // VirtualSize
        WriteUInt32(bytes, secondSection + 12, 0x1100); // Overlaps .rdata in virtual memory
        WriteUInt32(bytes, secondSection + 16, 0); // No file-backed data
        WriteUInt32(bytes, secondSection + 20, 0);
        WriteUInt32(bytes, secondSection + 36, 0xC0000080); // Read/write, uninitialized data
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

        // sub rsp, 28h; add rsp, 28h; test eax,eax; je RVA 0x1014; call RVA 0x1020; ret
        // The conditional target and call target must appear in different reference sections.
        bytes[0x200] = 0x48;
        bytes[0x201] = 0x83;
        bytes[0x202] = 0xEC;
        bytes[0x203] = 0x28;
        bytes[0x204] = 0x48;
        bytes[0x205] = 0x83;
        bytes[0x206] = 0xC4;
        bytes[0x207] = 0x28;
        bytes[0x208] = 0x85;
        bytes[0x209] = 0xC0;
        bytes[0x20A] = 0x74;
        bytes[0x20B] = 0x08;
        bytes[0x20C] = 0xE8;
        bytes[0x20D] = 0x0F;
        bytes[0x20E] = 0x00;
        bytes[0x20F] = 0x00;
        bytes[0x210] = 0x00;
        bytes[0x211] = 0xC3;
        bytes[0x214] = 0xC3;
        bytes[0x220] = 0xC3;
        return bytes;
    }

    private static byte[] BuildNativePeRuntimeFunctionSample(
        bool includeUnreachableFirstFunction = false,
        bool includeIndirectBranchFirstFunction = false)
    {
        byte[] bytes = BuildNativePeCodeSample();
        Array.Resize(ref bytes, 0x500);
        WriteUInt16(bytes, 0x86, 2);

        // IMAGE_DIRECTORY_ENTRY_EXCEPTION (index 3) -> .pdata / RVA 0x2000.
        WriteUInt32(bytes, 0x98 + 112 + 3 * 8, 0x2000);
        WriteUInt32(bytes, 0x98 + 112 + 3 * 8 + 4, 24);

        const int pdata = 0x188 + 40;
        WriteAscii(bytes, pdata, ".pdata");
        WriteUInt32(bytes, pdata + 8, 0x100);
        WriteUInt32(bytes, pdata + 12, 0x2000);
        WriteUInt32(bytes, pdata + 16, 0x100);
        WriteUInt32(bytes, pdata + 20, 0x300);
        WriteUInt32(bytes, pdata + 36, 0x40000040);

        // Two bounded x64 RUNTIME_FUNCTION records: BeginAddress, EndAddress, UnwindInfoAddress.
        WriteUInt32(bytes, 0x300, 0x1040);
        WriteUInt32(bytes, 0x304, includeUnreachableFirstFunction ? 0x1044u :
            includeIndirectBranchFirstFunction ? 0x1043u : 0x1046u);
        WriteUInt32(bytes, 0x308, 0x2020);
        WriteUInt32(bytes, 0x30C, 0x1080);
        WriteUInt32(bytes, 0x310, 0x1083);
        WriteUInt32(bytes, 0x314, 0x2028);

        // Small UNWIND_INFO headers (version 1, no unwind codes).
        bytes[0x320] = 1;
        bytes[0x328] = 1;

        // Private function at RVA 0x1040: default calls RVA 0x1080; alternate
        // fixtures cover post-RET bytes and an unresolved indirect jump.
        if (includeUnreachableFirstFunction)
        {
            bytes[0x240] = 0xC3; bytes[0x241] = 0x90;
            bytes[0x242] = 0x90; bytes[0x243] = 0xC3;
        }
        else if (includeIndirectBranchFirstFunction)
        {
            bytes[0x240] = 0xFF; bytes[0x241] = 0xE0; bytes[0x242] = 0xC3; // jmp rax; ret
        }
        else
        {
            bytes[0x240] = 0xE8; bytes[0x241] = 0x3B;
            bytes[0x242] = 0; bytes[0x243] = 0; bytes[0x244] = 0; bytes[0x245] = 0xC3;
        }
        bytes[0x280] = 0x31; bytes[0x281] = 0xC0; bytes[0x282] = 0xC3;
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

    private static byte[] BuildPycControlFlowSample(bool malformedExceptionTable = false, bool includeUnreachableBlock = false)
    {
        var bytes = new List<byte>();
        void U1(byte value) => bytes.Add(value);
        void I4(int value)
        {
            Span<byte> data = stackalloc byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(data, value);
            bytes.AddRange(data.ToArray());
        }
        void Raw(byte[] value) => bytes.AddRange(value);
        void MarshalBytes(byte[] value)
        {
            U1((byte)'s'); I4(value.Length); Raw(value);
        }
        void ShortAscii(string value)
        {
            byte[] data = System.Text.Encoding.ASCII.GetBytes(value);
            U1((byte)'z'); U1(checked((byte)data.Length)); Raw(data);
        }

        Span<byte> header = stackalloc byte[16];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(header[..2], 3495);
        header[2] = 0x0D; header[3] = 0x0A;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header[4..8], 0);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header[8..12], 1_700_000_000);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header[12..16], 64);
        Raw(header.ToArray());

        U1(0xE3); // TYPE_CODE | FLAG_REF
        I4(0); I4(0); I4(0); I4(2); I4(0);
        MarshalBytes(includeUnreachableBlock
            ? [151, 0, 83, 0, 100, 0, 83, 0] // RESUME; RETURN_VALUE; LOAD_CONST; RETURN_VALUE
            : [151, 0, 116, 1, 166, 0, 171, 0, 114, 2, 100, 0, 110, 1, 100, 0, 83, 0,
                35, 0, 1, 0, 89, 0, 100, 0, 83, 0]);
        U1((byte)'('); I4(1); // co_consts
        U1((byte)'i'); I4(42);
        U1((byte)')'); U1(1); // co_names
        ShortAscii("print");
        U1((byte)')'); U1(0); // co_localsplusnames
        MarshalBytes([]); // co_localspluskinds
        ShortAscii("calls.py");
        ShortAscii("module");
        ShortAscii("module");
        I4(1);
        MarshalBytes([]); // co_linetable
        MarshalBytes(includeUnreachableBlock
            ? []
            : malformedExceptionTable
                ? [0x01, 0x04, 0x09, 0x00]
                : [0x81, 0x04, 0x09, 0x03]); // protect [2, 10), jump to handler 18; depth=1, push_lasti=true
        return bytes.ToArray();
    }

    private static byte[] BuildPycMarshalSample(ushort magicNumber = 3495, byte[]? codeBytes = null)
    {
        var bytes = new List<byte>();
        void U1(byte value) => bytes.Add(value);
        void I4(int value)
        {
            Span<byte> data = stackalloc byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(data, value);
            bytes.AddRange(data.ToArray());
        }
        void Raw(byte[] value) => bytes.AddRange(value);
        void MarshalBytes(byte[] value)
        {
            U1((byte)'s'); I4(value.Length); Raw(value);
        }
        void ShortAscii(string value)
        {
            byte[] data = System.Text.Encoding.ASCII.GetBytes(value);
            U1((byte)'z'); U1(checked((byte)data.Length)); Raw(data);
        }

        // PEP 552 header: CPython 3.11 magic, timestamp-based cache, timestamp and source size.
        Span<byte> header = stackalloc byte[16];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(header[..2], magicNumber);
        header[2] = 0x0D; header[3] = 0x0A;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header[4..8], 0);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header[8..12], 1_700_000_000);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header[12..16], 42);
        Raw(header.ToArray());

        // TYPE_CODE | FLAG_REF ('c' | 0x80), CPython 3.11 marshal code-object layout.
        U1(0xE3);
        I4(0); I4(0); I4(0); I4(1); I4(0); // argcount, posonly, kwonly, stacksize, flags
        MarshalBytes(codeBytes ?? [151, 0, 100, 0, 83, 0]); // Default CPython 3.11: RESUME; LOAD_CONST; RETURN_VALUE
        U1((byte)'('); I4(2);             // co_consts tuple
        U1((byte)'i'); I4(42);
        U1((byte)'N');
        U1((byte)')'); U1(0);             // co_names
        U1((byte)')'); U1(0);             // co_localsplusnames
        MarshalBytes([]);                  // co_localspluskinds
        ShortAscii("sample.py");          // co_filename
        ShortAscii("module");             // co_name
        ShortAscii("module");             // co_qualname
        I4(1);                              // co_firstlineno
        MarshalBytes([]);                   // co_linetable
        MarshalBytes([]);                   // co_exceptiontable
        return bytes.ToArray();
    }

    private static byte[] BuildPycSample(uint flags)
    {
        byte[] bytes = new byte[17];
        // CPython 3.10 magic number in the PEP 552 four-byte little-endian signature.
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0, 2), 3439);
        bytes[2] = 0x0D;
        bytes[3] = 0x0A;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4, 4), flags);
        if ((flags & 1) == 0)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8, 4), 1_700_000_000);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(12, 4), 123);
        }
        else
        {
            for (int i = 0; i < 8; i++) bytes[8 + i] = (byte)(0xA0 + i);
        }
        // marshal TYPE_CODE ('c') with FLAG_REF (0x80).
        bytes[16] = 0xE3;
        return bytes;
    }

    private static byte[] BuildJavaCrossClassCallerSample()
    {
        var b = new List<byte>();
        void U1(byte x) => b.Add(x);
        void U2(ushort x) { b.Add((byte)(x >> 8)); b.Add((byte)x); }
        void U4(uint x) { b.Add((byte)(x >> 24)); b.Add((byte)(x >> 16)); b.Add((byte)(x >> 8)); b.Add((byte)x); }
        void Utf8(string s) { byte[] d = System.Text.Encoding.UTF8.GetBytes(s); U1(1); U2((ushort)d.Length); b.AddRange(d); }
        U4(0xCAFEBABE); U2(0); U2(61); U2(14);
        Utf8("example/Caller"); U1(7); U2(1); Utf8("java/lang/Object"); U1(7); U2(3);
        Utf8("invoke"); Utf8("()V"); Utf8("Code"); Utf8("example/Target"); U1(7); U2(8);
        Utf8("run"); Utf8("()V"); U1(12); U2(10); U2(11); U1(10); U2(9); U2(12);
        U2(0x0021); U2(2); U2(4); U2(0); U2(0); U2(1);
        U2(0x0009); U2(5); U2(6); U2(1); U2(7); U4(16);
        U2(0); U2(0); U4(4); U1(0xB8); U1(0); U1(13); U1(0xB1); U2(0); U2(0); U2(0);
        return b.ToArray();
    }

    private static byte[] BuildJavaCrossClassTargetSample()
    {
        var b = new List<byte>();
        void U1(byte x) => b.Add(x);
        void U2(ushort x) { b.Add((byte)(x >> 8)); b.Add((byte)x); }
        void U4(uint x) { b.Add((byte)(x >> 24)); b.Add((byte)(x >> 16)); b.Add((byte)(x >> 8)); b.Add((byte)x); }
        void Utf8(string s) { byte[] d = System.Text.Encoding.UTF8.GetBytes(s); U1(1); U2((ushort)d.Length); b.AddRange(d); }
        U4(0xCAFEBABE); U2(0); U2(61); U2(8);
        Utf8("example/Target"); U1(7); U2(1); Utf8("java/lang/Object"); U1(7); U2(3);
        Utf8("run"); Utf8("()V"); Utf8("Code");
        U2(0x0021); U2(2); U2(4); U2(0); U2(0); U2(1);
        U2(0x0009); U2(5); U2(6); U2(1); U2(7); U4(13);
        U2(0); U2(0); U4(1); U1(0xB1); U2(0); U2(0); U2(0);
        return b.ToArray();
    }

    private static byte[] BuildJavaClassSample(bool malformedExceptionHandler = false)
    {
        var bytes = new List<byte>();
        void U1(byte value) => bytes.Add(value);
        void U2(ushort value) { bytes.Add((byte)(value >> 8)); bytes.Add((byte)value); }
        void U4(uint value)
        {
            bytes.Add((byte)(value >> 24)); bytes.Add((byte)(value >> 16));
            bytes.Add((byte)(value >> 8)); bytes.Add((byte)value);
        }
        void Utf8(string value)
        {
            byte[] data = System.Text.Encoding.UTF8.GetBytes(value);
            U1(1); U2(checked((ushort)data.Length)); bytes.AddRange(data);
        }

        U4(0xCAFEBABE);
        U2(0); U2(61); // Java 17 class-file version
        U2(14); // constant_pool_count
        Utf8("example/Sample");       // #1
        U1(7); U2(1);                  // #2 Class
        Utf8("java/lang/Object");     // #3
        U1(7); U2(3);                  // #4 Class
        Utf8("<init>");               // #5
        Utf8("()V");                  // #6
        Utf8("Code");                 // #7
        Utf8("SourceFile");           // #8
        Utf8("Sample.java");          // #9
        Utf8("helper");               // #10
        U1(12); U2(10); U2(6);         // #11 NameAndType helper:()V
        U1(10); U2(2); U2(11);         // #12 Methodref example.Sample.helper()V
        Utf8("callHelper");           // #13

        U2(0x0021); U2(2); U2(4);      // public + super, this, super
        U2(0);                         // interfaces
        U2(0);                         // fields
        U2(3);                         // methods
        U2(0x0001); U2(5); U2(6); U2(1); // public <init>()V
        U2(7); U4(27);                 // Code attribute, 27 bytes
        U2(1); U2(1); U4(7);           // max stack/locals, seven bytecode bytes
        U1(0x00);                      // 0: nop (protected code)
        U1(0xA7); U1(0x00); U1(0x03); // 1: goto 4 (normal path skips handler)
        U1(0xB1);                      // 4: return
        U1(0x57); U1(0xB1);           // 5: pop exception; return
        U2(1);                         // one catch-all exception handler
        U2(0); U2(4);                  // protected range [0, 4)
        U2(malformedExceptionHandler ? (ushort)0x7FFF : (ushort)5);
        U2(0);                         // catch_type 0 = catch all
        U2(0);                         // nested Code attributes

        U2(0x0009); U2(13); U2(6); U2(1); // public static callHelper()V
        U2(7); U4(16);                 // Code attribute, 16 bytes
        U2(0); U2(0); U4(4);           // max stack/locals, four bytecode bytes
        U1(0xB8); U1(0x00); U1(0x0C); U1(0xB1); // invokestatic #12; return
        U2(0); U2(0);                  // no exception table or nested attributes

        U2(0x0009); U2(10); U2(6); U2(1); // public static helper()V
        U2(7); U4(13);                 // Code attribute, 13 bytes
        U2(0); U2(0); U4(1); U1(0xB1); // return
        U2(0); U2(0);                  // no exception table or nested attributes
        U2(1);                         // class attributes
        U2(8); U4(2); U2(9);          // SourceFile -> #9
        return bytes.ToArray();
    }

    private static byte[] BuildMachO64Sample(uint cpuType)
    {
        byte[] bytes = new byte[0x300];
        bytes[0] = 0xCF; bytes[1] = 0xFA; bytes[2] = 0xED; bytes[3] = 0xFE;
        WriteUInt32(bytes, 4, cpuType);
        WriteUInt32(bytes, 8, 3);
        WriteUInt32(bytes, 12, 2); // MH_EXECUTE
        WriteUInt32(bytes, 16, 4);
        WriteUInt32(bytes, 20, 152 + 24 + 56 + 24);
        WriteUInt32(bytes, 24, 0x200085);
        WriteUInt32(bytes, 28, 0);

        const int segment = 0x20;
        WriteUInt32(bytes, segment, 0x19); // LC_SEGMENT_64
        WriteUInt32(bytes, segment + 4, 152);
        WriteAscii(bytes, segment + 8, "__TEXT");
        WriteUInt64(bytes, segment + 24, 0x0000000100000000UL);
        WriteUInt64(bytes, segment + 32, 0x1000);
        WriteUInt64(bytes, segment + 40, 0);
        WriteUInt64(bytes, segment + 48, 0x300);
        WriteUInt32(bytes, segment + 56, 7);
        WriteUInt32(bytes, segment + 60, 5);
        WriteUInt32(bytes, segment + 64, 1);

        // Small x86-64 entry-point instruction sequence: mov eax, 42; ret.
        bytes[0x200] = 0xB8;
        bytes[0x201] = 0x2A;
        bytes[0x202] = 0x00;
        bytes[0x203] = 0x00;
        bytes[0x204] = 0x00;
        bytes[0x205] = 0xC3;

        const int section = segment + 72;
        WriteAscii(bytes, section, "__text");
        WriteAscii(bytes, section + 16, "__TEXT");
        WriteUInt64(bytes, section + 32, 0x0000000100000200UL);
        WriteUInt64(bytes, section + 40, 0x10);
        WriteUInt32(bytes, section + 48, 0x200);
        WriteUInt32(bytes, section + 52, 4);
        WriteUInt32(bytes, section + 64, 0);

        const int mainCommand = segment + 152;
        WriteUInt32(bytes, mainCommand, 0x80000028); // LC_MAIN
        WriteUInt32(bytes, mainCommand + 4, 24);
        WriteUInt64(bytes, mainCommand + 8, 0x200);
        WriteUInt64(bytes, mainCommand + 16, 0);

        const int dylibCommand = mainCommand + 24;
        WriteUInt32(bytes, dylibCommand, 0xC); // LC_LOAD_DYLIB
        WriteUInt32(bytes, dylibCommand + 4, 56);
        WriteUInt32(bytes, dylibCommand + 8, 24);
        WriteUInt32(bytes, dylibCommand + 12, 0);
        WriteUInt32(bytes, dylibCommand + 16, 0x10000);
        WriteUInt32(bytes, dylibCommand + 20, 0x10000);
        WriteAscii(bytes, dylibCommand + 24, "/usr/lib/libSystem.B.dylib");

        const int symbolCommand = dylibCommand + 56;
        WriteUInt32(bytes, symbolCommand, 0x2); // LC_SYMTAB
        WriteUInt32(bytes, symbolCommand + 4, 24);
        WriteUInt32(bytes, symbolCommand + 8, 0x240); // symoff
        WriteUInt32(bytes, symbolCommand + 12, 1); // nsyms
        WriteUInt32(bytes, symbolCommand + 16, 0x250); // stroff
        WriteUInt32(bytes, symbolCommand + 20, 7); // strsize

        WriteUInt32(bytes, 0x240, 1); // n_strx -> "_main"
        bytes[0x244] = 0x0F; // N_SECT | N_EXT
        bytes[0x245] = 1; // __text section ordinal
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x246, 2), 0);
        WriteUInt64(bytes, 0x248, 0x0000000100000200UL);
        WriteAscii(bytes, 0x251, "_main");
        return bytes;
    }

    private static byte[] BuildMachO64WithHelperSymbolSample()
    {
        byte[] bytes = BuildMachO64Sample(0x01000007);
        const int symbolCommand = 0x20 + 152 + 24 + 56;
        WriteUInt32(bytes, symbolCommand + 12, 2); // Two nlist64 records.
        WriteUInt32(bytes, symbolCommand + 16, 0x260); // Move strings after both records.
        const string strings = "\0_main\0_helper\0";
        WriteUInt32(bytes, symbolCommand + 20, (uint)System.Text.Encoding.ASCII.GetByteCount(strings));
        WriteAscii(bytes, 0x260, strings);

        // Second N_SECT | N_EXT symbol begins eight bytes into __TEXT,__text.
        WriteUInt32(bytes, 0x250, 7); // n_strx -> "_helper"
        bytes[0x254] = 0x0F;
        bytes[0x255] = 1; // __text section ordinal
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x256, 2), 0);
        WriteUInt64(bytes, 0x258, 0x0000000100000208UL);

        // mov ecx, 99; ret at the helper's inferred start.
        bytes[0x208] = 0xB9;
        bytes[0x209] = 0x63;
        bytes[0x20A] = 0x00;
        bytes[0x20B] = 0x00;
        bytes[0x20C] = 0x00;
        bytes[0x20D] = 0xC3;
        return bytes;
    }

    private static byte[] BuildMachO32BigEndianSample()
    {
        byte[] bytes = new byte[0x180];
        bytes[0] = 0xFE; bytes[1] = 0xED; bytes[2] = 0xFA; bytes[3] = 0xCE;
        WriteUInt32BigEndian(bytes, 4, 7);
        WriteUInt32BigEndian(bytes, 8, 3);
        WriteUInt32BigEndian(bytes, 12, 1); // MH_OBJECT
        WriteUInt32BigEndian(bytes, 16, 2);
        WriteUInt32BigEndian(bytes, 20, 124 + 24);
        WriteUInt32BigEndian(bytes, 24, 0);

        const int segment = 28;
        WriteUInt32BigEndian(bytes, segment, 1); // LC_SEGMENT
        WriteUInt32BigEndian(bytes, segment + 4, 124);
        WriteAscii(bytes, segment + 8, "__TEXT");
        WriteUInt32BigEndian(bytes, segment + 24, 0x1000);
        WriteUInt32BigEndian(bytes, segment + 28, 0x1000);
        WriteUInt32BigEndian(bytes, segment + 32, 0);
        WriteUInt32BigEndian(bytes, segment + 36, 0x180);
        WriteUInt32BigEndian(bytes, segment + 40, 7);
        WriteUInt32BigEndian(bytes, segment + 44, 5);
        WriteUInt32BigEndian(bytes, segment + 48, 1);

        const int section = segment + 56;
        WriteAscii(bytes, section, "__text");
        WriteAscii(bytes, section + 16, "__TEXT");
        WriteUInt32BigEndian(bytes, section + 32, 0x1100);
        WriteUInt32BigEndian(bytes, section + 36, 0x20);
        WriteUInt32BigEndian(bytes, section + 40, 0x100);
        WriteUInt32BigEndian(bytes, section + 44, 2);
        WriteUInt32BigEndian(bytes, section + 56, 0);

        const int symbolCommand = segment + 124;
        WriteUInt32BigEndian(bytes, symbolCommand, 0x2); // LC_SYMTAB
        WriteUInt32BigEndian(bytes, symbolCommand + 4, 24);
        WriteUInt32BigEndian(bytes, symbolCommand + 8, 0x140); // symoff
        WriteUInt32BigEndian(bytes, symbolCommand + 12, 1); // nsyms
        WriteUInt32BigEndian(bytes, symbolCommand + 16, 0x150); // stroff
        WriteUInt32BigEndian(bytes, symbolCommand + 20, 9); // strsize: NUL + 7-byte name + NUL

        WriteUInt32BigEndian(bytes, 0x140, 1); // n_strx -> "_main32"
        bytes[0x144] = 0x0F; // N_SECT | N_EXT
        bytes[0x145] = 1;
        WriteUInt16BigEndian(bytes, 0x146, 0);
        WriteUInt32BigEndian(bytes, 0x148, 0x1100);
        WriteAscii(bytes, 0x151, "_main32");
        return bytes;
    }

    private static byte[] BuildFatMachOSample()
    {
        byte[] x64 = BuildMachO64Sample(0x01000007);
        byte[] arm64 = BuildMachO64Sample(0x0100000C);
        const int firstSliceOffset = 0x100;
        const int secondSliceOffset = 0x400;
        byte[] bytes = new byte[secondSliceOffset + arm64.Length];

        bytes[0] = 0xCA; bytes[1] = 0xFE; bytes[2] = 0xBA; bytes[3] = 0xBE; // FAT_MAGIC
        WriteUInt32BigEndian(bytes, 4, 2);

        WriteUInt32BigEndian(bytes, 8, 0x01000007);
        WriteUInt32BigEndian(bytes, 12, 3);
        WriteUInt32BigEndian(bytes, 16, firstSliceOffset);
        WriteUInt32BigEndian(bytes, 20, checked((uint)x64.Length));
        WriteUInt32BigEndian(bytes, 24, 8);

        WriteUInt32BigEndian(bytes, 28, 0x0100000C);
        WriteUInt32BigEndian(bytes, 32, 0);
        WriteUInt32BigEndian(bytes, 36, secondSliceOffset);
        WriteUInt32BigEndian(bytes, 40, checked((uint)arm64.Length));
        WriteUInt32BigEndian(bytes, 44, 8);

        x64.CopyTo(bytes, firstSliceOffset);
        arm64.CopyTo(bytes, secondSliceOffset);
        return bytes;
    }

    private static byte[] BuildFatMachO64Sample()
    {
        byte[] x64 = BuildMachO64Sample(0x01000007);
        byte[] arm64 = BuildMachO64Sample(0x0100000C);
        const int firstSliceOffset = 0x100;
        const int secondSliceOffset = 0x400;
        byte[] bytes = new byte[secondSliceOffset + arm64.Length];

        bytes[0] = 0xCA; bytes[1] = 0xFE; bytes[2] = 0xBA; bytes[3] = 0xBF; // FAT_MAGIC_64
        WriteUInt32BigEndian(bytes, 4, 2);

        WriteUInt32BigEndian(bytes, 8, 0x01000007);
        WriteUInt32BigEndian(bytes, 12, 3);
        WriteUInt64BigEndian(bytes, 16, firstSliceOffset);
        WriteUInt64BigEndian(bytes, 24, (ulong)x64.Length);
        WriteUInt32BigEndian(bytes, 32, 8);
        WriteUInt32BigEndian(bytes, 36, 0);

        WriteUInt32BigEndian(bytes, 40, 0x0100000C);
        WriteUInt32BigEndian(bytes, 44, 0);
        WriteUInt64BigEndian(bytes, 48, secondSliceOffset);
        WriteUInt64BigEndian(bytes, 56, (ulong)arm64.Length);
        WriteUInt32BigEndian(bytes, 64, 8);
        WriteUInt32BigEndian(bytes, 68, 0);

        x64.CopyTo(bytes, firstSliceOffset);
        arm64.CopyTo(bytes, secondSliceOffset);
        return bytes;
    }

    private sealed class ShrinkingMemoryStream : MemoryStream
    {
        private bool _shrunk;

        public ShrinkingMemoryStream(byte[] bytes)
        {
            Write(bytes);
            Position = 0;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = base.Read(buffer, offset, count);
            if (!_shrunk)
            {
                _shrunk = true;
                SetLength(0);
            }
            return read;
        }
    }

    private sealed class GrowingMemoryStream : MemoryStream
    {
        private bool _grew;

        public GrowingMemoryStream(byte[] bytes)
        {
            Write(bytes);
            Position = 0;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = base.Read(buffer, offset, count);
            if (!_grew)
            {
                _grew = true;
                SetLength(Length + 1);
            }
            return read;
        }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private static void WriteUInt16BigEndian(byte[] target, int offset, ushort value) =>
        BinaryPrimitives.WriteUInt16BigEndian(target.AsSpan(offset, 2), value);

    private static void WriteUInt32BigEndian(byte[] target, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32BigEndian(target.AsSpan(offset, 4), value);

    private static void WriteUInt16(byte[] target, int offset, ushort value) =>
        BinaryPrimitives.WriteUInt16LittleEndian(target.AsSpan(offset, 2), value);

    private static void WriteUInt32(byte[] target, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(target.AsSpan(offset, 4), value);

    private static void WriteUInt64(byte[] target, int offset, ulong value) =>
        BinaryPrimitives.WriteUInt64LittleEndian(target.AsSpan(offset, 8), value);

    private static void WriteUInt64BigEndian(byte[] target, int offset, ulong value) =>
        BinaryPrimitives.WriteUInt64BigEndian(target.AsSpan(offset, 8), value);

    private static void WriteAscii(byte[] target, int offset, string value) =>
        System.Text.Encoding.ASCII.GetBytes(value).CopyTo(target, offset);

    private sealed class InlineProgress<T>(Action<T> callback) : IProgress<T>
    {
        public void Report(T value) => callback(value);
    }
}
