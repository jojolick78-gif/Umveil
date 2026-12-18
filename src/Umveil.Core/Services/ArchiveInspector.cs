using System.Buffers.Binary;
using System.IO.Compression;
using System.Text.RegularExpressions;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Inspects ZIP central-directory metadata and bounded nested ZIP containers.
/// Nested entries are buffered in memory only for metadata inspection; they are never written to disk or executed.
/// </summary>
public sealed class ArchiveInspector
{
    private const long MaximumArchiveBytes = 128L * 1024 * 1024;
    private const int MaximumZipCommentBytes = ushort.MaxValue;
    private const int MaximumZip64LocatorSearchBytes = 1024 * 1024;
    private const uint EndOfCentralDirectorySignature = 0x06054B50;
    private const uint Zip64EndOfCentralDirectoryLocatorSignature = 0x07064B50;
    private const uint Zip64EndOfCentralDirectorySignature = 0x06064B50;
    private const int MaximumEntries = 10_000;
    private const ulong MaximumTotalUncompressedBytes = 1024UL * 1024 * 1024;
    private const long SuspiciousEntryMinimumBytes = 1024L * 1024;
    private const double SuspiciousCompressionRatio = 100.0;
    private const int MaximumNestedDepth = 2;
    private const int MaximumNestedArchives = 32;
    private const long MaximumNestedArchiveBytes = 4L * 1024 * 1024;
    private const ulong MaximumTotalNestedArchiveBytes = 32UL * 1024 * 1024;
    private const int NestedReadBufferSize = 32 * 1024;
    private const int MaximumJavaClassEntries = 64;
    private const long MaximumJavaClassBytes = 4L * 1024 * 1024;
    private const ulong MaximumTotalJavaClassBytes = 32UL * 1024 * 1024;

    private sealed class InspectionBudget
    {
        public List<ArchiveEntryInfo> Entries { get; } = new();
        public List<ArchiveClassInfo> JavaClasses { get; } = new();
        public List<InspectedJavaClass> InspectedJavaClasses { get; } = new();
        public List<string> Notes { get; } = new();
        public ulong TotalUncompressedBytes { get; set; }
        public ulong NestedArchiveBytesRead { get; set; }
        public int NestedArchivesInspected { get; set; }
        public int JavaClassEntriesInspected { get; set; }
        public ulong JavaClassBytesRead { get; set; }
        public bool JavaClassEntryLimitNoted { get; set; }
        public bool JavaClassByteLimitNoted { get; set; }
        public bool EntryLimitNoted { get; set; }
        public bool NestedArchiveLimitNoted { get; set; }
        public bool NestedByteLimitNoted { get; set; }
    }

    private sealed record InspectedJavaClass(string EntryPath, JavaClassMetadata Metadata);

    public ArchiveInspection Inspect(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var fileInfo = new FileInfo(path);
        if (!fileInfo.Exists)
            return new ArchiveInspection("ZIP archive", Array.Empty<ArchiveEntryInfo>(),
                Array.Empty<ArchiveClassInfo>(), "Archive file does not exist.");

        if (fileInfo.Length > MaximumArchiveBytes)
            return new ArchiveInspection("ZIP archive", Array.Empty<ArchiveEntryInfo>(),
                Array.Empty<ArchiveClassInfo>(),
                $"Archive listing skipped: file exceeds the {MaximumArchiveBytes / 1024 / 1024} MiB limit.");

        var budget = new InspectionBudget();
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!TryReadDeclaredEntryCount(file, out ulong declaredEntryCount, out string preflightNote))
            {
                return new ArchiveInspection("ZIP archive", budget.Entries, budget.JavaClasses,
                    $"Archive inspection was stopped before opening the central directory: {preflightNote}");
            }

            if (declaredEntryCount > MaximumEntries)
            {
                return new ArchiveInspection("ZIP archive", budget.Entries, budget.JavaClasses,
                    $"Archive inspection was stopped before opening the central directory: it declares {declaredEntryCount:N0} entries; the safety limit is {MaximumEntries:N0}.");
            }

            file.Position = 0;
            using var archive = new ZipArchive(file, ZipArchiveMode.Read, leaveOpen: false);

            string kind = IdentifyContainer(archive.Entries.Select(entry => entry.FullName));
            InspectEntries(archive, string.Empty, 0, budget, cancellationToken);
            IReadOnlyList<ArchiveJavaCallEdge> javaCallGraph = BuildArchiveJavaCallGraph(budget, cancellationToken);

            string note = budget.Notes.Count > 0
                ? string.Join(" ", budget.Notes)
                : "Archive metadata listed. Candidate nested archives were read into bounded in-memory buffers for directory inspection only; no entries were written to disk or executed.";

            return new ArchiveInspection(kind, budget.Entries, budget.JavaClasses, note, javaCallGraph);
        }
        catch (InvalidDataException exception)
        {
            return new ArchiveInspection("ZIP archive", budget.Entries, budget.JavaClasses,
                $"Archive central directory could not be read: {exception.Message}");
        }
        catch (IOException exception)
        {
            return new ArchiveInspection("ZIP archive", budget.Entries, budget.JavaClasses,
                $"Archive could not be read: {exception.Message}");
        }
    }

    private static IReadOnlyList<ArchiveJavaCallEdge> BuildArchiveJavaCallGraph(
        InspectionBudget budget, CancellationToken cancellationToken)
    {
        const int MaximumExaminedCallSites = 16_384;
        const int MaximumResolvedEdges = 2_048;
        var unique = new Dictionary<(string Scope, string ClassName), InspectedJavaClass>();
        var ambiguous = new HashSet<(string Scope, string ClassName)>();
        foreach (IGrouping<(string Scope, string ClassName), InspectedJavaClass> group in
                 budget.InspectedJavaClasses.GroupBy(item => (GetArchiveScope(item.EntryPath), item.Metadata.ClassName)))
        {
            if (group.Count() == 1) unique[group.Key] = group.First();
            else ambiguous.Add(group.Key);
        }

        var edges = new List<ArchiveJavaCallEdge>();
        int examined = 0, unresolved = 0;
        bool scanLimitReached = false;
        foreach (InspectedJavaClass caller in budget.InspectedJavaClasses)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string scope = GetArchiveScope(caller.EntryPath);
            foreach (JavaCallSiteInfo site in caller.Metadata.CallSites)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (++examined > MaximumExaminedCallSites) { scanLimitReached = true; break; }
                if (!TryParseMethodTarget(site.Target, out string kind, out string owner,
                        out string name, out string descriptor) ||
                    owner.Equals(caller.Metadata.ClassName, StringComparison.Ordinal))
                    continue;

                var key = (scope, owner);
                if (ambiguous.Contains(key)) { unresolved++; continue; }
                if (!unique.TryGetValue(key, out InspectedJavaClass? target) ||
                    !target.Metadata.Methods.Any(m => m.Name == name && m.Descriptor == descriptor))
                {
                    unresolved++;
                    continue;
                }
                if (edges.Count >= MaximumResolvedEdges) continue;
                string resolution = site.Opcode is "invokestatic" or "invokespecial"
                    ? "Exact class entry, owner, method name and descriptor resolved; direct symbolic target."
                    : $"Exact symbolic {kind} target resolved in this archive scope; virtual/interface dispatch may override it.";
                edges.Add(new ArchiveJavaCallEdge(caller.EntryPath, caller.Metadata.ClassName,
                    site.MethodName, site.MethodDescriptor, target.EntryPath, target.Metadata.ClassName,
                    name, descriptor, site.Offset, site.Opcode, resolution));
            }
            if (scanLimitReached) break;
        }
        if (edges.Count > 0)
            budget.Notes.Add($"Resolved {edges.Count:N0} cross-class Java call edge(s) by exact class, owner, method name and descriptor within the same archive scope.");
        if (unresolved > 0)
            budget.Notes.Add($"Left {unresolved:N0} cross-class Java call candidate(s) unresolved because the target class was absent, duplicated/ambiguous in this archive scope, or the exact method descriptor was not found. Inherited and runtime-dispatched targets are not guessed.");
        if (scanLimitReached)
            budget.Notes.Add($"Cross-class Java call-graph scan stopped at the {MaximumExaminedCallSites:N0}-call-site budget.");
        if (edges.Count == MaximumResolvedEdges)
            budget.Notes.Add($"Cross-class Java call-graph display capped at {MaximumResolvedEdges:N0} edges.");
        return edges;
    }

    private static string GetArchiveScope(string path)
    {
        int separator = path.LastIndexOf("!/", StringComparison.Ordinal);
        return separator < 0 ? string.Empty : path[..separator];
    }

    private static bool TryParseMethodTarget(
        string target, out string kind, out string owner, out string name, out string descriptor)
    {
        kind = owner = name = descriptor = string.Empty;
        int kindSeparator = target.IndexOf(' ');
        if (kindSeparator <= 0) return false;
        kind = target[..kindSeparator];
        if (kind is not ("Methodref" or "InterfaceMethodref")) return false;
        string signature = target[(kindSeparator + 1)..];
        int descriptorStart = signature.IndexOf('(');
        int separator = descriptorStart > 0 ? signature.LastIndexOf('.', descriptorStart) : -1;
        if (separator <= 0 || separator + 1 >= descriptorStart) return false;
        owner = signature[..separator];
        name = signature[(separator + 1)..descriptorStart];
        descriptor = signature[descriptorStart..];
        return owner.Length > 0 && name.Length > 0;
    }

    private static void InspectEntries(
        ZipArchive archive,
        string pathPrefix,
        int depth,
        InspectionBudget budget,
        CancellationToken cancellationToken)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (budget.Entries.Count >= MaximumEntries)
            {
                if (!budget.EntryLimitNoted)
                {
                    budget.Notes.Add($"Combined archive-entry display capped at {MaximumEntries} entries.");
                    budget.EntryLimitNoted = true;
                }
                return;
            }

            long uncompressed = entry.Length;
            long compressed = entry.CompressedLength;
            if (uncompressed < 0 || compressed < 0)
            {
                budget.Notes.Add($"Entry '{entry.FullName}' has invalid declared sizes and was skipped.");
                continue;
            }

            ulong declaredUncompressed = (ulong)uncompressed;
            if (declaredUncompressed > MaximumTotalUncompressedBytes - budget.TotalUncompressedBytes)
            {
                budget.Notes.Add("Combined declared uncompressed-size budget reached; remaining archive entries were omitted.");
                return;
            }

            budget.TotalUncompressedBytes += declaredUncompressed;
            bool isDirectory = entry.FullName.EndsWith("/", StringComparison.Ordinal) ||
                entry.FullName.EndsWith("\\", StringComparison.Ordinal);
            bool unsafePath = IsUnsafePath(entry.FullName);
            double ratio = uncompressed == 0 ? 0 : (double)uncompressed / Math.Max(1, compressed);
            bool suspiciousRatio = uncompressed >= SuspiciousEntryMinimumBytes &&
                ratio >= SuspiciousCompressionRatio;

            string displayPath = pathPrefix.Length == 0
                ? entry.FullName
                : $"{pathPrefix}!/{entry.FullName}";

            budget.Entries.Add(new ArchiveEntryInfo(
                displayPath,
                uncompressed,
                compressed,
                $"{ratio.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture)}:1",
                isDirectory,
                unsafePath,
                suspiciousRatio));

            if (!isDirectory && !unsafePath &&
                entry.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
            {
                InspectJavaClassEntry(entry, displayPath, budget, cancellationToken);
            }

            if (isDirectory || depth >= MaximumNestedDepth || !IsNestedArchiveCandidate(entry.FullName))
                continue;

            if (budget.NestedArchivesInspected >= MaximumNestedArchives)
            {
                if (!budget.NestedArchiveLimitNoted)
                {
                    budget.Notes.Add($"Nested archive inspection capped at {MaximumNestedArchives} containers.");
                    budget.NestedArchiveLimitNoted = true;
                }
                continue;
            }

            if (uncompressed < 22 || uncompressed > MaximumNestedArchiveBytes ||
                compressed == 0 || suspiciousRatio)
            {
                budget.Notes.Add($"Nested archive candidate '{displayPath}' was not opened because its declared size or compression ratio exceeds the in-memory safety limits.");
                continue;
            }

            try
            {
                using MemoryStream? nestedBytes = ReadNestedArchiveEntry(entry, budget, cancellationToken);
                if (nestedBytes is null)
                    continue;

                if (!TryReadDeclaredEntryCount(nestedBytes, out ulong nestedEntryCount, out string nestedPreflightNote))
                {
                    budget.Notes.Add($"Nested archive candidate '{displayPath}' was not opened: {nestedPreflightNote}");
                    continue;
                }

                int remainingEntryBudget = MaximumEntries - budget.Entries.Count;
                if (nestedEntryCount > (ulong)remainingEntryBudget)
                {
                    budget.Notes.Add($"Nested archive candidate '{displayPath}' declares {nestedEntryCount:N0} entries, exceeding the remaining combined display budget of {remainingEntryBudget:N0}; it was not opened.");
                    continue;
                }

                nestedBytes.Position = 0;
                using var nestedArchive = new ZipArchive(nestedBytes, ZipArchiveMode.Read, leaveOpen: true);
                string nestedKind = IdentifyContainer(nestedArchive.Entries.Select(item => item.FullName));
                budget.NestedArchivesInspected++;
                budget.Notes.Add($"Inspected nested {nestedKind} at '{displayPath}' (depth {depth + 1}).");
                InspectEntries(nestedArchive, displayPath, depth + 1, budget, cancellationToken);
            }
            catch (InvalidDataException exception)
            {
                budget.Notes.Add($"Nested archive candidate '{displayPath}' has an invalid ZIP structure and was not expanded: {exception.Message}");
            }
            catch (IOException exception)
            {
                budget.Notes.Add($"Nested archive candidate '{displayPath}' could not be read: {exception.Message}");
            }
            catch (NotSupportedException exception)
            {
                budget.Notes.Add($"Nested archive candidate '{displayPath}' uses an unsupported compression or archive feature: {exception.Message}");
            }
        }
    }

    private static void InspectJavaClassEntry(
        ZipArchiveEntry entry,
        string displayPath,
        InspectionBudget budget,
        CancellationToken cancellationToken)
    {
        if (budget.JavaClassEntriesInspected >= MaximumJavaClassEntries)
        {
            if (!budget.JavaClassEntryLimitNoted)
            {
                budget.Notes.Add($"Java class inspection capped at {MaximumJavaClassEntries} archive entries.");
                budget.JavaClassEntryLimitNoted = true;
            }
            return;
        }

        long declaredSize = entry.Length;
        if (declaredSize < 10 || declaredSize > MaximumJavaClassBytes ||
            entry.CompressedLength <= 0)
        {
            budget.Notes.Add(
                $"Java class entry '{displayPath}' was not parsed because its declared size is outside the 10-byte to {MaximumJavaClassBytes / 1024 / 1024} MiB inspection limits.");
            return;
        }

        budget.JavaClassEntriesInspected++;
        using var memory = new MemoryStream((int)declaredSize);
        try
        {
            using Stream input = entry.Open();
            byte[] buffer = new byte[NestedReadBufferSize];

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int read = input.Read(buffer, 0, buffer.Length);
                if (read == 0)
                    break;

                if (read > declaredSize - memory.Length)
                {
                    budget.Notes.Add(
                        $"Java class entry '{displayPath}' produced more data than its central-directory size declared.");
                    return;
                }

                if ((ulong)read > MaximumTotalJavaClassBytes - budget.JavaClassBytesRead)
                {
                    if (!budget.JavaClassByteLimitNoted)
                    {
                        budget.Notes.Add(
                            $"Total in-memory Java class inspection budget reached ({MaximumTotalJavaClassBytes / 1024 / 1024} MiB).");
                        budget.JavaClassByteLimitNoted = true;
                    }
                    return;
                }

                budget.JavaClassBytesRead += (ulong)read;
                memory.Write(buffer, 0, read);
            }

            if (memory.Length != declaredSize)
            {
                budget.Notes.Add(
                    $"Java class entry '{displayPath}' produced {memory.Length} bytes; its central-directory size declared {declaredSize}.");
                return;
            }

            memory.Position = 0;
            JavaClassMetadata? metadata = JavaClassInspector.TryInspect(memory, memory.Length);
            if (metadata is null)
            {
                budget.Notes.Add($"Java class entry '{displayPath}' has an unsupported, incomplete or damaged class-file structure.");
                return;
            }

            budget.JavaClasses.Add(new ArchiveClassInfo(
                displayPath,
                metadata.ClassName,
                metadata.SuperClassName,
                $"{metadata.MajorVersion}.{metadata.MinorVersion}",
                metadata.Fields.Count,
                metadata.Methods.Count,
                metadata.SourceFile));
            budget.InspectedJavaClasses.Add(new InspectedJavaClass(displayPath, metadata));
        }
        catch (InvalidDataException exception)
        {
            budget.Notes.Add($"Java class entry '{displayPath}' has invalid compressed data: {exception.Message}");
        }
        catch (IOException exception)
        {
            budget.Notes.Add($"Java class entry '{displayPath}' could not be read: {exception.Message}");
        }
        catch (NotSupportedException exception)
        {
            budget.Notes.Add($"Java class entry '{displayPath}' uses an unsupported compression feature: {exception.Message}");
        }
        catch (ArgumentException exception)
        {
            budget.Notes.Add($"Java class entry '{displayPath}' could not be inspected: {exception.Message}");
        }
    }

    private static MemoryStream? ReadNestedArchiveEntry(
        ZipArchiveEntry entry,
        InspectionBudget budget,
        CancellationToken cancellationToken)
    {
        long declaredSize = entry.Length;
        if (declaredSize < 22 || declaredSize > MaximumNestedArchiveBytes)
            return null;

        var memory = new MemoryStream((int)Math.Min(declaredSize, 64 * 1024));
        try
        {
            using Stream input = entry.Open();
            byte[] buffer = new byte[NestedReadBufferSize];

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int read = input.Read(buffer, 0, buffer.Length);
                if (read == 0)
                    break;

                if (read > declaredSize - memory.Length ||
                    (ulong)read > MaximumNestedArchiveBytes - (ulong)memory.Length)
                {
                    budget.Notes.Add($"Nested archive candidate '{entry.FullName}' produced more bytes than its bounded declared size.");
                    memory.Dispose();
                    return null;
                }

                if ((ulong)read > MaximumTotalNestedArchiveBytes - budget.NestedArchiveBytesRead)
                {
                    if (!budget.NestedByteLimitNoted)
                    {
                        budget.Notes.Add($"Total nested-archive in-memory read budget reached ({MaximumTotalNestedArchiveBytes / 1024 / 1024} MiB).");
                        budget.NestedByteLimitNoted = true;
                    }
                    memory.Dispose();
                    return null;
                }

                budget.NestedArchiveBytesRead += (ulong)read;
                memory.Write(buffer, 0, read);
            }

            if (memory.Length != declaredSize)
            {
                budget.Notes.Add($"Nested archive candidate '{entry.FullName}' produced {memory.Length} bytes; its central-directory size declared {declaredSize}.");
                memory.Dispose();
                return null;
            }

            memory.Position = 0;
            return memory;
        }
        catch
        {
            memory.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Reads the end-of-central-directory metadata before ZipArchive is constructed.
    /// ZipArchive materializes its central-directory entries during construction, so
    /// applying an entry limit only while enumerating archive.Entries is too late.
    /// </summary>
    private static bool TryReadDeclaredEntryCount(
        Stream stream, out ulong entryCount, out string note)
    {
        entryCount = 0;
        note = string.Empty;
        if (!stream.CanRead || !stream.CanSeek || stream.Length < 22)
        {
            note = "The stream is too short or cannot be inspected as a seekable ZIP file.";
            return false;
        }

        long tailLength = Math.Min(stream.Length, 22L + MaximumZipCommentBytes);
        long tailOffset = stream.Length - tailLength;
        byte[] tail = new byte[(int)tailLength];
        if (!TryReadExactlyAt(stream, tailOffset, tail))
        {
            note = "The final ZIP comment window could not be read completely.";
            return false;
        }

        int eocdOffset = -1;
        for (int index = tail.Length - 22; index >= 0; index--)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(index, 4)) !=
                EndOfCentralDirectorySignature)
            {
                continue;
            }

            ushort commentLength = BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(index + 20, 2));
            if ((long)index + 22 + commentLength != tail.Length)
                continue;

            eocdOffset = index;
            break;
        }

        if (eocdOffset < 0)
        {
            note = "A valid end-of-central-directory record was not found in the final ZIP comment window.";
            return false;
        }

        ushort diskNumber = BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(eocdOffset + 4, 2));
        ushort centralDirectoryDisk = BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(eocdOffset + 6, 2));
        ushort entriesOnDisk = BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(eocdOffset + 8, 2));
        ushort totalEntries = BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(eocdOffset + 10, 2));
        uint centralDirectorySize = BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(eocdOffset + 12, 4));
        uint centralDirectoryOffset = BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(eocdOffset + 16, 4));

        if (diskNumber != 0 || centralDirectoryDisk != 0)
        {
            note = "Multi-disk ZIP archives are not supported by the bounded inspector.";
            return false;
        }

        bool usesZip64 = entriesOnDisk == ushort.MaxValue ||
            totalEntries == ushort.MaxValue ||
            centralDirectorySize == uint.MaxValue ||
            centralDirectoryOffset == uint.MaxValue;

        if (!usesZip64)
        {
            if (entriesOnDisk != totalEntries)
            {
                note = "The EOCD per-disk and total entry counts disagree.";
                return false;
            }

            entryCount = totalEntries;
            return true;
        }

        long eocdAbsoluteOffset = tailOffset + eocdOffset;
        if (eocdAbsoluteOffset < 20)
        {
            note = "The ZIP64 end-of-central-directory locator is missing.";
            return false;
        }

        long locatorOffset = eocdAbsoluteOffset - 20;
        byte[] locator = new byte[20];
        if (!TryReadExactlyAt(stream, locatorOffset, locator) ||
            BinaryPrimitives.ReadUInt32LittleEndian(locator.AsSpan(0, 4)) !=
                Zip64EndOfCentralDirectoryLocatorSignature)
        {
            note = "The ZIP64 end-of-central-directory locator is missing or malformed.";
            return false;
        }

        uint zip64Disk = BinaryPrimitives.ReadUInt32LittleEndian(locator.AsSpan(4, 4));
        ulong declaredZip64Offset = BinaryPrimitives.ReadUInt64LittleEndian(locator.AsSpan(8, 8));
        uint totalDisks = BinaryPrimitives.ReadUInt32LittleEndian(locator.AsSpan(16, 4));
        if (zip64Disk != 0 || totalDisks != 1)
        {
            note = "Multi-disk ZIP64 archives are not supported by the bounded inspector.";
            return false;
        }

        if (TryReadZip64EntryCountAt(stream, declaredZip64Offset, locatorOffset, out entryCount))
            return true;

        // Self-extracting ZIP64 files can store offsets relative to the ZIP payload
        // instead of the physical file start. The ZIP64 EOCD must still end directly
        // before its locator, so a bounded backward search can recover its physical offset.
        long searchLength = Math.Min(locatorOffset, MaximumZip64LocatorSearchBytes);
        long searchOffset = locatorOffset - searchLength;
        byte[] search = new byte[(int)searchLength];
        if (searchLength >= 56 && TryReadExactlyAt(stream, searchOffset, search))
        {
            for (int index = search.Length - 56; index >= 0; index--)
            {
                if (BinaryPrimitives.ReadUInt32LittleEndian(search.AsSpan(index, 4)) !=
                    Zip64EndOfCentralDirectorySignature)
                {
                    continue;
                }

                ulong recordSize = BinaryPrimitives.ReadUInt64LittleEndian(search.AsSpan(index + 4, 8));
                if (recordSize < 44 || recordSize > (ulong)(search.Length - index - 12) ||
                    (ulong)(index + 12) + recordSize != (ulong)search.Length)
                {
                    continue;
                }

                if (TryParseZip64EntryCount(search.AsSpan(index, (int)(12 + recordSize)), out entryCount))
                    return true;
            }
        }

        note = "The ZIP64 end-of-central-directory record could not be validated within the bounded search window.";
        return false;
    }

    private static bool TryReadZip64EntryCountAt(
        Stream stream, ulong offset, long locatorOffset, out ulong entryCount)
    {
        entryCount = 0;
        if (offset > long.MaxValue || offset > (ulong)Math.Max(0, locatorOffset - 56))
            return false;

        byte[] header = new byte[56];
        if (!TryReadExactlyAt(stream, (long)offset, header) ||
            BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0, 4)) !=
                Zip64EndOfCentralDirectorySignature)
        {
            return false;
        }

        ulong recordSize = BinaryPrimitives.ReadUInt64LittleEndian(header.AsSpan(4, 8));
        if (recordSize < 44 || recordSize > (ulong)long.MaxValue ||
            offset + 12UL > (ulong)locatorOffset ||
            recordSize != (ulong)locatorOffset - offset - 12UL)
        {
            return false;
        }

        ulong recordLength = 12UL + recordSize;
        if (recordLength > int.MaxValue)
            return false;

        byte[] record = new byte[(int)recordLength];
        return TryReadExactlyAt(stream, (long)offset, record) &&
            TryParseZip64EntryCount(record, out entryCount);
    }

    private static bool TryParseZip64EntryCount(ReadOnlySpan<byte> record, out ulong entryCount)
    {
        entryCount = 0;
        if (record.Length < 56 ||
            BinaryPrimitives.ReadUInt32LittleEndian(record[..4]) !=
                Zip64EndOfCentralDirectorySignature)
        {
            return false;
        }

        ulong recordSize = BinaryPrimitives.ReadUInt64LittleEndian(record.Slice(4, 8));
        if (recordSize < 44 || recordSize > (ulong)(record.Length - 12) ||
            recordSize + 12 != (ulong)record.Length)
        {
            return false;
        }

        uint diskNumber = BinaryPrimitives.ReadUInt32LittleEndian(record.Slice(16, 4));
        uint centralDirectoryDisk = BinaryPrimitives.ReadUInt32LittleEndian(record.Slice(20, 4));
        ulong entriesOnDisk = BinaryPrimitives.ReadUInt64LittleEndian(record.Slice(24, 8));
        ulong totalEntries = BinaryPrimitives.ReadUInt64LittleEndian(record.Slice(32, 8));
        if (diskNumber != 0 || centralDirectoryDisk != 0 || entriesOnDisk != totalEntries)
            return false;

        entryCount = totalEntries;
        return true;
    }

    private static bool TryReadExactlyAt(Stream stream, long offset, byte[] buffer)
    {
        if (offset < 0 || !stream.CanSeek || offset > stream.Length ||
            buffer.Length > stream.Length - offset)
        {
            return false;
        }

        stream.Position = offset;
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int read = stream.Read(buffer, totalRead, buffer.Length - totalRead);
            if (read == 0)
                return false;
            totalRead += read;
        }

        return true;
    }

    private static bool IsNestedArchiveCandidate(string path)
    {
        string extension = Path.GetExtension(path);
        return extension.Equals(".zip", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".jar", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".apk", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".war", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".ear", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".whl", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".nupkg", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".ipa", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsUnsafePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return true;

        string normalized = path.Replace('\\', '/');
        if (normalized.StartsWith("/", StringComparison.Ordinal) ||
            Regex.IsMatch(normalized, @"^[A-Za-z]:"))
            return true;

        return normalized.Split('/').Any(segment => segment is "." or "..");
    }

    private static string IdentifyContainer(IEnumerable<string> paths)
    {
        string[] names = paths.Select(path => path.Replace('\\', '/')).ToArray();
        if (names.Any(name => name.Equals("classes.dex", StringComparison.OrdinalIgnoreCase)) ||
            names.Any(name => name.Equals("AndroidManifest.xml", StringComparison.OrdinalIgnoreCase)))
            return "Android APK archive";

        if (names.Any(name => name.Equals("META-INF/MANIFEST.MF", StringComparison.OrdinalIgnoreCase)) &&
            names.Any(name => name.EndsWith(".class", StringComparison.OrdinalIgnoreCase)))
            return "Java JAR archive";

        return "ZIP archive";
    }
}

public sealed record ArchiveInspection(
    string ContainerKind,
    IReadOnlyList<ArchiveEntryInfo> Entries,
    IReadOnlyList<ArchiveClassInfo> JavaClasses,
    string? Note,
    IReadOnlyList<ArchiveJavaCallEdge>? JavaCallGraph = null);
