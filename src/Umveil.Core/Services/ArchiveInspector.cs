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
            using var archive = new ZipArchive(file, ZipArchiveMode.Read, leaveOpen: false);

            string kind = IdentifyContainer(archive.Entries.Select(entry => entry.FullName));
            InspectEntries(archive, string.Empty, 0, budget, cancellationToken);

            string note = budget.Notes.Count > 0
                ? string.Join(" ", budget.Notes)
                : "Archive metadata listed. Candidate nested archives were read into bounded in-memory buffers for directory inspection only; no entries were written to disk or executed.";

            return new ArchiveInspection(kind, budget.Entries, budget.JavaClasses, note);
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
    string? Note);
