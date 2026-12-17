using System.IO.Compression;
using System.Text.RegularExpressions;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Inspects ZIP central-directory metadata only. It never extracts or executes entries.
/// </summary>
public sealed class ArchiveInspector
{
    private const long MaximumArchiveBytes = 128L * 1024 * 1024;
    private const int MaximumEntries = 10_000;
    private const ulong MaximumTotalUncompressedBytes = 1024UL * 1024 * 1024;
    private const long SuspiciousEntryMinimumBytes = 1024L * 1024;
    private const double SuspiciousCompressionRatio = 100.0;

    public ArchiveInspection Inspect(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var fileInfo = new FileInfo(path);
        if (!fileInfo.Exists)
            return new ArchiveInspection("ZIP archive", Array.Empty<ArchiveEntryInfo>(), "Archive file does not exist.");

        if (fileInfo.Length > MaximumArchiveBytes)
            return new ArchiveInspection("ZIP archive", Array.Empty<ArchiveEntryInfo>(),
                $"Archive listing skipped: file exceeds the {MaximumArchiveBytes / 1024 / 1024} MiB limit.");

        var entries = new List<ArchiveEntryInfo>();
        ulong totalUncompressed = 0;
        string? note = null;

        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var archive = new ZipArchive(file, ZipArchiveMode.Read, leaveOpen: false);

            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (entries.Count >= MaximumEntries)
                {
                    note = $"Entry limit reached ({MaximumEntries}); remaining entries were omitted.";
                    break;
                }

                long uncompressed = entry.Length;
                long compressed = entry.CompressedLength;
                if (uncompressed < 0 || compressed < 0)
                    continue;

                if ((ulong)uncompressed > MaximumTotalUncompressedBytes - totalUncompressed)
                {
                    note = "Uncompressed size budget reached; remaining entries were omitted.";
                    break;
                }

                totalUncompressed += (ulong)uncompressed;
                bool isDirectory = entry.FullName.EndsWith("/", StringComparison.Ordinal) ||
                    entry.FullName.EndsWith("\\", StringComparison.Ordinal);
                bool unsafePath = IsUnsafePath(entry.FullName);
                double ratio = uncompressed == 0 ? 0 : (double)uncompressed / Math.Max(1, compressed);
                bool suspiciousRatio = uncompressed >= SuspiciousEntryMinimumBytes &&
                    ratio >= SuspiciousCompressionRatio;

                entries.Add(new ArchiveEntryInfo(
                    entry.FullName,
                    uncompressed,
                    compressed,
                    $"{ratio.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture)}:1",
                    isDirectory,
                    unsafePath,
                    suspiciousRatio));
            }

            string kind = IdentifyContainer(entries.Select(entry => entry.Path));
            return new ArchiveInspection(kind, entries, note ??
                "Archive metadata listed only. No entry was extracted or executed.");
        }
        catch (InvalidDataException exception)
        {
            return new ArchiveInspection("ZIP archive", entries,
                $"Archive central directory could not be read: {exception.Message}");
        }
        catch (IOException exception)
        {
            return new ArchiveInspection("ZIP archive", entries,
                $"Archive could not be read: {exception.Message}");
        }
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
    string? Note);
