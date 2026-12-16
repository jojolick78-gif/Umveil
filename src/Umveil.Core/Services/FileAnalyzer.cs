using System.Security.Cryptography;
using System.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

public sealed class FileAnalyzer
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public async Task<AnalysisResult> AnalyzeAsync(string path, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("Путь к файлу не указан.", nameof(path));

        string fullPath = Path.GetFullPath(path);
        var fileInfo = new FileInfo(fullPath);

        if (!fileInfo.Exists)
            throw new FileNotFoundException("Файл не найден.", fullPath);

        if ((fileInfo.Attributes & FileAttributes.Directory) != 0)
            throw new ArgumentException("Выбранный путь является папкой, а не файлом.", nameof(path));

        await using var stream = new FileStream(
            fullPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 128 * 1024,
            options: FileOptions.Asynchronous | FileOptions.SequentialScan);

        long size = stream.Length;
        DateTime lastWriteUtc = fileInfo.LastWriteTimeUtc;

        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken);
        string sha256 = Convert.ToHexString(hash);

        stream.Position = 0;
        int headerLength = (int)Math.Min(4096, stream.Length);
        byte[] header = new byte[headerLength];

        if (headerLength > 0)
            await stream.ReadExactlyAsync(header.AsMemory(), cancellationToken);

        string extension = Path.GetExtension(fullPath);
        string format = DetectFormat(header, extension);
        string confidence = format.StartsWith("Неизвестный", StringComparison.Ordinal)
            ? "Низкая"
            : "Высокая";

        PeInspection? pe = null;
        if (format.StartsWith("Windows PE", StringComparison.Ordinal))
        {
            stream.Position = 0;
            pe = PeInspector.TryInspect(stream);
            if (pe is null)
            {
                format = "Windows PE candidate (MZ; заголовки неполные или повреждены)";
                confidence = "Средняя";
            }
            else
            {
                format = "Windows Portable Executable (PE)";
            }
        }

        IReadOnlyList<PeApiIndicator> apiIndicators = pe is null
            ? Array.Empty<PeApiIndicator>()
            : new PeApiAnalyzer().Analyze(pe.Imports);

        var notes = new List<string>
        {
            "Файл не запускался. Первичный анализ выполнен только чтением.",
            $"Расширение: {(string.IsNullOrEmpty(extension) ? "(нет)" : extension)}"
        };

        if (pe is not null)
        {
            notes.Add($"Архитектура: {pe.Architecture}.");
            notes.Add(pe.IsManaged
                ? "Обнаружена CLR Directory: файл похож на управляемую .NET-сборку. Это не доказывает, что исходный язык — C#."
                : "Признаков CLR Directory в PE Optional Header не обнаружено. Это не позволяет установить точный нативный язык.");
            notes.Add($"Секций PE прочитано: {pe.Sections.Count}.");
            notes.Add($"Импортов PE прочитано: {pe.Imports.Count}.");
            notes.Add($"Экспортов PE прочитано: {pe.Exports.Count}.");
            notes.Add($"API-сигналов для ручной проверки: {apiIndicators.Count}.");
        }
        else if (format.Contains("ZIP", StringComparison.Ordinal))
        {
            notes.Add("Обнаружен ZIP-контейнер. Для определения APK/JAR и анализа содержимого потребуется отдельный модуль архивов.");
        }
        else if (format.StartsWith("Неизвестный", StringComparison.Ordinal))
        {
            notes.Add("Формат не удалось определить по сигнатуре первых байтов.");
        }

        string? runtimeOrLanguage = pe?.RuntimeOrLanguage;
        if (runtimeOrLanguage is null && format.StartsWith("Text", StringComparison.Ordinal))
            runtimeOrLanguage = GuessContainerLanguage(extension);

        return new AnalysisResult(
            Path.GetFileName(fullPath),
            fullPath,
            size,
            lastWriteUtc,
            sha256,
            format,
            confidence,
            pe?.Architecture,
            runtimeOrLanguage,
            pe?.Subsystem,
            pe?.IsManaged,
            pe?.EntryPointRva,
            notes,
            pe?.Sections ?? Array.Empty<PeSectionInfo>(),
            pe?.Imports ?? Array.Empty<PeImportInfo>(),
            pe?.Exports ?? Array.Empty<PeExportInfo>(),
            apiIndicators);
    }

    private static string DetectFormat(ReadOnlySpan<byte> header, string extension)
    {
        if (header.Length == 0)
            return "Пустой файл";

        if (header.Length >= 2 && header[0] == (byte)'M' && header[1] == (byte)'Z')
            return "Windows PE candidate (MZ)";

        if (header.Length >= 4 &&
            header[0] == 0x7F && header[1] == (byte)'E' &&
            header[2] == (byte)'L' && header[3] == (byte)'F')
            return "ELF executable / shared object";

        if (header.Length >= 4 && header[..4].SequenceEqual(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE }))
            return "Java class bytecode";

        if (header.Length >= 4)
        {
            uint magic = BitConverter.ToUInt32(header[..4]);
            if (magic is 0xFEEDFACE or 0xCEFAEDFE or 0xFEEDFACF or 0xCFFAEDFE)
                return "Mach-O / Universal binary";
        }

        if (header.Length >= 4 &&
            header[0] == (byte)'P' && header[1] == (byte)'K' &&
            (header[2] == 0x03 || header[2] == 0x05 || header[2] == 0x07))
        {
            return "ZIP container";
        }

        if (header.Length >= 5 && header[..5].SequenceEqual("%PDF-"u8))
            return "PDF document";

        if (header.Length >= 8 &&
            header[0] == 0x89 && header[1] == 0x50 &&
            header[2] == 0x4E && header[3] == 0x47 &&
            header[4] == 0x0D && header[5] == 0x0A &&
            header[6] == 0x1A && header[7] == 0x0A)
            return "PNG image";

        if (header.Length >= 3 && header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF)
            return "JPEG image";

        if (header.Length >= 6 &&
            (header[..6].SequenceEqual("GIF87a"u8) || header[..6].SequenceEqual("GIF89a"u8)))
            return "GIF image";

        if (LooksLikeText(header))
            return "Text / source / configuration file";

        return "Неизвестный бинарный формат";
    }

    private static bool LooksLikeText(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0 || data.IndexOf((byte)0) >= 0)
            return false;

        try
        {
            _ = StrictUtf8.GetString(data);
            foreach (byte value in data)
            {
                if (value is not (9 or 10 or 13) && value < 32)
                    return false;
            }
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }

    private static string? GuessContainerLanguage(string extension) =>
        extension.ToLowerInvariant() switch
        {
            ".cs" => "C# source text (по расширению; требуется разбор содержимого)",
            ".java" => "Java source text (по расширению; требуется разбор содержимого)",
            ".kt" => "Kotlin source text (по расширению; требуется разбор содержимого)",
            ".py" => "Python source text (по расширению; требуется разбор содержимого)",
            ".js" or ".mjs" or ".cjs" => "JavaScript source text (по расширению; требуется разбор содержимого)",
            ".ts" => "TypeScript source text (по расширению; требуется разбор содержимого)",
            ".go" => "Go source text (по расширению; требуется разбор содержимого)",
            ".rs" => "Rust source text (по расширению; требуется разбор содержимого)",
            ".cpp" or ".cc" or ".cxx" or ".c" or ".h" or ".hpp" => "C/C++ source text (по расширению; требуется разбор содержимого)",
            ".ps1" => "PowerShell source text (по расширению; требуется разбор содержимого)",
            _ => null
        };
}
