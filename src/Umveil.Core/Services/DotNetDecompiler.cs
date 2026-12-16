using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;

namespace Umveil.Core.Services;

/// <summary>
/// Decompiles managed .NET assemblies to readable C# source.
/// This service parses metadata and IL; it never executes the inspected assembly.
/// </summary>
public sealed class DotNetDecompiler
{
    // Prevent unexpectedly large files from exhausting memory during parsing/decompilation.
    private const long MaximumInputBytes = 128L * 1024 * 1024;

    public Task<string> DecompileAsync(
        string path,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("Путь к сборке не указан.", nameof(path));

        string fullPath = Path.GetFullPath(path);
        var fileInfo = new FileInfo(fullPath);

        if (!fileInfo.Exists)
            throw new FileNotFoundException("Файл сборки не найден.", fullPath);

        if (fileInfo.Length == 0)
            throw new InvalidDataException("Выбранный файл пуст.");

        if (fileInfo.Length > MaximumInputBytes)
        {
            throw new InvalidDataException(
                $"Размер файла превышает ограничение Umveil ({MaximumInputBytes / 1024 / 1024} MB).");
        }

        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            // ILSpy's decompiler works on metadata and IL. It does not load the
            // inspected program for execution.
            var settings = new DecompilerSettings();
            var decompiler = new CSharpDecompiler(fullPath, settings);
            string source = decompiler.DecompileWholeModuleAsString();

            cancellationToken.ThrowIfCancellationRequested();

            if (string.IsNullOrWhiteSpace(source))
                throw new InvalidDataException("Декомпилятор не вернул исходный код.");

            return source;
        }, cancellationToken);
    }
}
