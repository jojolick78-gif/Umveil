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
            throw new ArgumentException("Assembly path was not specified.", nameof(path));

        string fullPath = Path.GetFullPath(path);
        var fileInfo = new FileInfo(fullPath);

        if (!fileInfo.Exists)
            throw new FileNotFoundException("Assembly file was not found.", fullPath);

        if (fileInfo.Length == 0)
            throw new InvalidDataException("The selected file is empty.");

        if (fileInfo.Length > MaximumInputBytes)
        {
            throw new InvalidDataException(
                $"File size exceeds the Umveil limit ({MaximumInputBytes / 1024 / 1024} MB).");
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
                throw new InvalidDataException("The decompiler returned no source code.");

            return source;
        }, cancellationToken);
    }
}
