using System.IO;
using System.Reflection.PortableExecutable;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.Metadata;

namespace Umveil.Core.Services;

/// <summary>
/// Decompiles managed .NET assemblies to readable C# source.
/// Input is loaded through a bounded read-only snapshot; the inspected assembly is never executed.
/// </summary>
public sealed class DotNetDecompiler
{
    private const long MaximumInputBytes = 128L * 1024 * 1024;

    public Task<string> DecompileAsync(
        string path,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("Assembly path was not specified.", nameof(path));

        string fullPath = Path.GetFullPath(path);

        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            using var inputStream = new FileStream(
                fullPath, FileMode.Open, FileAccess.Read, FileShare.Read,
                bufferSize: 128 * 1024,
                options: FileOptions.SequentialScan);
            byte[] image = BoundedFileReader.ReadAllBytes(
                inputStream, MaximumInputBytes, cancellationToken);

            using var snapshotStream = new MemoryStream(image, writable: false);
            using var module = new PEFile(
                fullPath, snapshotStream, PEStreamOptions.PrefetchEntireImage);

            string targetFramework = module.Metadata.DetectTargetFrameworkId();
            var resolver = new UniversalAssemblyResolver(
                fullPath,
                throwOnError: false,
                targetFramework,
                streamOptions: PEStreamOptions.PrefetchMetadata);
            var settings = new DecompilerSettings();
            var decompiler = new CSharpDecompiler(module, resolver, settings);
            string source = decompiler.DecompileWholeModuleAsString();

            cancellationToken.ThrowIfCancellationRequested();

            if (string.IsNullOrWhiteSpace(source))
                throw new InvalidDataException("The decompiler returned no source code.");

            return source;
        }, cancellationToken);
    }
}
