using System.IO;
using System.Reflection.Metadata;
using System.Security.Cryptography;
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
        CancellationToken cancellationToken = default) =>
        DecompileCoreAsync(path, expectedHash: null, cancellationToken);

    public Task<string> DecompileAsync(
        string path,
        string expectedSha256,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(expectedSha256))
            throw new ArgumentException("Expected SHA-256 was not specified.", nameof(expectedSha256));

        byte[] expectedHash;
        try
        {
            expectedHash = Convert.FromHexString(expectedSha256);
        }
        catch (FormatException exception)
        {
            throw new ArgumentException("Expected SHA-256 must be a 64-character hexadecimal value.",
                nameof(expectedSha256), exception);
        }

        if (expectedHash.Length != SHA256.HashSizeInBytes)
            throw new ArgumentException("Expected SHA-256 must be a 64-character hexadecimal value.",
                nameof(expectedSha256));

        return DecompileCoreAsync(path, expectedHash, cancellationToken);
    }

    private Task<string> DecompileCoreAsync(
        string path,
        byte[]? expectedHash,
        CancellationToken cancellationToken)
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

            if (expectedHash is not null)
            {
                byte[] actualHash = SHA256.HashData(image);
                if (!CryptographicOperations.FixedTimeEquals(expectedHash, actualHash))
                {
                    throw new InvalidDataException(
                        "The assembly snapshot differs from the SHA-256 captured during initial analysis. Analyze it again.");
                }
            }

            using var snapshotStream = new MemoryStream(image, writable: false);
            var settings = new DecompilerSettings
            {
                LoadInMemory = true
            };
            MetadataReaderOptions metadataOptions = settings.ApplyWindowsRuntimeProjections
                ? MetadataReaderOptions.ApplyWindowsRuntimeProjections
                : MetadataReaderOptions.None;
            using var module = new PEFile(
                fullPath,
                snapshotStream,
                PEStreamOptions.PrefetchEntireImage,
                metadataOptions);

            var resolver = new UniversalAssemblyResolver(
                fullPath,
                settings.ThrowOnAssemblyResolveErrors,
                module.DetectTargetFrameworkId(),
                module.DetectRuntimePack(),
                settings.LoadInMemory ? PEStreamOptions.PrefetchMetadata : PEStreamOptions.Default,
                metadataOptions);
            var decompiler = new CSharpDecompiler(module, resolver, settings)
            {
                CancellationToken = cancellationToken
            };
            string source = decompiler.DecompileWholeModuleAsString();

            cancellationToken.ThrowIfCancellationRequested();

            if (string.IsNullOrWhiteSpace(source))
                throw new InvalidDataException("The decompiler returned no source code.");

            return source;
        }, cancellationToken);
    }
}
