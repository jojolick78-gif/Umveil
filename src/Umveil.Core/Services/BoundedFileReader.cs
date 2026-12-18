using System.IO;

namespace Umveil.Core.Services;

/// <summary>
/// Reads an input image from a single opened stream with a strict memory ceiling.
/// The opened handle prevents later write opens, and the stream length is rechecked
/// after the read to reject files that change while being loaded.
/// </summary>
internal static class BoundedFileReader
{
    private const int BufferSize = 128 * 1024;

    public static byte[] ReadAllBytes(
        string path,
        long maximumBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: BufferSize,
            options: FileOptions.SequentialScan);
        return ReadAllBytes(stream, maximumBytes, cancellationToken);
    }

    public static byte[] ReadAllBytes(
        Stream stream,
        long maximumBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        cancellationToken.ThrowIfCancellationRequested();

        if (!stream.CanRead || !stream.CanSeek)
            throw new ArgumentException("The input stream must be readable and seekable.", nameof(stream));
        if (maximumBytes <= 0)
            throw new ArgumentOutOfRangeException(nameof(maximumBytes));

        long start = stream.Position;
        long initialLength = stream.Length;
        if (start < 0 || initialLength < start)
            throw new InvalidDataException("The input stream position is outside its declared length.");

        long remaining = initialLength - start;
        if (remaining <= 0 || remaining > maximumBytes || remaining > int.MaxValue)
            throw new InvalidDataException(
                $"Input length must be between 1 byte and {Math.Min(maximumBytes, int.MaxValue):N0} bytes.");

        byte[] result = GC.AllocateUninitializedArray<byte>((int)remaining);
        int totalRead = 0;
        while (totalRead < result.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int requested = Math.Min(BufferSize, result.Length - totalRead);
            int read = stream.Read(result, totalRead, requested);
            if (read == 0)
                throw new EndOfStreamException("The input file ended before the bounded read completed.");
            totalRead += read;
        }

        if (stream.Length != initialLength || stream.Position != initialLength)
            throw new InvalidDataException("The input file length changed while it was being read.");

        cancellationToken.ThrowIfCancellationRequested();
        return result;
    }
}
