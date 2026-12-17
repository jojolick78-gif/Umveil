using System.Buffers.Binary;

namespace Umveil.Core.Services;

using Umveil.Core.Models;

/// <summary>
/// Read-only parser for the modern (PEP 552) CPython .pyc header.
/// It deliberately does not deserialize marshal payloads or execute Python code.
/// </summary>
public static class PythonBytecodeInspector
{
    public const int HeaderSize = 16;
    private const byte CarriageReturn = 0x0D;
    private const byte LineFeed = 0x0A;
    private const byte MarshalCodeObject = (byte)'c';
    private const byte MarshalFlagReference = 0x80;
    private const ushort FirstPep552Magic = 3394;

    public static bool LooksLikePyc(ReadOnlySpan<byte> header)
    {
        if (header.Length < HeaderSize)
            return false;

        ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(header);
        if (magic < FirstPep552Magic || header[2] != CarriageReturn || header[3] != LineFeed)
            return false;

        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(header[4..8]);
        return (flags & ~3u) == 0 && ((flags & 2u) == 0 || (flags & 1u) != 0);
    }

    public static PythonBytecodeMetadata? TryInspect(Stream stream, long fileLength)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead || !stream.CanSeek || fileLength < HeaderSize + 1 || stream.Length < fileLength)
            return null;

        try
        {
            Span<byte> header = stackalloc byte[HeaderSize + 1];
            stream.Position = 0;
            stream.ReadExactly(header);

            ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(header);
            if (magic < FirstPep552Magic || header[2] != CarriageReturn || header[3] != LineFeed)
                return null;

            uint flags = BinaryPrimitives.ReadUInt32LittleEndian(header[4..8]);
            if ((flags & ~3u) != 0 || ((flags & 2u) != 0 && (flags & 1u) == 0))
                return null;

            byte rootTag = header[HeaderSize];
            byte rootType = (byte)(rootTag & ~MarshalFlagReference);
            if (rootType != MarshalCodeObject)
                return null;

            bool hashBased = (flags & 1u) != 0;
            bool checkSource = hashBased && (flags & 2u) != 0;
            string cacheMode = hashBased
                ? (checkSource ? "Checked source hash" : "Unchecked source hash")
                : "Timestamp and source-size cache";

            string? sourceHash = hashBased ? Convert.ToHexString(header[8..16]) : null;
            uint? sourceTimestamp = hashBased
                ? null
                : BinaryPrimitives.ReadUInt32LittleEndian(header[8..12]);
            uint? sourceSize = hashBased
                ? null
                : BinaryPrimitives.ReadUInt32LittleEndian(header[12..16]);

            var notes = new List<string>
            {
                "The 16-byte PEP 552 header and root marshal type marker were inspected before any deeper parsing.",
                "The marshal payload is never passed to a Python runtime or standard marshal loader; a separate bounded reader handles only explicitly supported code-object layouts.",
                "Code-object metadata and the CPython 3.11 base wordcode view are not source decompilation or bytecode verification."
            };

            if (rootTag == (MarshalCodeObject | MarshalFlagReference))
                notes.Add("The root marshal code-object marker carries FLAG_REF.");
            if (magic > 3666)
                notes.Add("The magic number is newer than the known CPython 3.15 release value; the exact future interpreter version is not inferred.");

            return new PythonBytecodeMetadata(
                magic,
                ResolveVersion(magic),
                flags,
                hashBased,
                checkSource,
                cacheMode,
                sourceHash,
                sourceTimestamp,
                sourceSize,
                rootTag,
                "Marshal code object",
                fileLength - HeaderSize,
                notes);
        }
        catch (EndOfStreamException)
        {
            return null;
        }
    }

    private static string ResolveVersion(ushort magic) => magic switch
    {
        3394 => "CPython 3.7",
        3413 => "CPython 3.8",
        3425 => "CPython 3.9",
        3439 => "CPython 3.10",
        3495 => "CPython 3.11",
        3531 => "CPython 3.12",
        3571 => "CPython 3.13",
        3627 => "CPython 3.14",
        3666 => "CPython 3.15",
        >= 3700 and <= 3710 => "CPython 3.16 development",
        _ => $"CPython (unmapped magic {magic})"
    };
}
