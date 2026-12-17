using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Extracts printable ASCII strings from binary files.
/// Uses the optional Rust native engine when its DLL is available and falls back
/// to a bounded managed implementation when it is not.
/// </summary>
internal static class BinaryStringExtractor
{
    private const long MaximumScanBytes = 50L * 1024 * 1024 * 1024;
    private const int MaximumStringLength = 512;
    private const int MinimumStringLength = 5;
    private const int MaximumResults = 2_000;
    private const int BufferSize = 128 * 1024;
    private static readonly Lazy<NativeFunctions?> Native = new(LoadNative);

    public static BinaryStringScanInfo Extract(string path)
    {
        NativeFunctions? native = Native.Value;
        if (native is not null)
        {
            try
            {
                BinaryStringScanInfo? result = native.Extract(path, MaximumResults);
                if (result is not null)
                    return result;
            }
            catch
            {
                // A missing or faulty optional DLL must not prevent file inspection.
            }
        }

        return ExtractManaged(path);
    }

    private static BinaryStringScanInfo ExtractManaged(string path)
    {
        var strings = new List<BinaryStringInfo>();
        using var stream = new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read,
            BufferSize, FileOptions.SequentialScan);

        long limit = Math.Min(stream.Length, MaximumScanBytes);
        byte[] buffer = new byte[BufferSize];
        var current = new List<byte>(128);
        long currentOffset = 0;
        long scanned = 0;
        bool overlong = false;
        bool resultLimitReached = false;

        while (scanned < limit && strings.Count < MaximumResults)
        {
            int requested = (int)Math.Min(buffer.Length, limit - scanned);
            int read = stream.Read(buffer, 0, requested);
            if (read == 0)
                break;

            int consumed = 0;
            for (; consumed < read; consumed++)
            {
                byte value = buffer[consumed];
                bool printable = value is >= 0x20 and <= 0x7E;
                if (printable)
                {
                    if (current.Count == 0 && !overlong)
                        currentOffset = scanned + consumed;

                    if (!overlong)
                    {
                        if (current.Count < MaximumStringLength)
                            current.Add(value);
                        else
                        {
                            current.Clear();
                            overlong = true;
                        }
                    }
                }
                else
                {
                    AddCurrent();
                    overlong = false;
                }

                if (resultLimitReached)
                {
                    consumed++;
                    break;
                }
            }

            scanned += consumed;
            if (resultLimitReached)
                break;
        }

        if (!resultLimitReached && strings.Count < MaximumResults)
            AddCurrent();

        bool truncated = stream.Length > scanned || resultLimitReached;
        return new BinaryStringScanInfo(
            "C# managed fallback", scanned, truncated, strings);

        void AddCurrent()
        {
            if (!overlong && current.Count >= MinimumStringLength)
            {
                strings.Add(new BinaryStringInfo(
                    currentOffset,
                    "ASCII",
                    Encoding.ASCII.GetString(CollectionsMarshal.AsSpan(current))));
                if (strings.Count >= MaximumResults)
                    resultLimitReached = true;
            }
            current.Clear();
        }
    }

    private static NativeFunctions? LoadNative()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        string libraryPath = Path.Combine(AppContext.BaseDirectory, "umveil_native.dll");
        if (!NativeLibrary.TryLoad(libraryPath, out IntPtr library))
            return null;

        try
        {
            var extract = Marshal.GetDelegateForFunctionPointer<ExtractDelegate>(
                NativeLibrary.GetExport(library, "umveil_extract_ascii_strings"));
            var free = Marshal.GetDelegateForFunctionPointer<FreeDelegate>(
                NativeLibrary.GetExport(library, "umveil_free_string"));
            return new NativeFunctions(library, extract, free);
        }
        catch
        {
            NativeLibrary.Free(library);
            return null;
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr ExtractDelegate(IntPtr pathUtf16, nuint pathLength, nuint maxResults);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void FreeDelegate(IntPtr value);

    private sealed class NativeFunctions(IntPtr library, ExtractDelegate extract, FreeDelegate free)
    {
        // Retaining the module handle keeps the native entry points valid for the process lifetime.
        private readonly IntPtr _library = library;

        public BinaryStringScanInfo? Extract(string path, int maxResults)
        {
            IntPtr pathPointer = Marshal.StringToHGlobalUni(path);
            IntPtr jsonPointer = IntPtr.Zero;
            try
            {
                jsonPointer = extract(pathPointer, (nuint)path.Length, (nuint)maxResults);
                if (jsonPointer == IntPtr.Zero)
                    return null;

                string? json = Marshal.PtrToStringUTF8(jsonPointer);
                if (string.IsNullOrWhiteSpace(json))
                    return null;

                using JsonDocument document = JsonDocument.Parse(json);
                JsonElement root = document.RootElement;
                if (root.TryGetProperty("error", out _))
                    return null;

                long scannedBytes = root.GetProperty("scannedBytes").GetInt64();
                bool truncated = root.GetProperty("truncated").GetBoolean();
                var strings = new List<BinaryStringInfo>();
                foreach (JsonElement item in root.GetProperty("strings").EnumerateArray())
                {
                    strings.Add(new BinaryStringInfo(
                        item.GetProperty("offset").GetInt64(),
                        item.GetProperty("encoding").GetString() ?? "ASCII",
                        item.GetProperty("value").GetString() ?? string.Empty));
                }

                return new BinaryStringScanInfo("Rust native engine", scannedBytes, truncated, strings);
            }
            finally
            {
                if (jsonPointer != IntPtr.Zero)
                    free(jsonPointer);
                Marshal.FreeHGlobal(pathPointer);
                GC.KeepAlive(_library);
            }
        }
    }
}
