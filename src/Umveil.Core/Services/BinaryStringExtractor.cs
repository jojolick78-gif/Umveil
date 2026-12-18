using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

internal static class BinaryStringExtractor
{
    private const long MaximumScanBytes = 50L * 1024 * 1024 * 1024;
    private const int MaximumStringLength = 512;
    private const int MinimumStringLength = 5;
    private const int MaximumResults = 2_000;
    private const int BufferSize = 128 * 1024;
    private static readonly Lazy<NativeFunctions?> Native = new(LoadNative);
    private static readonly CancelDelegate NativeCancel = CheckNativeCancellation;
    private static readonly ProgressDelegate NativeProgress = ReportNativeProgress;

    public static BinaryStringScanInfo Extract(string path, CancellationToken cancellationToken = default,
        IProgress<AnalysisProgress>? progress = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var native=Native.Value;
        if(native is not null)
        {
            try {
                var result=native.Extract(path,MaximumResults,cancellationToken,progress);
                if(result is not null) return result;
            }
            catch(OperationCanceledException){throw;}
            catch { /* Use the managed implementation when the optional native engine is unavailable. */ }
        }
        return ExtractManaged(path,cancellationToken,progress);
    }

    internal static BinaryStringScanInfo ExtractManaged(string path,CancellationToken cancellationToken,
        IProgress<AnalysisProgress>? progress)
    {
        using var stream = new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read,
            BufferSize, FileOptions.SequentialScan);
        return ExtractManaged(stream, cancellationToken, progress);
    }

    internal static BinaryStringScanInfo ExtractManaged(Stream stream, CancellationToken cancellationToken,
        IProgress<AnalysisProgress>? progress = null)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead || !stream.CanSeek)
            throw new ArgumentException("The stream must be readable and seekable.", nameof(stream));

        var strings=new List<BinaryStringInfo>();
        long initialLength = stream.Length;
        long limit = Math.Min(initialLength, MaximumScanBytes), scanned = 0, nextProgress = 1024 * 1024;
        byte[] buffer=new byte[BufferSize];
        var frequencies = new long[256];
        long profiledBytes = 0, printableBytes = 0, zeroBytes = 0;
        var ascii=new List<byte>(128); var wide=new List<char>(128);
        long asciiOffset=0,wideOffset=0,pendingOffset=0;
        byte? pendingLow=null;
        bool asciiLong=false,wideLong=false,limitReached=false;
        progress?.Report(new AnalysisProgress("ProgressStringScan",0,limit));

        while(scanned<limit&&!limitReached)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int read=stream.Read(buffer,0,(int)Math.Min(buffer.Length,limit-scanned));
            if(read==0)break;

            for(int i=0;i<read&&!limitReached;i++)
            {
                byte b=buffer[i];
                if(b is >=0x20 and <=0x7e)
                {
                    if(ascii.Count==0&&!asciiLong)asciiOffset=scanned+i;
                    if(!asciiLong){if(ascii.Count<MaximumStringLength)ascii.Add(b);else{ascii.Clear();asciiLong=true;}}
                }
                else { FlushAscii(); asciiLong=false; }
            }

            if(!limitReached)
            {
                int pos=0;
                if(pendingLow.HasValue)
                {
                    ConsumeWide(pendingLow.Value,buffer[0],pendingOffset);
                    pendingLow=null; pos=1;
                }
                for(;pos+1<read&&!limitReached;)
                {
                    long absolute=scanned+pos;
                    if((absolute&1)!=0){pos++;continue;}
                    ConsumeWide(buffer[pos],buffer[pos+1],absolute);pos+=2;
                }
                if(!limitReached&&pos<read&&((scanned+pos)&1)==0)
                {pendingLow=buffer[pos];pendingOffset=scanned+pos;}
            }

            int profileCount = read;
            for (int i = 0; i < profileCount; i++)
            {
                byte value = buffer[i];
                frequencies[value]++;
                profiledBytes++;
                if (value is >= 0x20 and <= 0x7e) printableBytes++;
                if (value == 0) zeroBytes++;
            }
            scanned += profileCount;
            if(scanned>=nextProgress||scanned==limit||limitReached)
            {progress?.Report(new AnalysisProgress("ProgressStringScan",scanned,limit));nextProgress=scanned+1024*1024;}
        }
        if(!limitReached){FlushAscii();FlushWide();}
        strings.Sort((a,b)=>a.Offset.CompareTo(b.Offset));
        double entropy = 0;
        if (profiledBytes > 0)
        {
            foreach (long count in frequencies)
            {
                if (count == 0) continue;
                double probability = count / (double)profiledBytes;
                entropy -= probability * Math.Log2(probability);
            }
        }
        double printablePercent = profiledBytes == 0 ? 0 : printableBytes * 100d / profiledBytes;
        double zeroPercent = profiledBytes == 0 ? 0 : zeroBytes * 100d / profiledBytes;
        var profile = new BinaryContentProfile(profiledBytes, entropy, printablePercent, zeroPercent);
        return new BinaryStringScanInfo("C# managed fallback", scanned,
            stream.Length != initialLength || stream.Length > scanned || limitReached, strings, profile);

        void FlushAscii()
        {
            if(!asciiLong&&ascii.Count>=MinimumStringLength)
            {
                strings.Add(new BinaryStringInfo(asciiOffset,"ASCII",
                    Encoding.ASCII.GetString(CollectionsMarshal.AsSpan(ascii))));
                if(strings.Count>=MaximumResults)limitReached=true;
            }
            ascii.Clear();
        }
        void FlushWide()
        {
            if(!wideLong&&wide.Count>=MinimumStringLength)
            {
                strings.Add(new BinaryStringInfo(wideOffset,"UTF-16LE",new string(wide.ToArray())));
                if(strings.Count>=MaximumResults)limitReached=true;
            }
            wide.Clear();
        }
        void ConsumeWide(byte low,byte high,long offset)
        {
            if(low is >=0x20 and <=0x7e&&high==0)
            {
                if(wide.Count==0&&!wideLong)wideOffset=offset;
                if(!wideLong){if(wide.Count<MaximumStringLength)wide.Add((char)low);else{wide.Clear();wideLong=true;}}
            }
            else {FlushWide();wideLong=false;}
        }
    }

    private static NativeFunctions? LoadNative()
    {
        if(!OperatingSystem.IsWindows())return null;
        string path=Path.Combine(AppContext.BaseDirectory,"umveil_native.dll");
        if(!NativeLibrary.TryLoad(path,out IntPtr library))return null;
        try{
            var extract=Marshal.GetDelegateForFunctionPointer<ExtractDelegate>(
                NativeLibrary.GetExport(library,"umveil_extract_ascii_strings_controlled"));
            var free=Marshal.GetDelegateForFunctionPointer<FreeDelegate>(
                NativeLibrary.GetExport(library,"umveil_free_string"));
            return new NativeFunctions(library,extract,free);
        }catch{NativeLibrary.Free(library);return null;}
    }
    private static byte CheckNativeCancellation(IntPtr data)
    {
        try{return ((ScanState?)GCHandle.FromIntPtr(data).Target)?.Token.IsCancellationRequested==true?(byte)1:(byte)0;}
        catch{return 1;}
    }
    private static void ReportNativeProgress(ulong done,ulong total,IntPtr data)
    {
        try{
            var state=(ScanState?)GCHandle.FromIntPtr(data).Target;
            state?.Progress?.Report(new AnalysisProgress("ProgressStringScan",checked((long)done),checked((long)total)));
        }catch{/* Do not allow exceptions to cross the native ABI. */}
    }
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr ExtractDelegate(IntPtr path,nuint pathLength,nuint maxResults,
        CancelDelegate cancel,ProgressDelegate progress,IntPtr data);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate byte CancelDelegate(IntPtr data);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate void ProgressDelegate(ulong done,ulong total,IntPtr data);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate void FreeDelegate(IntPtr value);
    private sealed record ScanState(CancellationToken Token,IProgress<AnalysisProgress>? Progress);
    private sealed class NativeFunctions(IntPtr library,ExtractDelegate extract,FreeDelegate free)
    {
        private readonly IntPtr _library=library;
        public BinaryStringScanInfo? Extract(string path,int max,CancellationToken token,IProgress<AnalysisProgress>? progress)
        {
            IntPtr pathPtr=Marshal.StringToHGlobalUni(path),jsonPtr=IntPtr.Zero;
            GCHandle handle=GCHandle.Alloc(new ScanState(token,progress));
            try{
                jsonPtr=extract(pathPtr,(nuint)path.Length,(nuint)max,NativeCancel,NativeProgress,GCHandle.ToIntPtr(handle));
                if(jsonPtr==IntPtr.Zero)return null;
                string? json=Marshal.PtrToStringUTF8(jsonPtr);
                if(string.IsNullOrWhiteSpace(json))return null;
                using var doc=JsonDocument.Parse(json);var root=doc.RootElement;
                if(root.TryGetProperty("cancelled",out var cancelled)&&cancelled.ValueKind==JsonValueKind.True)
                    throw new OperationCanceledException(token);
                if(root.TryGetProperty("error",out _))return null;
                var values=root.GetProperty("strings").EnumerateArray().Select(item=>
                    new BinaryStringInfo(item.GetProperty("offset").GetInt64(),
                        item.GetProperty("encoding").GetString()??"ASCII",
                        item.GetProperty("value").GetString()??string.Empty)).ToArray();
                var profileJson = root.GetProperty("profile");
                var profile = new BinaryContentProfile(
                    profileJson.GetProperty("sampledBytes").GetInt64(),
                    profileJson.GetProperty("shannonEntropyBits").GetDouble(),
                    profileJson.GetProperty("printablePercent").GetDouble(),
                    profileJson.GetProperty("zeroBytePercent").GetDouble());
                return new BinaryStringScanInfo(root.GetProperty("engine").GetString()??"Rust native engine",
                    root.GetProperty("scannedBytes").GetInt64(),root.GetProperty("truncated").GetBoolean(),values,profile);
            }finally{
                if(jsonPtr!=IntPtr.Zero)free(jsonPtr);
                handle.Free();Marshal.FreeHGlobal(pathPtr);
                GC.KeepAlive(_library);GC.KeepAlive(NativeCancel);GC.KeepAlive(NativeProgress);
            }
        }
    }
}