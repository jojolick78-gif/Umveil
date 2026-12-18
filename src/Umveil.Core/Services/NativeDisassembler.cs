using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Iced.Intel;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Produces bounded x86/x64 disassembly, partial control-flow blocks and
/// experimental C-like pseudocode previews for native PE code ranges. It
/// reads bytes only and never loads or executes the inspected target.
/// </summary>
public sealed class NativeDisassembler
{
    private const long MaximumInputBytes = 128L * 1024 * 1024;
    private const int MaximumSections = 96;
    private const int MaximumTargets = 64;
    private const int MaximumRuntimeFunctionRecords = 16_384;
    private const int MaximumBytesPerTarget = 0x800;
    private const int MaximumInstructionsPerTarget = 512;
    private const int MaximumCallReferences = 2048;
    private const uint ImageScnMemExecute = 0x20000000;

    private sealed record Section(
        uint VirtualAddress,
        uint VirtualSize,
        uint RawSize,
        uint RawPointer,
        uint Characteristics);

    private sealed record PeImage(
        int Bitness,
        ulong ImageBase,
        uint EntryPointRva,
        uint ExceptionDirectoryRva,
        uint ExceptionDirectorySize,
        IReadOnlyList<Section> Sections);

    private sealed record Target(
        string Name, uint Rva, uint? EndRva = null, bool HasUnmodeledExceptionFlow = false);

    public Task<string> DisassembleAsync(
        string path,
        AnalysisResult analysis,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(analysis);

        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("File path was not specified.", nameof(path));

        if (!string.Equals(analysis.DetectedFormat,
                "Windows Portable Executable (PE)", StringComparison.Ordinal) ||
            analysis.IsManaged != false)
        {
            throw new InvalidOperationException(
                "The native disassembler supports only recognized native PE files.");
        }

        string fullPath = Path.GetFullPath(path);
        var info = new FileInfo(fullPath);
        if (!info.Exists)
            throw new FileNotFoundException("File was not found.", fullPath);
        if (info.Length == 0 || info.Length > MaximumInputBytes)
            throw new InvalidDataException(
                $"File size must be between 1 byte and {MaximumInputBytes / 1024 / 1024} MiB.");

        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            byte[] image = BoundedFileReader.ReadAllBytes(fullPath, MaximumInputBytes, cancellationToken);

            byte[] expectedHash;
            try
            {
                expectedHash = Convert.FromHexString(analysis.Sha256);
            }
            catch (FormatException exception)
            {
                throw new InvalidDataException("The SHA-256 value from the analysis result has an invalid format.", exception);
            }

            byte[] actualHash = SHA256.HashData(image);
            if (expectedHash.Length != actualHash.Length ||
                !CryptographicOperations.FixedTimeEquals(expectedHash, actualHash))
            {
                throw new InvalidDataException(
                    "The file changed after the initial analysis. Import it again.");
            }

            PeImage pe = ParsePe(image);
            return BuildDisassembly(image, pe, analysis, cancellationToken);
        }, cancellationToken);
    }

    private static PeImage ParsePe(byte[] image)
    {
        if (image.Length < 0x40 || image[0] != (byte)'M' || image[1] != (byte)'Z')
            throw new InvalidDataException("A valid PE DOS header is missing.");

        uint peOffsetValue = ReadUInt32(image, 0x3C);
        if (peOffsetValue > int.MaxValue)
            throw new InvalidDataException("The PE header offset is outside the allowed bounds.");

        int peOffset = (int)peOffsetValue;
        if ((long)peOffset + 24 > image.Length ||
            ReadUInt32(image, peOffset) != 0x00004550)
        {
            throw new InvalidDataException("The PE signature was not found or is damaged.");
        }

        int coff = peOffset + 4;
        ushort machine = ReadUInt16(image, coff);
        ushort sectionCount = ReadUInt16(image, coff + 2);
        ushort optionalSize = ReadUInt16(image, coff + 16);
        int bitness = machine switch
        {
            0x014C => 32,
            0x8664 => 64,
            _ => 0
        };

        if (bitness == 0 || sectionCount == 0 || sectionCount > MaximumSections)
            throw new InvalidDataException("Only native x86/x64 PE files with a valid section table are supported.");

        int optionalStart = coff + 20;
        if (optionalSize < 70 || (long)optionalStart + optionalSize > image.Length)
            throw new InvalidDataException("The Optional Header is damaged or truncated.");

        ushort magic = ReadUInt16(image, optionalStart);
        if ((bitness == 64 && magic != 0x20B) || (bitness == 32 && magic != 0x10B))
            throw new InvalidDataException("The COFF architecture and Optional Header format do not match.");

        uint entryPointRva = ReadUInt32(image, optionalStart + 16);
        ulong imageBase = bitness == 64
            ? ReadUInt64(image, optionalStart + 24)
            : ReadUInt32(image, optionalStart + 28);

        uint exceptionDirectoryRva = 0;
        uint exceptionDirectorySize = 0;
        int numberOfDirectoriesOffset = bitness == 64 ? 108 : 92;
        int dataDirectoryOffset = bitness == 64 ? 112 : 96;
        if (optionalSize >= numberOfDirectoriesOffset + 4)
        {
            uint directoryCount = ReadUInt32(image, optionalStart + numberOfDirectoriesOffset);
            if (directoryCount > 3 && optionalSize >= dataDirectoryOffset + 4 * 8)
            {
                exceptionDirectoryRva = ReadUInt32(image, optionalStart + dataDirectoryOffset + 3 * 8);
                exceptionDirectorySize = ReadUInt32(image, optionalStart + dataDirectoryOffset + 3 * 8 + 4);
            }
        }

        int sectionTable = optionalStart + optionalSize;
        var sections = new List<Section>(sectionCount);
        for (int index = 0; index < sectionCount; index++)
        {
            long headerOffset = (long)sectionTable + ((long)index * 40);
            if (headerOffset < 0 || headerOffset + 40 > image.Length)
                throw new InvalidDataException("The PE section table is truncated.");

            int offset = (int)headerOffset;
            sections.Add(new Section(
                ReadUInt32(image, offset + 12),
                ReadUInt32(image, offset + 8),
                ReadUInt32(image, offset + 16),
                ReadUInt32(image, offset + 20),
                ReadUInt32(image, offset + 36)));
        }

        return new PeImage(bitness, imageBase, entryPointRva,
            exceptionDirectoryRva, exceptionDirectorySize, sections);
    }

    private static string BuildDisassembly(
        byte[] image,
        PeImage pe,
        AnalysisResult analysis,
        CancellationToken cancellationToken)
    {
        var targets = new List<Target>();
        var seenRvas = new HashSet<uint>();
        var builder = new StringBuilder();

        if (pe.EntryPointRva != 0)
            AddTarget(targets, seenRvas, new Target("PE entry point", pe.EntryPointRva));

        int runtimeFunctionsAdded = AddX64RuntimeFunctionTargets(
            image, pe, targets, seenRvas, builder, cancellationToken);
        if (runtimeFunctionsAdded > 0)
            builder.AppendLine($"x64 exception directory: {runtimeFunctionsAdded} bounded RUNTIME_FUNCTION entry point(s) added.");

        foreach (PeExportInfo export in analysis.Exports
                     .Where(item => item.AddressRva != 0 && string.IsNullOrWhiteSpace(item.Forwarder))
                     .Take(MaximumTargets))
        {
            string name = export.Name == "(ordinal only)"
                ? $"Export ordinal {export.Ordinal}"
                : $"Export {export.Name} (ordinal {export.Ordinal})";
            AddTarget(targets, seenRvas, new Target(name, export.AddressRva));
        }

        if (targets.Count == 0)
            throw new InvalidDataException(
                "The PE contains no entry point or exported functions to disassemble.");

        builder.AppendLine("UMVEIL / NATIVE DISASSEMBLY");
        builder.AppendLine($"Architecture: x{pe.Bitness}");
        builder.AppendLine($"Image base: 0x{pe.ImageBase:X}");
        builder.AppendLine("Mode: bounded linear sweep; the file is read only and is never executed.");
        builder.AppendLine("NOTE: Assembly is not recovered C/C++ source. Data bytes in code sections can decode as instructions.");
        builder.AppendLine();

        var formatter = new MasmFormatter();
        formatter.Options.FirstOperandCharIndex = 10;
        var output = new StringOutput();
        var callReferences = new List<string>();
        var branchReferences = new List<string>();
        var directCallEdges = new List<(string Caller, ulong CallSite, ulong Destination)>();
        int decodedTargets = 0;

        foreach (Target target in targets)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!TryGetExecutableBytes(image, pe, target, out byte[] code))
            {
                builder.AppendLine($"[{target.Name}] RVA 0x{target.Rva:X8}: no file-backed executable section; skipped.");
                builder.AppendLine();
                continue;
            }

            ulong ip;
            try
            {
                ip = checked(pe.ImageBase + target.Rva);
            }
            catch (OverflowException)
            {
                builder.AppendLine($"[{target.Name}] address overflow; skipped.");
                continue;
            }

            builder.AppendLine($"[{target.Name}]");
            builder.AppendLine($"RVA 0x{target.Rva:X8}  |  VA 0x{ip:X}");
            if (target.EndRva is uint functionEnd)
                builder.AppendLine($"Function range: [0x{target.Rva:X8}, 0x{functionEnd:X8}) (bounded by x64 unwind metadata)");
            builder.AppendLine("ADDRESS           BYTES                 INSTRUCTION");

            var decodedInstructions = new List<DecodedNativeInstruction>(MaximumInstructionsPerTarget);
            var reader = new ByteArrayCodeReader(code);
            var decoder = Iced.Intel.Decoder.Create(pe.Bitness, reader);
            decoder.IP = ip;
            ulong endIp;
            try
            {
                endIp = checked(ip + (uint)code.Length);
            }
            catch (OverflowException)
            {
                builder.AppendLine("Instruction range overflows the virtual address space; skipped.");
                builder.AppendLine();
                continue;
            }
            int instructionCount = 0;

            while (decoder.IP < endIp && instructionCount < MaximumInstructionsPerTarget)
            {
                cancellationToken.ThrowIfCancellationRequested();

                Instruction instruction = decoder.Decode();
                if (instruction.Length <= 0)
                    break;

                ulong instructionIp = instruction.IP;
                if (instructionIp < ip || instructionIp - ip > (ulong)code.Length)
                    break;

                int byteOffset = (int)(instructionIp - ip);
                if (byteOffset + instruction.Length > code.Length)
                    break;

                string bytes = Convert.ToHexString(code.AsSpan(byteOffset, instruction.Length));
                formatter.Format(instruction, output);

                bool hasDirectRelativeTarget =
                    instruction.Op0Kind is OpKind.NearBranch16 or OpKind.NearBranch32 or OpKind.NearBranch64;
                string FormatDestination(ulong destinationAddress)
                {
                    string destination = $"VA 0x{destinationAddress:X}";
                    if (destinationAddress >= pe.ImageBase && destinationAddress - pe.ImageBase <= uint.MaxValue)
                    {
                        uint targetRva = (uint)(destinationAddress - pe.ImageBase);
                        PeExportInfo? export = analysis.Exports.FirstOrDefault(item =>
                            item.AddressRva == targetRva && string.IsNullOrWhiteSpace(item.Forwarder));
                        destination = export is null
                            ? $"RVA 0x{targetRva:X8}"
                            : $"RVA 0x{targetRva:X8} ({export.Name})";
                    }
                    return destination;
                }

                bool isCall = instruction.FlowControl == FlowControl.Call ||
                    instruction.FlowControl == FlowControl.IndirectCall;
                bool isBranch = instruction.FlowControl == FlowControl.ConditionalBranch ||
                    instruction.FlowControl == FlowControl.UnconditionalBranch ||
                    instruction.FlowControl == FlowControl.IndirectBranch;

                if (isCall && callReferences.Count < MaximumCallReferences)
                {
                    if (hasDirectRelativeTarget)
                    {
                        ulong callTarget = instruction.NearBranchTarget;
                        string destination = FormatDestination(callTarget);
                        callReferences.Add($"0x{instructionIp:X16} -> 0x{callTarget:X16} ({destination})");
                        directCallEdges.Add((target.Name, instructionIp, callTarget));
                    }
                    else if (instruction.FlowControl == FlowControl.IndirectCall)
                    {
                        callReferences.Add($"0x{instructionIp:X16} -> indirect register/memory call target");
                    }
                    else
                    {
                        callReferences.Add($"0x{instructionIp:X16} -> non-near call target (not resolved)");
                    }
                }

                if (isBranch && branchReferences.Count < MaximumCallReferences)
                {
                    if (hasDirectRelativeTarget)
                    {
                        ulong branchTarget = instruction.NearBranchTarget;
                        string destination = FormatDestination(branchTarget);
                        string branchKind = instruction.FlowControl == FlowControl.ConditionalBranch
                            ? "conditional"
                            : "unconditional";
                        branchReferences.Add($"0x{instructionIp:X16} -> 0x{branchTarget:X16} ({branchKind}; {destination})");
                    }
                    else
                    {
                        branchReferences.Add($"0x{instructionIp:X16} -> indirect register/memory branch target");
                    }
                }

                string renderedInstruction = output.ToStringAndReset();
                ulong? directBranchTarget = hasDirectRelativeTarget
                    ? instruction.NearBranchTarget
                    : null;
                decodedInstructions.Add(new DecodedNativeInstruction(
                    instructionIp, byteOffset, instruction.Length, instruction.Mnemonic.ToString(),
                    renderedInstruction, instruction.FlowControl, directBranchTarget));

                builder.Append(instructionIp.ToString("X16"));
                builder.Append("  ");
                builder.Append(bytes.PadRight(20));
                builder.Append("  ");
                builder.AppendLine(renderedInstruction);
                instructionCount++;
            }

            if (instructionCount == MaximumInstructionsPerTarget)
                builder.AppendLine($"... instruction limit reached ({MaximumInstructionsPerTarget}).");

            if (instructionCount > 0)
            {
                decodedTargets++;
                bool instructionViewComplete = decoder.IP >= endIp &&
                    instructionCount < MaximumInstructionsPerTarget;
                bool completeFunctionRange = target.EndRva is uint knownEnd &&
                    knownEnd > target.Rva &&
                    (ulong)knownEnd - target.Rva == (ulong)code.Length &&
                    instructionViewComplete;
                AppendControlFlowBlocks(builder, target.Name, decodedInstructions,
                    completeFunctionRange, target.HasUnmodeledExceptionFlow);
                builder.AppendLine($"NATIVE PSEUDOCODE PREVIEW [{target.Name}]");
                builder.Append(NativePseudoDecompiler.Build(target.Name, decodedInstructions));
                builder.AppendLine();
            }
            else
            {
                builder.AppendLine("(No instructions decoded.)");
            }

            builder.AppendLine();
        }

        if (decodedTargets == 0)
            throw new InvalidDataException(
                "No instructions could be decoded from the file bytes in executable PE sections.");

        builder.AppendLine("CALL REFERENCES");
        builder.AppendLine("Call sites observed in the bounded linear sweep; this is not a complete call graph.");
        if (callReferences.Count == 0)
        {
            builder.AppendLine("(No call instructions found in the decoded ranges.)");
        }
        else
        {
            foreach (string reference in callReferences)
                builder.AppendLine(reference);
        }
        if (callReferences.Count == MaximumCallReferences)
            builder.AppendLine($"... call-reference limit reached ({MaximumCallReferences}).");

        builder.AppendLine();
        builder.AppendLine("BRANCH REFERENCES");
        builder.AppendLine("Direct and indirect branch targets observed in the bounded linear sweep; this is not a complete control-flow graph.");
        if (branchReferences.Count == 0)
        {
            builder.AppendLine("(No branch instructions found in the decoded ranges.)");
        }
        else
        {
            foreach (string reference in branchReferences)
                builder.AppendLine(reference);
        }
        if (branchReferences.Count == MaximumCallReferences)
            builder.AppendLine($"... branch-reference limit reached ({MaximumCallReferences}).");

        builder.AppendLine();
        builder.AppendLine("CALL GRAPH");
        builder.AppendLine("Observed direct calls matched against discovered entry-point, export and x64 RUNTIME_FUNCTION starts.");
        var knownFunctions = targets.ToDictionary(item => item.Rva, item => item.Name);
        int resolvedCallEdges = 0;
        foreach ((string caller, ulong callSite, ulong destination) in directCallEdges)
        {
            string callee;
            if (destination >= pe.ImageBase &&
                destination - pe.ImageBase <= uint.MaxValue &&
                knownFunctions.TryGetValue((uint)(destination - pe.ImageBase), out string? knownName))
            {
                callee = knownName;
                resolvedCallEdges++;
            }
            else
            {
                callee = $"unresolved VA 0x{destination:X}";
            }

            builder.AppendLine($"{caller} -> {callee} (call at VA 0x{callSite:X})");
        }
        if (directCallEdges.Count == 0)
            builder.AppendLine("(No direct calls observed.)");
        else if (resolvedCallEdges == 0)
            builder.AppendLine("No direct call target matched a discovered function start.");
        builder.AppendLine($"Resolved direct call edges: {resolvedCallEdges} / {directCallEdges.Count}.");

        return builder.ToString();
    }

    private static void AppendControlFlowBlocks(
        StringBuilder builder,
        string targetName,
        IReadOnlyList<DecodedNativeInstruction> instructions,
        bool completeFunctionRange,
        bool hasUnmodeledExceptionFlow)
    {
        builder.AppendLine($"CONTROL FLOW BLOCKS [{targetName}]");
        builder.AppendLine("Block range (end exclusive)                 | Terminator / last instruction | Reachability | Successors");
        builder.AppendLine("NOTE: Reachability is relative to this decoded CFG. Unreachable bytes may be embedded data; indirect branches and unmodeled exception flow prevent a definitive unreachable classification.");

        if (instructions.Count == 0)
        {
            builder.AppendLine("(No decoded instructions.)");
            return;
        }

        var instructionIps = instructions.Select(item => item.Ip).ToHashSet();
        var leaders = new SortedSet<ulong> { instructions[0].Ip };

        foreach (DecodedNativeInstruction instruction in instructions)
        {
            bool isConditional = instruction.FlowControl == FlowControl.ConditionalBranch;
            bool isUnconditional = instruction.FlowControl == FlowControl.UnconditionalBranch;
            bool isIndirectBranch = instruction.FlowControl == FlowControl.IndirectBranch;
            bool isReturn = instruction.FlowControl is FlowControl.Return or FlowControl.Exception;

            if ((isConditional || isUnconditional) &&
                instruction.DirectBranchTarget is ulong branchTarget &&
                instructionIps.Contains(branchTarget))
            {
                leaders.Add(branchTarget);
            }

            if (isConditional || isUnconditional || isIndirectBranch || isReturn)
            {
                ulong fallThrough = instruction.Ip + (uint)instruction.Length;
                if (instructionIps.Contains(fallThrough))
                    leaders.Add(fallThrough);
            }
        }

        ulong[] leaderArray = leaders.ToArray();
        var blockIndexByIp = leaderArray
            .Select((ip, index) => (ip, index))
            .ToDictionary(item => item.ip, item => item.index);
        int instructionCursor = 0;
        var blockEdges = new List<int[]>(leaderArray.Length);
        var blockRows = new List<(ulong StartIp, ulong EndIp, string Terminator, string Successors)>(leaderArray.Length);
        bool hasUnresolvedControlFlow = false;

        for (int blockIndex = 0; blockIndex < leaderArray.Length; blockIndex++)
        {
            ulong startIp = leaderArray[blockIndex];
            ulong endIp = blockIndex + 1 < leaderArray.Length
                ? leaderArray[blockIndex + 1]
                : instructions[^1].Ip + (uint)instructions[^1].Length;

            DecodedNativeInstruction? last = null;
            while (instructionCursor < instructions.Count && instructions[instructionCursor].Ip < endIp)
                last = instructions[instructionCursor++];

            if (last is null)
            {
                blockEdges.Add(Array.Empty<int>());
                blockRows.Add((startIp, endIp, "(unknown)", "(none)"));
                continue;
            }

            var successors = new SortedSet<int>();
            var externalTargets = new List<string>();

            bool conditional = last.FlowControl == FlowControl.ConditionalBranch;
            bool unconditional = last.FlowControl == FlowControl.UnconditionalBranch;
            bool indirect = last.FlowControl == FlowControl.IndirectBranch;
            bool terminal = last.FlowControl is FlowControl.Return or FlowControl.Exception;

            if (conditional || unconditional)
            {
                if (last.DirectBranchTarget is ulong branchTarget)
                {
                    if (blockIndexByIp.TryGetValue(branchTarget, out int targetBlock))
                        successors.Add(targetBlock);
                    else
                    {
                        externalTargets.Add($"VA 0x{branchTarget:X} (outside this decoded slice or not an instruction boundary)");
                        hasUnresolvedControlFlow = true;
                    }
                }
            }
            else if (indirect)
            {
                externalTargets.Add("indirect branch target");
                hasUnresolvedControlFlow = true;
            }

            if (last.FlowControl == FlowControl.Exception)
                hasUnresolvedControlFlow = true;

            if (conditional || (!unconditional && !indirect && !terminal))
            {
                ulong fallThrough = last.Ip + (uint)last.Length;
                if (blockIndexByIp.TryGetValue(fallThrough, out int nextBlock))
                    successors.Add(nextBlock);
            }

            var successorLabels = successors.Select(index => $"B{index}").ToList();
            successorLabels.AddRange(externalTargets);
            string successorText = successorLabels.Count == 0
                ? "(none)"
                : string.Join(", ", successorLabels);

            blockEdges.Add(successors.ToArray());
            blockRows.Add((startIp, endIp, last.Text, successorText));
        }

        var reachableBlocks = new bool[leaderArray.Length];
        if (reachableBlocks.Length > 0)
        {
            var pendingBlocks = new Queue<int>();
            reachableBlocks[0] = true;
            pendingBlocks.Enqueue(0);
            while (pendingBlocks.Count > 0)
            {
                int currentBlock = pendingBlocks.Dequeue();
                foreach (int successor in blockEdges[currentBlock])
                {
                    if ((uint)successor >= (uint)reachableBlocks.Length || reachableBlocks[successor])
                        continue;
                    reachableBlocks[successor] = true;
                    pendingBlocks.Enqueue(successor);
                }
            }
        }

        bool canClassifyUnreachable = completeFunctionRange &&
            !hasUnresolvedControlFlow && !hasUnmodeledExceptionFlow;
        for (int index = 0; index < blockRows.Count; index++)
        {
            var row = blockRows[index];
            string reachability = reachableBlocks[index]
                ? "Reachable"
                : canClassifyUnreachable ? "Unreachable" : "Unknown";
            string endLabel = row.EndIp.ToString("X16");
            builder.AppendLine(
                $"B{index} 0x{row.StartIp:X16}..0x{endLabel} | {row.Terminator} | {reachability} | {row.Successors}");
        }

        builder.AppendLine(
            $"Reachability summary: {reachableBlocks.Count(value => value)} reachable, " +
            $"{reachableBlocks.Count(value => !value && canClassifyUnreachable)} unreachable, " +
            $"{reachableBlocks.Count(value => !value && !canClassifyUnreachable)} unknown.");
    }

    private static void AddTarget(List<Target> targets, HashSet<uint> seen, Target target)
    {
        int existingIndex = targets.FindIndex(item => item.Rva == target.Rva);
        if (existingIndex >= 0)
        {
            Target existing = targets[existingIndex];
            string combinedName = target.Name == existing.Name
                ? existing.Name
                : $"{target.Name} ({existing.Name})";
            targets[existingIndex] = existing with
            {
                Name = combinedName,
                EndRva = existing.EndRva ?? target.EndRva,
                HasUnmodeledExceptionFlow = existing.HasUnmodeledExceptionFlow || target.HasUnmodeledExceptionFlow
            };
            return;
        }

        if (targets.Count < MaximumTargets && seen.Add(target.Rva))
            targets.Add(target);
    }

    private static int AddX64RuntimeFunctionTargets(
        byte[] image,
        PeImage pe,
        List<Target> targets,
        HashSet<uint> seenRvas,
        StringBuilder output,
        CancellationToken cancellationToken)
    {
        if (pe.Bitness != 64 || pe.ExceptionDirectoryRva == 0 || pe.ExceptionDirectorySize < 12)
            return 0;

        if (pe.ExceptionDirectorySize % 12 != 0)
            output.AppendLine("WARNING: x64 exception-directory size is not a multiple of the 12-byte RUNTIME_FUNCTION record size.");

        if (!TryMapRvaRange(image, pe, pe.ExceptionDirectoryRva, pe.ExceptionDirectorySize, out int tableOffset))
        {
            output.AppendLine("WARNING: x64 exception directory does not map to a complete file-backed PE section; runtime function discovery was skipped.");
            return 0;
        }

        ulong declaredCount = pe.ExceptionDirectorySize / 12;
        int scanCount = (int)Math.Min(declaredCount, (ulong)MaximumRuntimeFunctionRecords);
        if ((ulong)scanCount < declaredCount)
            output.AppendLine($"WARNING: x64 runtime function scan capped at {scanCount} of {declaredCount} directory entries.");

        int added = 0;
        for (int index = 0; index < scanCount && targets.Count < MaximumTargets; index++)
        {
            if ((index & 0xFF) == 0)
                cancellationToken.ThrowIfCancellationRequested();

            int recordOffset = checked(tableOffset + index * 12);
            uint beginRva = ReadUInt32(image, recordOffset);
            uint endRva = ReadUInt32(image, recordOffset + 4);
            uint unwindInfoRva = ReadUInt32(image, recordOffset + 8);

            bool hasUnmodeledExceptionFlow = false;
            if (beginRva == 0 || endRva <= beginRva || unwindInfoRva == 0 ||
                (unwindInfoRva & 3) != 0 ||
                !IsExecutableFunctionRange(pe, beginRva, endRva) ||
                !TryValidateUnwindInfo(image, pe, unwindInfoRva, endRva - beginRva,
                    out hasUnmodeledExceptionFlow))
            {
                continue;
            }

            int before = targets.Count;
            AddTarget(targets, seenRvas,
                new Target($"x64 runtime function RVA 0x{beginRva:X8}", beginRva, endRva,
                    hasUnmodeledExceptionFlow));
            if (targets.Count > before)
                added++;
        }

        if (targets.Count >= MaximumTargets && declaredCount > (ulong)added)
            output.AppendLine($"NOTE: native analysis reached the {MaximumTargets}-target cap while discovering x64 runtime functions and exports.");

        return added;
    }

    private static bool TryValidateUnwindInfo(
        byte[] image, PeImage pe, uint unwindInfoRva, uint functionLength,
        out bool hasUnmodeledExceptionFlow)
    {
        hasUnmodeledExceptionFlow = false;
        if (unwindInfoRva == 0 || (unwindInfoRva & 3) != 0 ||
            !TryMapRvaRange(image, pe, unwindInfoRva, 4, out int headerOffset))
            return false;

        byte versionAndFlags = image[headerOffset];
        int version = versionAndFlags & 0x07;
        int flags = versionAndFlags >> 3;
        if (version is not (1 or 2) || (flags & ~0x07) != 0)
            return false;

        const int UnwindFlagExceptionHandler = 0x01;
        const int UnwindFlagTerminationHandler = 0x02;
        const int UnwindFlagChainInfo = 0x04;
        int handlerFlags = flags & (UnwindFlagExceptionHandler | UnwindFlagTerminationHandler);
        bool hasHandler = handlerFlags != 0;
        bool hasChain = (flags & UnwindFlagChainInfo) != 0;
        hasUnmodeledExceptionFlow = hasHandler || hasChain;
        // EHANDLER and UHANDLER are mutually exclusive, as is CHAININFO
        // with either handler flag.
        if (handlerFlags == (UnwindFlagExceptionHandler | UnwindFlagTerminationHandler) ||
            (hasChain && hasHandler))
            return false;

        byte prologSize = image[headerOffset + 1];
        byte codeCount = image[headerOffset + 2];
        byte frameRegisterAndOffset = image[headerOffset + 3];
        byte frameRegister = (byte)(frameRegisterAndOffset >> 4);
        byte frameOffset = (byte)(frameRegisterAndOffset & 0x0F);

        if (prologSize > functionLength || (frameRegister == 0 && frameOffset != 0))
            return false;

        // UNWIND_CODE entries occupy two-byte slots. Odd counts are padded
        // to an even slot count before the handler/chain trailer.
        uint alignedCodeCount = (uint)((codeCount + 1) & ~1);
        uint trailerSize = hasChain ? 12u : hasHandler ? 4u : 0u;
        uint totalSize;
        try
        {
            totalSize = checked(4u + alignedCodeCount * 2u + trailerSize);
        }
        catch (OverflowException)
        {
            return false;
        }

        if (!TryMapRvaRange(image, pe, unwindInfoRva, totalSize, out _))
            return false;

        uint trailerRva;
        try
        {
            trailerRva = checked(unwindInfoRva + 4u + alignedCodeCount * 2u);
        }
        catch (OverflowException)
        {
            return false;
        }

        if (hasHandler)
        {
            if (!TryMapRvaRange(image, pe, trailerRva, 4, out int handlerFieldOffset))
                return false;
            uint handlerRva = ReadUInt32(image, handlerFieldOffset);
            if (!IsExecutableRva(image, pe, handlerRva))
                return false;
        }
        else if (hasChain)
        {
            if (!TryMapRvaRange(image, pe, trailerRva, 12, out int chainedRecordOffset))
                return false;

            uint chainedBegin = ReadUInt32(image, chainedRecordOffset);
            uint chainedEnd = ReadUInt32(image, chainedRecordOffset + 4);
            uint chainedUnwind = ReadUInt32(image, chainedRecordOffset + 8);
            if (!IsExecutableFunctionRange(pe, chainedBegin, chainedEnd) ||
                chainedUnwind == 0 || (chainedUnwind & 3) != 0 ||
                !TryMapRvaRange(image, pe, chainedUnwind, 4, out _))
                return false;
        }

        return true;
    }

    private static bool IsExecutableRva(byte[] image, PeImage pe, uint rva)
    {
        foreach (Section section in pe.Sections)
        {
            if ((section.Characteristics & ImageScnMemExecute) == 0 ||
                rva < section.VirtualAddress)
                continue;

            ulong delta = (ulong)rva - section.VirtualAddress;
            ulong virtualLength = section.VirtualSize == 0 ? section.RawSize : section.VirtualSize;
            if (delta < virtualLength && TryMapRvaRange(image, pe, rva, 1, out _))
                return true;
        }

        return false;
    }

    private static bool IsExecutableFunctionRange(PeImage pe, uint beginRva, uint endRva)
    {
        foreach (Section section in pe.Sections)
        {
            if ((section.Characteristics & ImageScnMemExecute) == 0 ||
                beginRva < section.VirtualAddress)
                continue;

            ulong delta = (ulong)beginRva - section.VirtualAddress;
            ulong virtualLength = section.VirtualSize == 0
                ? section.RawSize
                : section.VirtualSize;

            // A function must fit both the section's mapped virtual extent and its
            // file-backed raw extent. This prevents padding/data beyond VirtualSize
            // from being accepted as executable function bytes.
            if (endRva <= beginRva ||
                delta >= virtualLength ||
                delta >= section.RawSize)
                continue;

            ulong functionLength = (ulong)endRva - beginRva;
            if (functionLength <= virtualLength - delta &&
                functionLength <= (ulong)section.RawSize - delta)
                return true;
        }
        return false;
    }

    private static bool TryMapRvaRange(
        byte[] image, PeImage pe, uint rva, uint size, out int fileOffset)
    {
        fileOffset = 0;
        foreach (Section section in pe.Sections)
        {
            if (rva < section.VirtualAddress)
                continue;

            ulong delta = (ulong)rva - section.VirtualAddress;
            if (delta > section.RawSize || size > (ulong)section.RawSize - delta)
                continue;

            ulong offset = (ulong)section.RawPointer + delta;
            if (offset > (ulong)image.Length || size > (ulong)image.Length - offset)
                return false;

            fileOffset = checked((int)offset);
            return true;
        }

        return false;
    }

    private static bool TryGetExecutableBytes(
        byte[] image,
        PeImage pe,
        Target target,
        out byte[] code)
    {
        code = Array.Empty<byte>();
        uint rva = target.Rva;

        foreach (Section section in pe.Sections)
        {
            if ((section.Characteristics & ImageScnMemExecute) == 0 ||
                rva < section.VirtualAddress)
            {
                continue;
            }

            ulong delta = (ulong)rva - section.VirtualAddress;
            if (delta >= section.RawSize)
                continue;

            ulong fileOffset = (ulong)section.RawPointer + delta;
            if (fileOffset >= (ulong)image.Length)
                return false;

            ulong availableInSection = section.RawSize - delta;
            ulong availableInFile = (ulong)image.Length - fileOffset;
            ulong availableInFunction = target.EndRva is uint functionEnd && functionEnd > rva
                ? (ulong)functionEnd - rva
                : ulong.MaxValue;
            if (target.EndRva is uint invalidEnd && invalidEnd <= rva)
                return false;

            int length = (int)Math.Min(
                (ulong)MaximumBytesPerTarget,
                Math.Min(availableInFunction, Math.Min(availableInSection, availableInFile)));

            if (length <= 0)
                return false;

            code = image.AsSpan((int)fileOffset, length).ToArray();
            return true;
        }

        return false;
    }

    private static ushort ReadUInt16(byte[] data, int offset) =>
        BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(offset, 2));

    private static uint ReadUInt32(byte[] data, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset, 4));

    private static ulong ReadUInt64(byte[] data, int offset) =>
        BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(offset, 8));
}
