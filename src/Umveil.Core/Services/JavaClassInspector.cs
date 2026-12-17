using System.Text;

namespace Umveil.Core.Services;

using Umveil.Core.Models;

/// <summary>
/// Bounded, read-only parser for JVM class files. It validates the constant pool,
/// member references and attribute ranges; it never loads or executes bytecode.
/// </summary>
public static class JavaClassInspector
{
    private const uint Magic = 0xCAFEBABE;
    private const long MaximumInputBytes = 128L * 1024 * 1024;
    private const int MaximumDisplayedMembers = 512;
    private const int MaximumDisplayedConstantPoolEntries = 2048;
    private const int MaximumDisplayedAttributes = 2048;
    private const int MaximumDisplayedExceptionHandlers = 8192;
    private const int MaximumPseudoCodeCharactersPerClass = 64 * 1024;

    public static JavaClassMetadata? TryInspect(Stream stream, long fileSize)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead || !stream.CanSeek || fileSize < 10 || fileSize > MaximumInputBytes)
            return null;

        try
        {
            stream.Position = 0;
            var reader = new ClassReader(stream, fileSize);
            if (reader.ReadU4() != Magic)
                return null;

            ushort minor = reader.ReadU2();
            ushort major = reader.ReadU2();
            ushort constantPoolCount = reader.ReadU2();
            if (constantPoolCount < 2)
                return null;

            var pool = new CpEntry[constantPoolCount];
            var tagCounts = new SortedDictionary<string, int>(StringComparer.Ordinal);
            for (int index = 1; index < constantPoolCount; index++)
            {
                byte tag = reader.ReadU1();
                string tagName = TagName(tag);
                tagCounts[tagName] = tagCounts.GetValueOrDefault(tagName) + 1;
                switch (tag)
                {
                    case 1:
                        ushort length = reader.ReadU2();
                        pool[index] = new CpEntry(tag, DecodeModifiedUtf8(reader.ReadBytes(length)), 0, 0);
                        break;
                    case 3:
                    case 4:
                        pool[index] = new CpEntry(tag, $"0x{reader.ReadU4():X8}", 0, 0);
                        break;
                    case 5:
                    case 6:
                        pool[index] = new CpEntry(tag, $"0x{reader.ReadU8():X16}", 0, 0);
                        if (++index >= constantPoolCount)
                            throw new InvalidDataException("Long/Double constant occupies an invalid final constant-pool slot.");
                        pool[index] = CpEntry.Unusable;
                        break;
                    case 7:
                    case 8:
                    case 16:
                    case 19:
                    case 20:
                        pool[index] = new CpEntry(tag, null, reader.ReadU2(), 0);
                        break;
                    case 9:
                    case 10:
                    case 11:
                    case 12:
                    case 17:
                    case 18:
                        pool[index] = new CpEntry(tag, null, reader.ReadU2(), reader.ReadU2());
                        break;
                    case 15:
                        pool[index] = new CpEntry(tag, null, reader.ReadU1(), reader.ReadU2());
                        break;
                    default:
                        throw new InvalidDataException($"Unsupported constant-pool tag {tag}.");
                }
            }

            ValidateConstantPool(pool);
            ushort accessFlags = reader.ReadU2();
            ushort thisClass = reader.ReadU2();
            ushort superClass = reader.ReadU2();
            string className = ResolveClass(pool, thisClass);
            string? superName = superClass == 0 ? null : ResolveClass(pool, superClass);

            ushort interfaceCount = reader.ReadU2();
            var interfaces = new List<string>(Math.Min(interfaceCount, (ushort)256));
            for (int i = 0; i < interfaceCount; i++)
            {
                string name = ResolveClass(pool, reader.ReadU2());
                if (interfaces.Count < 256) interfaces.Add(name);
            }

            var notes = new List<string>();
            var attributes = new List<JavaAttributeInfo>();
            var instructions = new List<JavaInstructionInfo>();
            var basicBlocks = new List<JavaBasicBlockInfo>();
            var callSites = new List<JavaCallSiteInfo>();
            var exceptionHandlers = new List<JavaExceptionHandlerInfo>();
            int pseudoCodeRemaining = MaximumPseudoCodeCharactersPerClass;
            var fields = ReadMembers(reader, pool, "Field", false, attributes, notes, instructions, basicBlocks, callSites, exceptionHandlers, ref pseudoCodeRemaining);
            var methods = ReadMembers(reader, pool, "Method", true, attributes, notes, instructions, basicBlocks, callSites, exceptionHandlers, ref pseudoCodeRemaining);
            if (pseudoCodeRemaining == 0)
                notes.Add($"Java-like pseudocode output reached the {MaximumPseudoCodeCharactersPerClass:N0}-character per-class limit.");
            string? sourceFile = ReadClassAttributes(reader, pool, attributes, notes);
            if (reader.Position != fileSize)
                notes.Add($"The class file has {fileSize - reader.Position:N0} trailing byte(s) after the declared class structure.");

            var displayedPool = new List<JavaConstantPoolInfo>(Math.Min(constantPoolCount - 1, MaximumDisplayedConstantPoolEntries));
            for (int i = 1; i < pool.Length && displayedPool.Count < MaximumDisplayedConstantPoolEntries; i++)
            {
                CpEntry entry = pool[i];
                if (entry.Tag == 0) continue;
                string value = entry.Tag switch
                {
                    7 => $"#{entry.A} {ResolveUtf8(pool, entry.A)}",
                    8 => $"#{entry.A} {ResolveUtf8(pool, entry.A)}",
                    9 or 10 or 11 => $"#{entry.A}.#{entry.B}",
                    12 => $"{ResolveUtf8(pool, entry.A)} : {ResolveUtf8(pool, entry.B)}",
                    15 => $"kind={entry.A}, reference=#{entry.B}",
                    16 or 19 or 20 => $"#{entry.A}",
                    17 or 18 => $"bootstrap=#{entry.A}, name-and-type=#{entry.B}",
                    _ => entry.Text ?? string.Empty
                };
                displayedPool.Add(new JavaConstantPoolInfo(i, TagName(entry.Tag), value));
            }

            if (constantPoolCount - 1 > MaximumDisplayedConstantPoolEntries)
                notes.Add($"Constant-pool display capped at {MaximumDisplayedConstantPoolEntries} entries; all entries were still parsed and validated.");

            if (fields.Count >= MaximumDisplayedMembers || methods.Count >= MaximumDisplayedMembers)
                notes.Add($"Field and method display is capped at {MaximumDisplayedMembers} entries per category.");

            if (attributes.Count >= MaximumDisplayedAttributes)
                notes.Add($"Attribute display is capped at {MaximumDisplayedAttributes} entries.");

            IReadOnlyList<JavaResolvedCallInfo> resolvedCallGraph =
                BuildSameClassCallGraph(className, methods, callSites, notes);

            notes.Add("Class metadata and bytecode were inspected as data only; no JVM class was loaded or executed.");
            notes.Add("Bytecode listings and basic blocks are bounded static interpretations. Same-class Methodref/InterfaceMethodref links are resolved only when owner, name and descriptor match a declared method. External, inherited and invokedynamic targets remain hints; virtual dispatch may override a declared target. No JVM verifier or cross-class call graph is performed, and Java/Kotlin source reconstruction remains incomplete.");

            return new JavaClassMetadata(
                minor, major, FormatClassAccess(accessFlags), className, superName,
                interfaces, fields, methods,
                tagCounts.Select(pair => new JavaConstantPoolTagCount(pair.Key, pair.Value)).ToArray(),
                displayedPool, attributes, sourceFile, notes, instructions, basicBlocks, callSites,
                exceptionHandlers, resolvedCallGraph);
        }
        catch (Exception ex) when (ex is EndOfStreamException or InvalidDataException or OverflowException or DecoderFallbackException or ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    private static List<JavaMemberInfo> ReadMembers(
        ClassReader reader, CpEntry[] pool, string scope, bool isMethod,
        List<JavaAttributeInfo> attributes, List<string> notes,
        List<JavaInstructionInfo> instructions,
        List<JavaBasicBlockInfo> basicBlocks,
        List<JavaCallSiteInfo> callSites,
        List<JavaExceptionHandlerInfo> exceptionHandlers,
        ref int pseudoCodeRemaining)
    {
        ushort count = reader.ReadU2();
        var members = new List<JavaMemberInfo>(Math.Min(count, (ushort)MaximumDisplayedMembers));
        for (int index = 0; index < count; index++)
        {
            ushort flags = reader.ReadU2();
            string name = ResolveUtf8(pool, reader.ReadU2());
            string descriptor = ResolveUtf8(pool, reader.ReadU2());
            ushort attributeCount = reader.ReadU2();
            int? codeLength = null, maxStack = null, maxLocals = null, instructionCount = null;
            string? pseudoCode = null;
            for (int attributeIndex = 0; attributeIndex < attributeCount; attributeIndex++)
            {
                string attributeName = ResolveUtf8(pool, reader.ReadU2());
                uint length = reader.ReadU4();
                long end = reader.CheckedEnd(length);
                AddAttribute(attributes, scope, attributeName, length);
                if (isMethod && attributeName == "Code")
                {
                    if (codeLength.HasValue)
                        throw new InvalidDataException("A method contains multiple Code attributes.");
                    maxStack = reader.ReadU2();
                    maxLocals = reader.ReadU2();
                    uint rawCodeLength = reader.ReadU4();
                    if (rawCodeLength > 65535 || rawCodeLength > end - reader.Position)
                        throw new InvalidDataException("Invalid JVM Code attribute bytecode length.");
                    byte[] code = reader.ReadBytes((int)rawCodeLength);
                    codeLength = (int)rawCodeLength;
                    var instructionOffsets = new HashSet<int>();
                    instructionCount = CountInstructions(code, instructionOffsets);
                    var methodExceptionHandlers = new List<JavaExceptionHandlerInfo>();
                    ushort exceptionCount = reader.ReadU2();
                    for (int handlerIndex = 0; handlerIndex < exceptionCount; handlerIndex++)
                    {
                        ushort startPc = reader.ReadU2();
                        ushort endPc = reader.ReadU2();
                        ushort handlerPc = reader.ReadU2();
                        ushort catchTypeIndex = reader.ReadU2();

                        if (startPc >= endPc || endPc > code.Length || handlerPc >= code.Length ||
                            !instructionOffsets.Contains(startPc) ||
                            (endPc != code.Length && !instructionOffsets.Contains(endPc)) ||
                            !instructionOffsets.Contains(handlerPc))
                        {
                            throw new InvalidDataException(
                                $"Method {name}: exception handler {handlerIndex} has an invalid range or non-instruction boundary.");
                        }

                        string catchType = catchTypeIndex == 0
                            ? "<any>"
                            : ResolveClass(pool, catchTypeIndex);
                        var handler = new JavaExceptionHandlerInfo(
                            name, descriptor, startPc, endPc, handlerPc, catchType);

                        if (methodExceptionHandlers.Count < MaximumDisplayedExceptionHandlers)
                            methodExceptionHandlers.Add(handler);
                        if (exceptionHandlers.Count < MaximumDisplayedExceptionHandlers)
                            exceptionHandlers.Add(handler);
                    }
                    if (exceptionCount > 0)
                        notes.Add($"Method {name}: {exceptionCount} exception-table handler(s) were validated against bytecode instruction boundaries; displayed up to {MaximumDisplayedExceptionHandlers} per class.");
                    if (exceptionHandlers.Count >= MaximumDisplayedExceptionHandlers && exceptionCount > 0)
                        notes.Add("Java exception-handler display reached the per-class record limit.");

                    if (isMethod && code.Length <= JavaBytecodeFlowAnalyzer.MaximumMethodBytes &&
                        (instructions.Count < 16384 || basicBlocks.Count < 4096 || callSites.Count < 2048))
                    {
                        JavaCodeFlowResult flow = JavaBytecodeFlowAnalyzer.Inspect(
                            code, name, descriptor, index => ResolveInvocation(pool, index), methodExceptionHandlers,
                            index => ResolveConstantPoolOperand(pool, index));
                        if (flow.InstructionCount != instructionCount)
                            throw new InvalidDataException("JVM bytecode instruction walker disagrees with structural count.");
                        int instructionBudget = Math.Max(0, 16384 - instructions.Count);
                        int blockBudget = Math.Max(0, 4096 - basicBlocks.Count);
                        int callBudget = Math.Max(0, 2048 - callSites.Count);
                        instructions.AddRange(flow.Instructions.Take(instructionBudget));
                        basicBlocks.AddRange(flow.BasicBlocks.Take(blockBudget));
                        callSites.AddRange(flow.CallSites.Take(callBudget));
                        notes.AddRange(flow.Notes);
                        if (pseudoCodeRemaining > 0)
                        {
                            string? generated = JavaPseudoDecompiler.Build(flow.Instructions);
                            if (generated is not null)
                            {
                                int used = Math.Min(generated.Length, pseudoCodeRemaining);
                                pseudoCode = generated[..used];
                                pseudoCodeRemaining -= used;
                                if (used < generated.Length)
                                    notes.Add($"Method {name}: pseudocode was truncated by the per-class character limit.");
                            }
                        }
                        if (flow.Instructions.Count > instructionBudget ||
                            flow.BasicBlocks.Count > blockBudget ||
                            flow.CallSites.Count > callBudget)
                            notes.Add("Java bytecode flow display reached a global per-class record limit.");
                    }
                    else
                    {
                        notes.Add($"Method {name}: bytecode flow detail omitted because the method or class display limit was reached.");
                    }
                    ushort nestedCount = reader.ReadU2();
                    if (nestedCount > 4096)
                        throw new InvalidDataException("Too many nested Code attributes.");
                    for (int nested = 0; nested < nestedCount; nested++)
                    {
                        string nestedName = ResolveUtf8(pool, reader.ReadU2());
                        uint nestedLength = reader.ReadU4();
                        long nestedEnd = reader.CheckedEnd(nestedLength);
                        AddAttribute(attributes, "Code", nestedName, nestedLength);
                        reader.Position = nestedEnd;
                    }
                    if (reader.Position != end)
                        throw new InvalidDataException("Code attribute length does not match its contents.");
                }
                else
                {
                    if (attributeName == "ConstantValue" && length != 2 ||
                        attributeName == "Signature" && length != 2 ||
                        attributeName == "Exceptions" && length < 2)
                        throw new InvalidDataException($"Invalid {attributeName} attribute length.");
                    reader.Position = end;
                }
            }

            if (members.Count < MaximumDisplayedMembers)
                members.Add(new JavaMemberInfo(name, descriptor, FormatMemberAccess(flags, isMethod),
                    attributeCount, codeLength, maxStack, maxLocals, instructionCount, pseudoCode));
        }
        return members;
    }

    private static string? ReadClassAttributes(
        ClassReader reader, CpEntry[] pool, List<JavaAttributeInfo> attributes, List<string> notes)
    {
        ushort count = reader.ReadU2();
        string? sourceFile = null;
        for (int i = 0; i < count; i++)
        {
            string name = ResolveUtf8(pool, reader.ReadU2());
            uint length = reader.ReadU4();
            long end = reader.CheckedEnd(length);
            AddAttribute(attributes, "Class", name, length);
            if (name == "SourceFile")
            {
                if (length != 2 || sourceFile is not null)
                    throw new InvalidDataException("Invalid or duplicate SourceFile attribute.");
                sourceFile = ResolveUtf8(pool, reader.ReadU2());
            }
            else if (name == "Signature")
            {
                if (length != 2) throw new InvalidDataException("Invalid class Signature attribute.");
                reader.Skip(2);
            }
            else if (name == "BootstrapMethods")
            {
                ushort methods = reader.ReadU2();
                for (int method = 0; method < methods; method++)
                {
                    reader.Skip(2);
                    ushort argumentCount = reader.ReadU2();
                    reader.Skip(checked((long)argumentCount * 2));
                }
                if (reader.Position != end)
                    throw new InvalidDataException("BootstrapMethods length does not match its contents.");
                notes.Add($"BootstrapMethods entries: {methods}.");
            }
            else
            {
                reader.Position = end;
            }
            if (reader.Position != end)
                throw new InvalidDataException($"{name} attribute length does not match its contents.");
        }
        return sourceFile;
    }

    private static void AddAttribute(List<JavaAttributeInfo> attributes, string scope, string name, uint length)
    {
        if (attributes.Count < MaximumDisplayedAttributes)
            attributes.Add(new JavaAttributeInfo(scope, name, length));
    }

    private static void ValidateConstantPool(CpEntry[] pool)
    {
        for (int i = 1; i < pool.Length; i++)
        {
            CpEntry entry = pool[i];
            switch (entry.Tag)
            {
                case 7: case 8: case 16: case 19: case 20:
                    RequireTag(pool, entry.A, 1);
                    break;
                case 9: case 10: case 11:
                    RequireTag(pool, entry.A, 7);
                    RequireTag(pool, entry.B, 12);
                    break;
                case 12:
                    RequireTag(pool, entry.A, 1);
                    RequireTag(pool, entry.B, 1);
                    break;
                case 15:
                    if (entry.A is < 1 or > 9)
                        throw new InvalidDataException("Invalid MethodHandle reference kind.");
                    if (entry.B == 0 || entry.B >= pool.Length || pool[entry.B].Tag is not (9 or 10 or 11))
                        throw new InvalidDataException("Invalid MethodHandle reference index.");
                    break;
                case 17: case 18:
                    RequireTag(pool, entry.B, 12);
                    break;
            }
        }
    }

    private static IReadOnlyList<JavaResolvedCallInfo> BuildSameClassCallGraph(
        string className,
        IReadOnlyList<JavaMemberInfo> methods,
        IReadOnlyList<JavaCallSiteInfo> callSites,
        List<string> notes)
    {
        const int MaximumResolvedCallEdges = 2048;
        var declaredMethods = methods
            .Select(method => (method.Name, method.Descriptor))
            .ToHashSet();
        var edges = new List<JavaResolvedCallInfo>();

        foreach (JavaCallSiteInfo callSite in callSites)
        {
            string target = callSite.Target;
            int separator = target.IndexOf(' ');
            if (separator <= 0)
                continue;

            string referenceKind = target[..separator];
            if (referenceKind is not ("Methodref" or "InterfaceMethodref"))
                continue;

            string signature = target[(separator + 1)..];
            int descriptorStart = signature.IndexOf('(');
            if (descriptorStart <= 0)
                continue;

            int memberSeparator = signature.LastIndexOf('.', descriptorStart);
            if (memberSeparator <= 0 || memberSeparator + 1 >= descriptorStart)
                continue;

            string owner = signature[..memberSeparator];
            if (!owner.Equals(className, StringComparison.Ordinal))
                continue;

            string methodName = signature[(memberSeparator + 1)..descriptorStart];
            string descriptor = signature[descriptorStart..];
            if (!declaredMethods.Contains((methodName, descriptor)))
                continue;

            string resolution = callSite.Opcode is "invokestatic" or "invokespecial"
                ? "Same-class static/special symbolic target."
                : "Same-class symbolic target; virtual/interface dispatch may override it.";

            if (edges.Count < MaximumResolvedCallEdges)
            {
                edges.Add(new JavaResolvedCallInfo(
                    callSite.MethodName,
                    callSite.MethodDescriptor,
                    owner,
                    methodName,
                    descriptor,
                    callSite.Offset,
                    callSite.Opcode,
                    resolution));
            }
        }

        if (callSites.Count > 0 && edges.Count == MaximumResolvedCallEdges)
            notes.Add($"Java same-class call-graph display capped at {MaximumResolvedCallEdges} edges.");

        return edges;
    }

    private static void RequireTag(CpEntry[] pool, ushort index, byte expectedTag)
    {
        if (index == 0 || index >= pool.Length || pool[index].Tag != expectedTag)
            throw new InvalidDataException($"Invalid constant-pool reference #{index}; expected tag {expectedTag}.");
    }

    private static string ResolveClass(CpEntry[] pool, ushort index)
    {
        RequireTag(pool, index, 7);
        return ResolveUtf8(pool, pool[index].A).Replace('/', '.');
    }

    private static string ResolveUtf8(CpEntry[] pool, ushort index)
    {
        RequireTag(pool, index, 1);
        return pool[index].Text ?? string.Empty;
    }

    private static string? ResolveConstantPoolOperand(CpEntry[] pool, ushort index)
    {
        if (index == 0 || index >= pool.Length)
            return null;

        CpEntry entry = pool[index];
        if (entry.Tag == 7)
            return $"Class {ResolveClass(pool, index)}";

        if (entry.Tag == 9)
        {
            string owner = ResolveClass(pool, entry.A);
            RequireTag(pool, entry.B, 12);
            CpEntry nameAndType = pool[entry.B];
            string name = ResolveUtf8(pool, nameAndType.A);
            string descriptor = ResolveUtf8(pool, nameAndType.B);
            return $"Fieldref {owner}.{name}:{descriptor}";
        }

        return null;
    }

    private static string? ResolveInvocation(CpEntry[] pool, ushort index)
    {
        if (index == 0 || index >= pool.Length)
            return null;

        CpEntry reference = pool[index];
        if (reference.Tag is 10 or 11)
        {
            string className = ResolveClass(pool, reference.A);
            RequireTag(pool, reference.B, 12);
            CpEntry nameAndType = pool[reference.B];
            string kind = reference.Tag == 10 ? "Methodref" : "InterfaceMethodref";
            return $"{kind} {className}.{ResolveUtf8(pool, nameAndType.A)}{ResolveUtf8(pool, nameAndType.B)}";
        }

        if (reference.Tag == 18)
        {
            RequireTag(pool, reference.B, 12);
            CpEntry nameAndType = pool[reference.B];
            return $"invokedynamic {ResolveUtf8(pool, nameAndType.A)}{ResolveUtf8(pool, nameAndType.B)}";
        }

        throw new InvalidDataException($"Invalid constant-pool entry #{index} for a JVM invocation.");

    }

    private static string DecodeModifiedUtf8(byte[] bytes)
    {
        var chars = new StringBuilder(bytes.Length);
        for (int i = 0; i < bytes.Length;)
        {
            byte first = bytes[i++];
            if (first is >= 0x01 and <= 0x7F)
            {
                chars.Append((char)first);
                continue;
            }
            if ((first & 0xE0) == 0xC0)
            {
                if (i >= bytes.Length) throw new InvalidDataException("Truncated modified UTF-8 sequence.");
                byte second = bytes[i++];
                if ((second & 0xC0) != 0x80) throw new InvalidDataException("Invalid modified UTF-8 continuation.");
                int value = ((first & 0x1F) << 6) | (second & 0x3F);
                if (value != 0 && value < 0x80) throw new InvalidDataException("Overlong modified UTF-8 sequence.");
                chars.Append((char)value);
                continue;
            }
            if ((first & 0xF0) == 0xE0)
            {
                if (i + 1 >= bytes.Length) throw new InvalidDataException("Truncated modified UTF-8 sequence.");
                byte second = bytes[i++], third = bytes[i++];
                if ((second & 0xC0) != 0x80 || (third & 0xC0) != 0x80)
                    throw new InvalidDataException("Invalid modified UTF-8 continuation.");
                int value = ((first & 0x0F) << 12) | ((second & 0x3F) << 6) | (third & 0x3F);
                if (value < 0x800) throw new InvalidDataException("Overlong modified UTF-8 sequence.");
                chars.Append((char)value);
                continue;
            }
            throw new InvalidDataException("Invalid modified UTF-8 leading byte.");
        }
        return chars.ToString();
    }

    private static int CountInstructions(ReadOnlySpan<byte> code, ISet<int>? instructionOffsets = null)
    {
        int offset = 0, count = 0;
        while (offset < code.Length)
        {
            instructionOffsets?.Add(offset);
            byte op = code[offset++];
            count++;
            int fixedOperands = op switch
            {
                0x10 or 0x12 or 0x15 or 0x16 or 0x17 or 0x18 or 0x19 or
                0x36 or 0x37 or 0x38 or 0x39 or 0x3A or 0xA9 or 0xBC => 1,
                0x11 or 0x13 or 0x14 or 0x84 or
                >= 0x99 and <= 0xA8 or 0xC6 or 0xC7 or
                0xB2 or 0xB3 or 0xB4 or 0xB5 or 0xB6 or 0xB7 or 0xB8 or
                0xBB or 0xBD or 0xC0 or 0xC1 => 2,
                0xB9 or 0xBA or 0xC8 or 0xC9 => 4,
                0xC5 => 3,
                _ => 0
            };

            if (op == 0xAA) // tableswitch
            {
                int padding = (4 - (offset & 3)) & 3;
                for (int pad = 0; pad < padding; pad++)
                {
                    EnsureCode(code, offset, 1);
                    if (code[offset++] != 0)
                        throw new InvalidDataException("JVM switch padding bytes must be zero.");
                }
                EnsureCode(code, offset, 12);
                int low = ReadI4(code, offset + 4);
                int high = ReadI4(code, offset + 8);
                long entries = (long)high - low + 1;
                if (entries < 1 || entries > 16384) throw new InvalidDataException("Invalid tableswitch bounds.");
                offset = checked(offset + 12 + (int)entries * 4);
                EnsureCode(code, offset, 0);
                continue;
            }
            if (op == 0xAB) // lookupswitch
            {
                int padding = (4 - (offset & 3)) & 3;
                offset = checked(offset + padding);
                EnsureCode(code, offset, 8);
                int pairs = ReadI4(code, offset + 4);
                if (pairs < 0 || pairs > 8192) throw new InvalidDataException("Invalid lookupswitch pair count.");
                offset = checked(offset + 8 + pairs * 8);
                EnsureCode(code, offset, 0);
                continue;
            }
            if (op == 0xC4) // wide
            {
                EnsureCode(code, offset, 1);
                byte modified = code[offset];
                if (!((modified >= 0x15 && modified <= 0x19) ||
                      (modified >= 0x36 && modified <= 0x3A) || modified == 0x84 || modified == 0xA9))
                    throw new InvalidDataException("Invalid opcode after JVM wide prefix.");
                fixedOperands = modified == 0x84 ? 5 : 3;
            }
            else if (op > 0xC9 || op == 0xCA)
                throw new InvalidDataException($"Reserved or invalid JVM opcode 0x{op:X2}.");

            offset = checked(offset + fixedOperands);
            EnsureCode(code, offset, 0);
        }
        return count;
    }

    private static int ReadI4(ReadOnlySpan<byte> code, int offset) =>
        System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(code.Slice(offset, 4));

    private static void EnsureCode(ReadOnlySpan<byte> code, int offset, int required)
    {
        if (offset < 0 || required < 0 || offset > code.Length - required)
            throw new InvalidDataException("JVM bytecode instruction extends beyond Code array.");
    }

    private static string FormatClassAccess(ushort flags)
    {
        var values = new List<string>();
        Add(flags, 0x0001, "public", values);
        Add(flags, 0x0010, "final", values);
        Add(flags, 0x0020, "super", values);
        Add(flags, 0x0200, "interface", values);
        Add(flags, 0x0400, "abstract", values);
        Add(flags, 0x1000, "synthetic", values);
        Add(flags, 0x2000, "annotation", values);
        Add(flags, 0x4000, "enum", values);
        Add(flags, 0x8000, "module", values);
        return values.Count == 0 ? $"0x{flags:X4}" : string.Join(' ', values);
    }

    private static string FormatMemberAccess(ushort flags, bool method)
    {
        var values = new List<string>();
        Add(flags, 0x0001, "public", values);
        Add(flags, 0x0002, "private", values);
        Add(flags, 0x0004, "protected", values);
        Add(flags, 0x0008, "static", values);
        Add(flags, 0x0010, "final", values);
        Add(flags, 0x0020, method ? "synchronized" : "volatile", values);
        Add(flags, 0x0040, method ? "bridge" : "transient", values);
        Add(flags, 0x0080, method ? "varargs" : "reserved", values);
        Add(flags, 0x0100, "native", values);
        Add(flags, 0x0400, "abstract", values);
        Add(flags, 0x0800, "strict", values);
        Add(flags, 0x1000, "synthetic", values);
        Add(flags, 0x4000, "enum", values);
        return values.Count == 0 ? $"0x{flags:X4}" : string.Join(' ', values);
    }

    private static void Add(ushort flags, ushort bit, string name, List<string> values)
    {
        if ((flags & bit) != 0) values.Add(name);
    }

    private static string TagName(byte tag) => tag switch
    {
        1 => "Utf8", 3 => "Integer", 4 => "Float", 5 => "Long", 6 => "Double",
        7 => "Class", 8 => "String", 9 => "Fieldref", 10 => "Methodref",
        11 => "InterfaceMethodref", 12 => "NameAndType", 15 => "MethodHandle",
        16 => "MethodType", 17 => "Dynamic", 18 => "InvokeDynamic",
        19 => "Module", 20 => "Package", _ => $"Unknown({tag})"
    };

    private readonly record struct CpEntry(byte Tag, string? Text, ushort A, ushort B)
    {
        public static CpEntry Unusable => new(0, null, 0, 0);
    }

    private sealed class ClassReader
    {
        private readonly Stream _stream;
        private readonly long _length;
        private readonly byte[] _scratch = new byte[8];

        public ClassReader(Stream stream, long length) { _stream = stream; _length = length; }
        public long Position { get => _stream.Position; set { if (value < 0 || value > _length) throw new InvalidDataException("Class attribute exceeds file bounds."); _stream.Position = value; } }

        public byte ReadU1() { ReadExactly(_scratch.AsSpan(0, 1)); return _scratch[0]; }
        public ushort ReadU2() { ReadExactly(_scratch.AsSpan(0, 2)); return System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(_scratch); }
        public uint ReadU4() { ReadExactly(_scratch.AsSpan(0, 4)); return System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(_scratch); }
        public ulong ReadU8() { ReadExactly(_scratch); return System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(_scratch); }

        public byte[] ReadBytes(int count)
        {
            if (count < 0 || count > _length - Position) throw new EndOfStreamException();
            byte[] data = new byte[count];
            ReadExactly(data);
            return data;
        }

        public void Skip(long count)
        {
            if (count < 0 || count > _length - Position) throw new EndOfStreamException();
            Position += count;
        }

        public long CheckedEnd(uint length)
        {
            long end = checked(Position + length);
            if (end > _length) throw new EndOfStreamException();
            return end;
        }

        private void ReadExactly(Span<byte> destination)
        {
            if (destination.Length > _length - Position) throw new EndOfStreamException();
            _stream.ReadExactly(destination);
        }
    }
}
