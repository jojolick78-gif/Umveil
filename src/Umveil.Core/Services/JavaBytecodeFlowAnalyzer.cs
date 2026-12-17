using System.Buffers.Binary;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Bounded JVM bytecode decoder and per-method control-flow partitioner.
/// It reads byte arrays only and never invokes a JVM or executes the inspected code.
/// </summary>
public static class JavaBytecodeFlowAnalyzer
{
    public const int MaximumMethodBytes = 16 * 1024;
    private const int MaximumSwitchEntries = 8192;

    private static readonly string[] OpcodeNames =
        ("nop aconst_null iconst_m1 iconst_0 iconst_1 iconst_2 iconst_3 iconst_4 iconst_5 " +
         "lconst_0 lconst_1 fconst_0 fconst_1 fconst_2 dconst_0 dconst_1 " +
         "bipush sipush ldc ldc_w ldc2_w " +
         "iload lload fload dload aload " +
         "iload_0 iload_1 iload_2 iload_3 " +
         "lload_0 lload_1 lload_2 lload_3 " +
         "fload_0 fload_1 fload_2 fload_3 " +
         "dload_0 dload_1 dload_2 dload_3 " +
         "aload_0 aload_1 aload_2 aload_3 " +
         "iaload laload faload daload aaload baload caload saload " +
         "istore lstore fstore dstore astore " +
         "istore_0 istore_1 istore_2 istore_3 " +
         "lstore_0 lstore_1 lstore_2 lstore_3 " +
         "fstore_0 fstore_1 fstore_2 fstore_3 " +
         "dstore_0 dstore_1 dstore_2 dstore_3 " +
         "astore_0 astore_1 astore_2 astore_3 " +
         "iastore lastore fastore dastore aastore bastore castore sastore " +
         "pop pop2 dup dup_x1 dup_x2 dup2 dup2_x1 dup2_x2 swap " +
         "iadd ladd fadd dadd isub lsub fsub dsub imul lmul fmul dmul " +
         "idiv ldiv fdiv ddiv irem lrem frem drem ineg lneg fneg dneg " +
         "ishl lshl ishr lshr iushr lushr iand land ior lor ixor lxor " +
         "iinc i2l i2f i2d l2i l2f l2d f2i f2l f2d d2i d2l d2f i2b i2c i2s " +
         "lcmp fcmpl fcmpg dcmpl dcmpg " +
         "ifeq ifne iflt ifge ifgt ifle if_icmpeq if_icmpne if_icmplt if_icmpge if_icmpgt if_icmple if_acmpeq if_acmpne " +
         "goto jsr ret tableswitch lookupswitch " +
         "ireturn lreturn freturn dreturn areturn return " +
         "getstatic putstatic getfield putfield invokevirtual invokespecial invokestatic invokeinterface invokedynamic " +
         "new newarray anewarray arraylength athrow checkcast instanceof monitorenter monitorexit wide multianewarray ifnull ifnonnull goto_w jsr_w")
        .Split(' ', StringSplitOptions.RemoveEmptyEntries);

    public static JavaCodeFlowResult Inspect(
        byte[] code,
        string methodName,
        string methodDescriptor,
        Func<ushort, string?> resolveInvocation,
        IReadOnlyList<JavaExceptionHandlerInfo>? exceptionHandlers = null,
        Func<ushort, string?>? resolveConstantPoolOperand = null)
    {
        ArgumentNullException.ThrowIfNull(code);
        ArgumentNullException.ThrowIfNull(methodName);
        ArgumentNullException.ThrowIfNull(methodDescriptor);
        ArgumentNullException.ThrowIfNull(resolveInvocation);

        if (code.Length > MaximumMethodBytes)
            throw new InvalidDataException($"JVM method code exceeds the {MaximumMethodBytes}-byte flow-analysis limit.");

        var decoded = new List<DecodedInstruction>(Math.Min(code.Length, 4096));
        var notes = new List<string>();
        var callSites = new List<JavaCallSiteInfo>();
        int position = 0;

        while (position < code.Length)
        {
            int start = position;
            byte opcode = code[position++];
            if (opcode >= OpcodeNames.Length)
                throw new InvalidDataException($"Reserved or invalid JVM opcode 0x{opcode:X2} at offset {start}.");

            string name = OpcodeNames[opcode];
            var targets = new List<int>();
            string operand = string.Empty;
            FlowKind flow = FlowKind.Next;

            if (opcode == 0xAA || opcode == 0xAB)
            {
                while ((position & 3) != 0)
                {
                    Require(code, position, 1);
                    if (code[position++] != 0)
                        throw new InvalidDataException("JVM switch padding bytes must be zero.");
                }

                int defaultOffset = ReadI4(code, position);
                position += 4;
                targets.Add(checked(start + defaultOffset));

                if (opcode == 0xAA)
                {
                    int low = ReadI4(code, position);
                    int high = ReadI4(code, position + 4);
                    position += 8;
                    long count = (long)high - low + 1;
                    if (count < 1 || count > MaximumSwitchEntries)
                        throw new InvalidDataException("JVM tableswitch has invalid or excessive case bounds.");
                    var cases = new List<string>((int)count);
                    for (int item = 0; item < count; item++)
                    {
                        int delta = ReadI4(code, position);
                        position += 4;
                        int target = checked(start + delta);
                        targets.Add(target);
                        cases.Add($"{low + item}:{target}");
                    }
                    operand = $"default:{targets[0]}; " + string.Join(", ", cases);
                }
                else
                {
                    int pairs = ReadI4(code, position);
                    position += 4;
                    if (pairs < 0 || pairs > MaximumSwitchEntries)
                        throw new InvalidDataException("JVM lookupswitch has an invalid or excessive pair count.");
                    var cases = new List<string>(pairs);
                    int previousKey = int.MinValue;
                    for (int item = 0; item < pairs; item++)
                    {
                        int key = ReadI4(code, position);
                        int delta = ReadI4(code, position + 4);
                        position += 8;
                        if (item > 0 && key <= previousKey)
                            throw new InvalidDataException("JVM lookupswitch keys are not strictly increasing.");
                        previousKey = key;
                        int target = checked(start + delta);
                        targets.Add(target);
                        cases.Add($"{key}:{target}");
                    }
                    operand = $"default:{targets[0]}; " + string.Join(", ", cases);
                }
                flow = FlowKind.Switch;
            }
            else if (opcode == 0xC4)
            {
                Require(code, position, 1);
                byte modified = code[position++];
                if (!IsWideOpcode(modified))
                    throw new InvalidDataException($"Invalid opcode 0x{modified:X2} after JVM wide at offset {start}.");
                ushort localIndex = ReadU2(code, position);
                position += 2;
                if (modified == 0x84)
                {
                    short delta = ReadI2(code, position);
                    position += 2;
                    operand = $"{OpcodeNames[modified]} local={localIndex}, delta={delta}";
                }
                else
                {
                    operand = $"{OpcodeNames[modified]} local={localIndex}";
                    if (modified == 0xA9)
                        flow = FlowKind.Dynamic;
                }
                name = "wide";
            }
            else
            {
                int operandBytes = OperandLength(opcode);
                Require(code, position, operandBytes);

                if (IsShortBranch(opcode))
                {
                    short delta = ReadI2(code, position);
                    position += 2;
                    int target = checked(start + delta);
                    targets.Add(target);
                    operand = $"{target} ({delta:+#;-#;0})";
                    flow = IsConditionalBranch(opcode) ? FlowKind.Conditional : FlowKind.Jump;
                }
                else if (opcode is 0xC8 or 0xC9)
                {
                    int delta = ReadI4(code, position);
                    position += 4;
                    int target = checked(start + delta);
                    targets.Add(target);
                    operand = $"{target} ({delta:+#;-#;0})";
                    flow = FlowKind.Jump;
                }
                else if (opcode == 0x84)
                {
                    byte local = code[position++];
                    sbyte delta = unchecked((sbyte)code[position++]);
                    operand = $"local={local}, delta={delta}";
                }
                else if (opcode == 0xB9)
                {
                    ushort cpIndex = ReadU2(code, position);
                    byte count = code[position + 2];
                    byte zero = code[position + 3];
                    position += 4;
                    if (count == 0 || zero != 0)
                        throw new InvalidDataException("Invalid invokeinterface count or reserved byte.");
                    operand = FormatInvocation(cpIndex, resolveInvocation, out string target);
                    if (!target.StartsWith("InterfaceMethodref ", StringComparison.Ordinal))
                        throw new InvalidDataException("invokeinterface does not reference an InterfaceMethodref constant.");
                    AddCall(methodName, methodDescriptor, start, name, target, "Interface method reference in the constant pool.");
                }
                else if (opcode == 0xBA)
                {
                    ushort cpIndex = ReadU2(code, position);
                    if (code[position + 2] != 0 || code[position + 3] != 0)
                        throw new InvalidDataException("Invalid invokedynamic reserved bytes.");
                    position += 4;
                    string target = resolveInvocation(cpIndex) ?? $"dynamic constant #{cpIndex}";
                    if (!target.StartsWith("invokedynamic ", StringComparison.Ordinal))
                        throw new InvalidDataException("invokedynamic does not reference an InvokeDynamic constant.");
                    operand = $"#{cpIndex} {target}";
                    AddCall(methodName, methodDescriptor, start, name, target, "Bootstrap-linked invokedynamic entry; target is not statically resolved.");
                }
                else if (IsConstantPoolOperand(opcode))
                {
                    ushort cpIndex = opcode is 0x12 ? code[position++] : ReadU2(code, position);
                    if (opcode != 0x12) position += 2;
                    operand = $"#{cpIndex}";
                    if (opcode is >= 0xB6 and <= 0xB8)
                    {
                        string target = resolveInvocation(cpIndex) ?? $"method reference #{cpIndex}";
                        if (target.StartsWith("invokedynamic ", StringComparison.Ordinal) ||
                            (opcode == 0xB6 && !target.StartsWith("Methodref ", StringComparison.Ordinal)) ||
                            (opcode is 0xB7 or 0xB8 &&
                             !target.StartsWith("Methodref ", StringComparison.Ordinal) &&
                             !target.StartsWith("InterfaceMethodref ", StringComparison.Ordinal)))
                            throw new InvalidDataException("Invocation opcode does not reference a compatible method constant.");
                        operand += " " + target;
                        AddCall(methodName, methodDescriptor, start, name, target,
                            "Direct method reference in the constant pool; dynamic dispatch may change the runtime target.");
                    }
                    else if (opcode is >= 0xB2 and <= 0xB5)
                    {
                        string field = resolveConstantPoolOperand?.Invoke(cpIndex) ?? string.Empty;
                        if (!field.StartsWith("Fieldref ", StringComparison.Ordinal))
                            throw new InvalidDataException("JVM field access does not reference a Fieldref constant.");
                        operand += " " + field;
                    }
                    else if (opcode is 0xBB or 0xBD or 0xC0 or 0xC1)
                    {
                        string className = resolveConstantPoolOperand?.Invoke(cpIndex) ?? string.Empty;
                        if (!className.StartsWith("Class ", StringComparison.Ordinal))
                            throw new InvalidDataException("JVM type instruction does not reference a Class constant.");
                        operand += " " + className;
                    }
                }
                else if (opcode == 0xBC)
                {
                    byte atype = code[position++];
                    string type = atype switch
                    {
                        4 => "boolean", 5 => "char", 6 => "float", 7 => "double",
                        8 => "byte", 9 => "short", 10 => "int", 11 => "long",
                        _ => throw new InvalidDataException("Invalid JVM newarray atype.")
                    };
                    operand = type;
                }
                else if (opcode == 0xC5)
                {
                    ushort cpIndex = ReadU2(code, position);
                    byte dimensions = code[position + 2];
                    position += 3;
                    if (dimensions == 0)
                        throw new InvalidDataException("JVM multianewarray dimensions cannot be zero.");
                    string className = resolveConstantPoolOperand?.Invoke(cpIndex) ?? string.Empty;
                    if (!className.StartsWith("Class ", StringComparison.Ordinal))
                        throw new InvalidDataException("multianewarray does not reference a Class constant.");
                    operand = $"#{cpIndex}, dimensions={dimensions} {className}";
                }
                else if (operandBytes == 1)
                {
                    byte value = code[position++];
                    operand = opcode == 0x10 ? unchecked((sbyte)value).ToString() :
                        opcode == 0x12 ? $"#{value}" : value.ToString();
                }
                else if (operandBytes == 2)
                {
                    ushort value = ReadU2(code, position);
                    position += 2;
                    operand = opcode == 0x11 ? ReadI2(code, position - 2).ToString() :
                        opcode is 0x13 or 0x14 ? $"#{value}" : value.ToString();
                }

                if (opcode is >= 0xAC and <= 0xB1 or 0xBF)
                    flow = FlowKind.Terminal;
                else if (opcode == 0xA9)
                    flow = FlowKind.Dynamic;
            }

            if (position <= start || position > code.Length)
                throw new InvalidDataException($"JVM instruction at offset {start} has an invalid length.");

            decoded.Add(new DecodedInstruction(start, position - start, name, operand, targets, flow));
        }

        var offsets = decoded.Select(item => item.Offset).ToHashSet();
        var leaders = new SortedSet<int>();
        if (decoded.Count > 0)
            leaders.Add(0);

        var validExceptionHandlers = new List<JavaExceptionHandlerInfo>();
        foreach (JavaExceptionHandlerInfo handler in exceptionHandlers ?? Array.Empty<JavaExceptionHandlerInfo>())
        {
            if (handler.MethodName != methodName || handler.MethodDescriptor != methodDescriptor)
                continue;
            if (handler.StartOffset < 0 || handler.StartOffset >= handler.EndOffset ||
                handler.EndOffset > code.Length || handler.HandlerOffset < 0 ||
                handler.HandlerOffset >= code.Length || !offsets.Contains(handler.StartOffset) ||
                (handler.EndOffset != code.Length && !offsets.Contains(handler.EndOffset)) ||
                !offsets.Contains(handler.HandlerOffset))
            {
                notes.Add($"Method {methodName}: invalid exception handler range was omitted from the control-flow graph.");
                continue;
            }

            validExceptionHandlers.Add(handler);
            leaders.Add(handler.StartOffset);
            if (handler.EndOffset < code.Length)
                leaders.Add(handler.EndOffset);
            leaders.Add(handler.HandlerOffset);
        }

        foreach (DecodedInstruction instruction in decoded)
        {
            foreach (int target in instruction.Targets)
            {
                if (offsets.Contains(target))
                    leaders.Add(target);
                else
                    notes.Add($"Method {methodName}: branch target {target} at offset {instruction.Offset} is not an instruction boundary.");
            }

            if (instruction.Flow != FlowKind.Next)
            {
                int next = instruction.Offset + instruction.Size;
                if (offsets.Contains(next))
                    leaders.Add(next);
            }

            if (instruction.Flow == FlowKind.Dynamic)
                notes.Add($"Method {methodName}: legacy jsr/ret subroutine control flow is not fully resolved.");
        }

        var leaderArray = leaders.ToArray();
        var blockIndexByOffset = leaderArray
            .Select((offset, index) => (offset, index))
            .ToDictionary(pair => pair.offset, pair => pair.index);
        var blocks = new List<JavaBasicBlockInfo>(leaderArray.Length);
        var blockEdges = new List<int[]>(leaderArray.Length);

        int instructionCursor = 0;
        for (int blockIndex = 0; blockIndex < leaderArray.Length; blockIndex++)
        {
            int startOffset = leaderArray[blockIndex];
            int endOffset = blockIndex + 1 < leaderArray.Length ? leaderArray[blockIndex + 1] : code.Length;
            DecodedInstruction? last = null;
            while (instructionCursor < decoded.Count && decoded[instructionCursor].Offset < endOffset)
                last = decoded[instructionCursor++];

            if (last is null)
            {
                blockEdges.Add(Array.Empty<int>());
                continue;
            }
            var successors = new SortedSet<int>();
            foreach (int target in last.Targets)
            {
                if (blockIndexByOffset.TryGetValue(target, out int targetBlock))
                    successors.Add(targetBlock);
            }

            int fallThrough = last.Offset + last.Size;
            if (last.Flow is FlowKind.Next or FlowKind.Conditional)
            {
                if (blockIndexByOffset.TryGetValue(fallThrough, out int nextBlock))
                    successors.Add(nextBlock);
            }

            var exceptionalSuccessors = new SortedSet<int>();
            foreach (JavaExceptionHandlerInfo handler in validExceptionHandlers)
            {
                // Exception-range boundaries are block leaders, so a block is either
                // wholly protected or wholly outside the protected interval.
                if (startOffset >= handler.StartOffset && endOffset <= handler.EndOffset &&
                    blockIndexByOffset.TryGetValue(handler.HandlerOffset, out int handlerBlock))
                {
                    exceptionalSuccessors.Add(handlerBlock);
                }
            }

            var graphTargets = new SortedSet<int>(successors);
            graphTargets.UnionWith(exceptionalSuccessors);
            blockEdges.Add(graphTargets.ToArray());

            string successorText = string.Join(", ", successors);
            if (exceptionalSuccessors.Count > 0)
            {
                string exceptionText = string.Join(", ", exceptionalSuccessors.Select(target => $"EXC->{target}"));
                successorText = successorText.Length == 0 ? exceptionText : successorText + ", " + exceptionText;
            }

            blocks.Add(new JavaBasicBlockInfo(
                methodName, methodDescriptor, blockIndex, startOffset, endOffset,
                last.Name, successorText));
        }

        var reachableBlocks = new bool[blocks.Count];
        if (blocks.Count > 0)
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

        for (int index = 0; index < blocks.Count; index++)
            blocks[index] = blocks[index] with { IsReachable = reachableBlocks[index] };

        int unreachableBlockCount = reachableBlocks.Count(isReachable => !isReachable);
        if (unreachableBlockCount > 0)
        {
            notes.Add(
                $"Method {methodName}: {unreachableBlockCount} basic block(s) are unreachable from bytecode offset 0 in the modeled CFG; conservative exception edges are included.");
        }

        var instructionRows = decoded.Select(item => new JavaInstructionInfo(
            methodName, methodDescriptor, item.Offset, item.Size, item.Name,
            item.Operand, item.Targets.Count == 0 ? string.Empty : string.Join(", ", item.Targets))).ToArray();

        return new JavaCodeFlowResult(
            decoded.Count, instructionRows, blocks,
            callSites, notes);
        
        void AddCall(string method, string descriptor, int offset, string opcodeName,
            string target, string evidence)
        {
            if (callSites.Count < 2048)
                callSites.Add(new JavaCallSiteInfo(method, descriptor, offset, opcodeName, target, evidence));
        }
    }

    private static string FormatInvocation(ushort cpIndex, Func<ushort, string?> resolveInvocation, out string target)
    {
        target = resolveInvocation(cpIndex) ?? $"method reference #{cpIndex}";
        return $"#{cpIndex} {target}";
    }

    private static bool IsWideOpcode(byte opcode) =>
        opcode is >= 0x15 and <= 0x19 or >= 0x36 and <= 0x3A or 0x84 or 0xA9;

    private static bool IsConstantPoolOperand(byte opcode) =>
        opcode is 0x12 or 0x13 or 0x14 or >= 0xB2 and <= 0xB8 or 0xBB or 0xBD or 0xC0 or 0xC1;

    private static int OperandLength(byte opcode) => opcode switch
    {
        0x10 or 0x12 or >= 0x15 and <= 0x19 or >= 0x36 and <= 0x3A or 0xA9 or 0xBC => 1,
        0x11 or 0x13 or 0x14 or 0x84 or >= 0x99 and <= 0xA8 or
            >= 0xB2 and <= 0xB8 or 0xBB or 0xBD or 0xC0 or 0xC1 or 0xC6 or 0xC7 => 2,
        0xB9 or 0xBA or 0xC8 or 0xC9 => 4,
        0xC5 => 3,
        _ => 0
    };

    private static bool IsShortBranch(byte opcode) =>
        opcode is >= 0x99 and <= 0xA8 or 0xC6 or 0xC7;

    private static bool IsConditionalBranch(byte opcode) =>
        opcode is >= 0x99 and <= 0xA6 or 0xC6 or 0xC7;

    private static int ReadI4(byte[] code, int offset)
    {
        Require(code, offset, 4);
        return BinaryPrimitives.ReadInt32BigEndian(code.AsSpan(offset, 4));
    }

    private static short ReadI2(byte[] code, int offset)
    {
        Require(code, offset, 2);
        return BinaryPrimitives.ReadInt16BigEndian(code.AsSpan(offset, 2));
    }

    private static ushort ReadU2(byte[] code, int offset)
    {
        Require(code, offset, 2);
        return BinaryPrimitives.ReadUInt16BigEndian(code.AsSpan(offset, 2));
    }

    private static void Require(byte[] code, int offset, int count)
    {
        if (offset < 0 || count < 0 || offset > code.Length - count)
            throw new InvalidDataException("JVM bytecode operand extends beyond the Code array.");
    }

    private sealed record DecodedInstruction(
        int Offset, int Size, string Name, string Operand, IReadOnlyList<int> Targets, FlowKind Flow);

    private enum FlowKind
    {
        Next,
        Conditional,
        Jump,
        Switch,
        Terminal,
        Dynamic
    }
}
