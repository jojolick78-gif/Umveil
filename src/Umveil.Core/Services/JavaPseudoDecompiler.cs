using System.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Produces a bounded Java-like pseudocode preview from decoded JVM instructions.
/// This is deliberately not advertised as source reconstruction or a bytecode verifier.
/// </summary>
public static class JavaPseudoDecompiler
{
    private const int MaximumOutputCharacters = 16 * 1024;
    private const int MaximumOutputLines = 512;

    public static string? Build(IReadOnlyList<JavaInstructionInfo> instructions)
    {
        ArgumentNullException.ThrowIfNull(instructions);
        if (instructions.Count == 0)
            return null;

        var output = new StringBuilder();
        var stack = new List<string>();
        var labels = new HashSet<int>();
        var blockLeaders = new HashSet<int> { 0 };
        var instructionOffsets = instructions.Select(item => item.Offset).ToHashSet();
        int outputLines = 0;
        bool truncated = false;

        foreach (JavaInstructionInfo item in instructions)
        {
            foreach (string part in item.BranchTargets.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                if (int.TryParse(part, out int target))
                {
                    labels.Add(target);
                    blockLeaders.Add(target);
                }

            if (IsControlTransfer(item.Opcode))
            {
                int fallThrough = item.Offset + item.Size;
                if (instructionOffsets.Contains(fallThrough))
                    blockLeaders.Add(fallThrough);
            }
        }

        Append("// Best-effort JVM pseudocode; not guaranteed to compile or match the original source.");
        Append("{");

        foreach (JavaInstructionInfo item in instructions)
        {
            if (blockLeaders.Contains(item.Offset))
            {
                if (item.Offset != 0 || labels.Contains(item.Offset))
                    Append($"L{item.Offset}:");
                if (item.Offset != 0)
                {
                    stack.Clear();
                    Append("  /* operand-stack state at this control-flow boundary is not reconstructed */");
                }
            }

            string op = item.Opcode;
            string operand = item.Operand;
            string? binary = BinaryOperator(op);

            if (op == "nop")
                continue;
            if (op == "wide")
            {
                string modified = operand.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
                if (IsLoad(modified))
                    Push($"local_{GetLocalIndex(modified, operand)}");
                else if (IsStore(modified))
                    Append($"  local_{GetLocalIndex(modified, operand)} = {Pop()};");
                else if (modified == "iinc")
                    Append($"  {FormatIncrement(operand)};");
                else
                    Append($"  /* wide {operand} */");
                continue;
            }
            if (op == "aconst_null")
            {
                Push("null");
                continue;
            }
            if (op.StartsWith("iconst_", StringComparison.Ordinal) ||
                op.StartsWith("lconst_", StringComparison.Ordinal) ||
                op.StartsWith("fconst_", StringComparison.Ordinal) ||
                op.StartsWith("dconst_", StringComparison.Ordinal))
            {
                Push(ConstantOpcode(op));
                continue;
            }
            if (op is "bipush" or "sipush")
            {
                Push(operand);
                continue;
            }
            if (op is "ldc" or "ldc_w" or "ldc2_w")
            {
                Push($"constant_pool[{ExtractIndex(operand)}]");
                continue;
            }
            if (IsLoad(op))
            {
                Push($"local_{GetLocalIndex(op, operand)}");
                continue;
            }
            if (IsStore(op))
            {
                Append($"  local_{GetLocalIndex(op, operand)} = {Pop()};");
                continue;
            }
            if (binary is not null)
            {
                string right = Pop();
                string left = Pop();
                Push($"({left} {binary} {right})");
                continue;
            }
            if (op is "ineg" or "lneg" or "fneg" or "dneg")
            {
                Push($"(-{Pop()})");
                continue;
            }
            if (op is "lcmp" or "fcmpl" or "fcmpg" or "dcmpl" or "dcmpg")
            {
                string right = Pop();
                string left = Pop();
                Push($"compare({left}, {right})");
                continue;
            }
            if (op is "i2l" or "i2f" or "i2d" or "l2i" or "l2f" or "l2d" or
                "f2i" or "f2l" or "f2d" or "d2i" or "d2l" or "d2f" or
                "i2b" or "i2c" or "i2s")
            {
                string type = op switch
                {
                    "i2l" or "l2i" => "long/int",
                    "i2f" or "l2f" or "d2f" or "f2l" => "float",
                    "i2d" or "l2d" or "f2d" or "d2l" => "double",
                    "f2i" or "d2i" => "int",
                    "i2b" => "byte", "i2c" => "char", "i2s" => "short",
                    _ => "value"
                };
                Push($"(({type}){Pop()})");
                continue;
            }
            if (op == "iinc")
            {
                Append($"  {FormatIncrement(operand)};");
                continue;
            }
            if (op == "dup")
            {
                Push(stack.Count == 0 ? "/* stack */" : stack[^1]);
                continue;
            }
            if (op == "swap")
            {
                if (stack.Count >= 2)
                    (stack[^1], stack[^2]) = (stack[^2], stack[^1]);
                else
                    Append("  /* swap with unknown stack values */");
                continue;
            }
            if (op == "pop")
            {
                _ = Pop();
                continue;
            }
            if (op == "pop2" || (op is "dup_x1" or "dup_x2" or "dup2" or "dup2_x1" or "dup2_x2"))
            {
                stack.Clear();
                Append($"  /* {op}: category-1/category-2 stack shape is not reconstructed */");
                continue;
            }
            if (op is "iadd" or "ladd" or "fadd" or "dadd" or
                "isub" or "lsub" or "fsub" or "dsub" or
                "imul" or "lmul" or "fmul" or "dmul" or
                "idiv" or "ldiv" or "fdiv" or "ddiv" or
                "irem" or "lrem" or "frem" or "drem" or
                "ishl" or "lshl" or "ishr" or "lshr" or "iushr" or "lushr" or
                "iand" or "land" or "ior" or "lor" or "ixor" or "lxor")
            {
                // Binary operators are handled above; this branch is intentionally unreachable.
                continue;
            }
            if (op is "getstatic" or "getfield")
            {
                string field = FieldReferenceName(operand, includeOwner: op == "getstatic");
                Push(op == "getstatic" ? field : $"{Pop()}.{field}");
                continue;
            }
            if (op is "putstatic" or "putfield")
            {
                string value = Pop();
                string field = FieldReferenceName(operand, includeOwner: op == "putstatic");
                string target = op == "putstatic" ? field : $"{Pop()}.{field}";
                Append($"  {target} = {value};");
                continue;
            }
            if (op is "invokestatic" or "invokevirtual" or "invokespecial" or "invokeinterface" or "invokedynamic")
            {
                string target = InvocationTarget(operand);
                string descriptor = InvocationDescriptor(target);
                int parameterCount = CountParameters(descriptor);
                var arguments = new string[parameterCount];
                for (int index = parameterCount - 1; index >= 0; index--)
                    arguments[index] = Pop();

                string receiverValue = op == "invokestatic" || op == "invokedynamic" ? string.Empty : Pop();
                string methodName = InvocationName(target);
                string argumentsText = string.Join(", ", arguments);
                if (op == "invokespecial" && methodName.EndsWith(".<init>", StringComparison.Ordinal))
                {
                    string createdType = methodName[..^7];
                    string constructed = $"new {createdType}({argumentsText})";
                    if (receiverValue.StartsWith("new ", StringComparison.Ordinal) &&
                        stack.Count > 0 && stack[^1] == receiverValue)
                        stack[^1] = constructed;
                    else
                        Append($"  /* constructor call */ {receiverValue}.<init>({argumentsText});");
                    continue;
                }

                string call = op == "invokestatic" || op == "invokedynamic"
                    ? $"{methodName}({argumentsText})"
                    : $"{receiverValue}.{methodName.Split('.').Last()}({argumentsText})";
                if (ReturnsValue(descriptor))
                    Push(call);
                else
                    Append($"  {call};");
                continue;
            }
            if (op == "new")
            {
                Push($"new {ClassReferenceName(operand)}");
                continue;
            }
            if (op is "newarray" or "anewarray")
            {
                string size = Pop();
                string elementType = op == "newarray"
                    ? operand
                    : ClassReferenceName(operand);
                Push($"new {elementType}[{size}]");
                continue;
            }
            if (op == "multianewarray")
            {
                int dimensions = ParseDimensionCount(operand);
                var sizes = new string[dimensions];
                for (int index = dimensions - 1; index >= 0; index--)
                    sizes[index] = Pop();
                Push($"new {ClassReferenceName(operand)}[{string.Join("][", sizes)}]");
                continue;
            }
            if (op == "arraylength")
            {
                Push($"{Pop()}.Length");
                continue;
            }
            if (op is "iaload" or "laload" or "faload" or "daload" or "aaload" or "baload" or "caload" or "saload")
            {
                string index = Pop();
                string array = Pop();
                Push($"{array}[{index}]");
                continue;
            }
            if (op is "iastore" or "lastore" or "fastore" or "dastore" or "aastore" or "bastore" or "castore" or "sastore")
            {
                string value = Pop();
                string index = Pop();
                string array = Pop();
                Append($"  {array}[{index}] = {value};");
                continue;
            }
            if (op == "checkcast")
            {
                Push($"(({ClassReferenceName(operand)}){Pop()})");
                continue;
            }
            if (op == "instanceof")
            {
                Push($"({Pop()} instanceof {ClassReferenceName(operand)})");
                continue;
            }
            if (IsConditionalBranch(op))
            {
                string condition = BranchCondition(op, Pop, Pop);
                Append($"  if ({condition}) goto L{FirstTarget(item.BranchTargets)};");
                continue;
            }
            if (op is "goto" or "goto_w")
            {
                Append($"  goto L{FirstTarget(item.BranchTargets)};");
                continue;
            }
            if (op is "tableswitch" or "lookupswitch")
            {
                Append($"  switch ({Pop()}) {{ /* branch targets: {item.BranchTargets} */ }}");
                continue;
            }
            if (op == "return")
            {
                Append("  return;");
                continue;
            }
            if (op is "ireturn" or "lreturn" or "freturn" or "dreturn" or "areturn")
            {
                Append($"  return {Pop()};");
                continue;
            }
            if (op == "athrow")
            {
                Append($"  throw {Pop()};");
                continue;
            }
            if (op is "monitorenter" or "monitorexit")
            {
                Append($"  /* {op} {Pop()} */");
                continue;
            }

            stack.Clear();
            Append($"  /* {op} {operand}; expression stack reset because this opcode is not modelled */");
        }

        if (truncated)
            output.AppendLine("  // Pseudocode truncated by the per-method output limit.");
        output.AppendLine("}");
        return output.ToString();

        void Push(string expression)
        {
            if (stack.Count < 256)
                stack.Add(expression);
            else
                stack[^1] = "/* stack limit */";
        }

        string Pop()
        {
            if (stack.Count == 0)
                return "/* unknown stack value */";
            string value = stack[^1];
            stack.RemoveAt(stack.Count - 1);
            return value;
        }

        void Append(string line)
        {
            if (output.Length >= MaximumOutputCharacters - 128 || outputLines >= MaximumOutputLines - 2)
            {
                truncated = true;
                return;
            }
            int remaining = MaximumOutputCharacters - 128 - output.Length;
            output.AppendLine(line.Length <= remaining ? line : line[..Math.Max(0, remaining)]);
            outputLines++;
        }
    }

    private static string? BinaryOperator(string op) => op switch
    {
        "iadd" or "ladd" or "fadd" or "dadd" => "+",
        "isub" or "lsub" or "fsub" or "dsub" => "-",
        "imul" or "lmul" or "fmul" or "dmul" => "*",
        "idiv" or "ldiv" or "fdiv" or "ddiv" => "/",
        "irem" or "lrem" or "frem" or "drem" => "%",
        "ishl" or "lshl" => "<<", "ishr" or "lshr" => ">>",
        "iushr" or "lushr" => ">>>", "iand" or "land" => "&",
        "ior" or "lor" => "|", "ixor" or "lxor" => "^",
        _ => null
    };

    private static bool IsLoad(string op) =>
        op is "iload" or "lload" or "fload" or "dload" or "aload" ||
        op.StartsWith("iload_", StringComparison.Ordinal) ||
        op.StartsWith("lload_", StringComparison.Ordinal) ||
        op.StartsWith("fload_", StringComparison.Ordinal) ||
        op.StartsWith("dload_", StringComparison.Ordinal) ||
        op.StartsWith("aload_", StringComparison.Ordinal);

    private static bool IsStore(string op) =>
        op is "istore" or "lstore" or "fstore" or "dstore" or "astore" ||
        op.StartsWith("istore_", StringComparison.Ordinal) ||
        op.StartsWith("lstore_", StringComparison.Ordinal) ||
        op.StartsWith("fstore_", StringComparison.Ordinal) ||
        op.StartsWith("dstore_", StringComparison.Ordinal) ||
        op.StartsWith("astore_", StringComparison.Ordinal);

    private static int GetLocalIndex(string opcode, string operand)
    {
        if (int.TryParse(operand, out int index))
            return index;
        int marker = operand.IndexOf("local=", StringComparison.Ordinal);
        if (marker >= 0)
        {
            string digits = new string(operand[(marker + 6)..].TakeWhile(char.IsDigit).ToArray());
            if (int.TryParse(digits, out index))
                return index;
        }
        int separator = opcode.LastIndexOf('_');
        return separator >= 0 && int.TryParse(opcode[(separator + 1)..], out index) ? index : 0;
    }

    private static string ConstantOpcode(string opcode)
    {
        string suffix = opcode[(opcode.IndexOf('_') + 1)..];
        if (opcode.StartsWith("iconst_", StringComparison.Ordinal))
            return suffix == "m1" ? "-1" : suffix;
        if (opcode.StartsWith("lconst_", StringComparison.Ordinal))
            return suffix + "L";
        if (opcode.StartsWith("fconst_", StringComparison.Ordinal))
            return suffix + ".0f";
        return suffix + ".0";
    }

    private static string FormatIncrement(string operand)
    {
        int local = 0, delta = 0;
        foreach (string part in operand.Split(',', StringSplitOptions.TrimEntries))
        {
            if (part.StartsWith("local=", StringComparison.Ordinal))
                int.TryParse(part[6..], out local);
            else if (part.StartsWith("delta=", StringComparison.Ordinal))
                int.TryParse(part[6..], out delta);
        }
        return $"local_{local} += {delta}";
    }

    private static string FieldReferenceName(string operand, bool includeOwner)
    {
        int marker = operand.IndexOf("Fieldref ", StringComparison.Ordinal);
        if (marker < 0)
            return $"field_{ExtractIndex(operand)}";

        string target = operand[(marker + "Fieldref ".Length)..];
        int descriptor = target.IndexOf(':');
        if (descriptor >= 0)
            target = target[..descriptor];
        if (!includeOwner)
        {
            int separator = target.LastIndexOf('.');
            if (separator >= 0)
                target = target[(separator + 1)..];
        }
        return string.IsNullOrWhiteSpace(target) ? $"field_{ExtractIndex(operand)}" : target;
    }

    private static string ClassReferenceName(string operand)
    {
        int marker = operand.IndexOf("Class ", StringComparison.Ordinal);
        if (marker < 0)
            return $"class_{ExtractIndex(operand)}";
        string name = operand[(marker + "Class ".Length)..].Trim();
        return string.IsNullOrWhiteSpace(name) ? $"class_{ExtractIndex(operand)}" : name;
    }

    private static string InvocationTarget(string operand)
    {
        int marker = operand.IndexOf(' ');
        return marker >= 0 ? operand[(marker + 1)..] : operand;
    }

    private static string InvocationDescriptor(string target)
    {
        int start = target.IndexOf('(');
        int end = target.IndexOf(')', start + 1);
        return start >= 0 && end > start ? target[start..(end + 1)] + ReturnDescriptor(target) : "()V";
    }

    private static string ReturnDescriptor(string target)
    {
        int start = target.IndexOf('(');
        int end = start >= 0 ? target.IndexOf(')', start + 1) : -1;
        return end >= 0 && end + 1 < target.Length ? target[(end + 1)..] : "V";
    }

    private static int CountParameters(string descriptor)
    {
        int close = descriptor.IndexOf(')');
        if (close < 0)
            return 0;
        int count = 0;
        for (int index = 1; index < close; index++)
        {
            while (index < close && descriptor[index] == '[')
                index++;
            if (index < close && descriptor[index] == 'L')
            {
                int end = descriptor.IndexOf(';', index);
                if (end < 0 || end >= close)
                    return count;
                index = end;
            }
            count++;
        }
        return count;
    }

    private static bool ReturnsValue(string descriptor)
    {
        int close = descriptor.IndexOf(')');
        return close >= 0 && close + 1 < descriptor.Length && descriptor[close + 1] != 'V';
    }

    private static string InvocationName(string target)
    {
        int descriptorStart = target.IndexOf('(');
        string name = descriptorStart >= 0 ? target[..descriptorStart] : target;
        int kind = name.IndexOf(' ');
        return kind >= 0 ? name[(kind + 1)..] : name;
    }

    private static string BranchCondition(string op, Func<string> pop, Func<string> popSecond)
    {
        string left = pop();
        if (op.StartsWith("if_icmp", StringComparison.Ordinal) || op.StartsWith("if_acmp", StringComparison.Ordinal))
        {
            string right = popSecond();
            string comparison = op.EndsWith("eq", StringComparison.Ordinal) ? "==" :
                op.EndsWith("ne", StringComparison.Ordinal) ? "!=" :
                op.EndsWith("lt", StringComparison.Ordinal) ? "<" :
                op.EndsWith("ge", StringComparison.Ordinal) ? ">=" :
                op.EndsWith("gt", StringComparison.Ordinal) ? ">" : "<=";
            return $"{right} {comparison} {left}";
        }
        if (op is "ifnull" or "ifnonnull")
            return $"{left} {(op == "ifnull" ? "==" : "!=")} null";
        string condition = op switch
        {
            "ifeq" => "== 0", "ifne" => "!= 0", "iflt" => "< 0",
            "ifge" => ">= 0", "ifgt" => "> 0", "ifle" => "<= 0",
            _ => "!= 0"
        };
        return $"{left} {condition}";
    }

    private static bool IsControlTransfer(string opcode) =>
        IsConditionalBranch(opcode) ||
        (opcode is "goto" or "goto_w" or "jsr" or "jsr_w" or "ret" or "tableswitch" or "lookupswitch");

    private static bool IsConditionalBranch(string opcode) =>
        opcode.StartsWith("if", StringComparison.Ordinal);

    private static string FirstTarget(string targets) =>
        targets.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "?";

    private static int ParseDimensionCount(string operand)
    {
        int marker = operand.IndexOf("dimensions=", StringComparison.Ordinal);
        if (marker < 0)
            return 1;
        string digits = new string(operand[(marker + 11)..].TakeWhile(char.IsDigit).ToArray());
        return int.TryParse(digits, out int value) && value is >= 1 and <= 16 ? value : 1;
    }

    private static string ExtractIndex(string operand)
    {
        int hash = operand.IndexOf('#');
        if (hash < 0)
            return "?";
        int start = hash + 1;
        int end = start;
        while (end < operand.Length && char.IsDigit(operand[end]))
            end++;
        return end > start ? operand[start..end] : "?";
    }
}
