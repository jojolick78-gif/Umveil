using System.Text;
using Iced.Intel;

namespace Umveil.Core.Services;

/// <summary>
/// A single instruction from one bounded native PE byte range.
/// </summary>
internal sealed record DecodedNativeInstruction(
    ulong Ip,
    int Offset,
    int Length,
    string Mnemonic,
    string Text,
    FlowControl FlowControl,
    ulong? DirectBranchTarget);

/// <summary>
/// Produces a conservative, bounded C-like preview. It preserves machine
/// registers and flags and does not claim to recover original source code.
/// </summary>
internal static class NativePseudoDecompiler
{
    private const int MaximumOutputCharacters = 16 * 1024;
    private const int MaximumOutputLines = 512;
    private const int MaximumOperandCharacters = 512;

    public static string Build(string targetName, IReadOnlyList<DecodedNativeInstruction> instructions)
    {
        ArgumentNullException.ThrowIfNull(targetName);
        ArgumentNullException.ThrowIfNull(instructions);

        var output = new StringBuilder();
        var instructionIps = instructions.Select(item => item.Ip).ToHashSet();
        var labels = new HashSet<ulong>();
        int lineCount = 0;
        bool truncated = false;

        foreach (DecodedNativeInstruction instruction in instructions)
        {
            bool hasDirectBranch = instruction.FlowControl == FlowControl.ConditionalBranch ||
                instruction.FlowControl == FlowControl.UnconditionalBranch;
            if (hasDirectBranch &&
                instruction.DirectBranchTarget is ulong target &&
                instructionIps.Contains(target))
            {
                labels.Add(target);
            }
        }

        Append($"// Best-effort C-like pseudocode preview: {Limit(targetName)}.");
        Append("// Registers, flags and memory operands remain explicit; this is not original source.");
        Append("{");

        foreach (DecodedNativeInstruction instruction in instructions)
        {
            if (labels.Contains(instruction.Ip))
                Append($"L_{instruction.Ip:X}:");

            string mnemonic = instruction.Mnemonic.ToLowerInvariant();
            string[] operands = SplitOperands(instruction.Text);

            if (instruction.FlowControl == FlowControl.Return)
            {
                Append("    return; // return-value register is not inferred");
                continue;
            }

            if (instruction.FlowControl == FlowControl.Call ||
                instruction.FlowControl == FlowControl.IndirectCall)
            {
                if (instruction.FlowControl == FlowControl.Call &&
                    instruction.DirectBranchTarget is ulong callTarget)
                {
                    Append($"    call sub_{callTarget:X}();");
                }
                else if (operands.Length > 0)
                {
                    Append($"    call *{Limit(operands[0])};");
                }
                else
                {
                    Append("    call /* unresolved target */;");
                }
                continue;
            }

            if (instruction.FlowControl == FlowControl.UnconditionalBranch)
            {
                string destination = instruction.DirectBranchTarget is ulong direct
                    ? FormatLabelOrAddress(direct, instructionIps)
                    : "/* unresolved target */";
                Append($"    goto {destination};");
                continue;
            }

            if (instruction.FlowControl == FlowControl.ConditionalBranch)
            {
                string condition = BranchCondition(mnemonic);
                string destination = instruction.DirectBranchTarget is ulong direct
                    ? FormatLabelOrAddress(direct, instructionIps)
                    : "/* unresolved target */";
                Append($"    if ({condition}) goto {destination};");
                continue;
            }

            if (instruction.FlowControl == FlowControl.IndirectBranch)
            {
                Append(operands.Length > 0
                    ? $"    goto *{Limit(operands[0])};"
                    : "    goto * /* unresolved target */;");
                continue;
            }

            if (instruction.FlowControl == FlowControl.Exception)
            {
                Append($"    trap(); // {Limit(instruction.Text)}");
                continue;
            }

            if (TryTranslateInstruction(mnemonic, operands, out string translated))
            {
                Append("    " + translated);
                continue;
            }

            if (mnemonic != "nop")
                Append($"    /* {Limit(instruction.Text)} */");
        }

        if (truncated)
            output.AppendLine("    // pseudocode preview truncated by output limits");
        output.AppendLine("}");
        return output.ToString();

        void Append(string line)
        {
            if (output.Length >= MaximumOutputCharacters - 96 ||
                lineCount >= MaximumOutputLines - 2)
            {
                truncated = true;
                return;
            }

            int available = MaximumOutputCharacters - 96 - output.Length;
            output.AppendLine(line.Length <= available ? line : line[..Math.Max(0, available)]);
            lineCount++;
        }
    }

    private static bool TryTranslateInstruction(
        string mnemonic,
        IReadOnlyList<string> operands,
        out string translated)
    {
        translated = string.Empty;

        if (mnemonic is "mov" or "movabs" or "movzx" or "movsx" or "movsxd")
        {
            if (operands.Count < 2)
                return false;

            string value = Limit(operands[1]);
            if (mnemonic == "movzx")
                value = $"zero_extend({value})";
            else if (mnemonic is "movsx" or "movsxd")
                value = $"sign_extend({value})";

            translated = $"{Limit(operands[0])} = {value};";
            return true;
        }

        if (mnemonic == "lea")
        {
            if (operands.Count < 2)
                return false;
            translated = $"{Limit(operands[0])} = address_of({Limit(operands[1])});";
            return true;
        }

        if (mnemonic is "add" or "sub" or "and" or "or" or "xor" or
            "shl" or "sal" or "shr" or "sar")
        {
            if (operands.Count < 2)
                return false;
            string operation = mnemonic switch
            {
                "add" => "+=", "sub" => "-=", "and" => "&=", "or" => "|=",
                "xor" => "^=", "shl" or "sal" => "<<=", "shr" or "sar" => ">>=",
                _ => "?"
            };
            translated = $"{Limit(operands[0])} {operation} {Limit(operands[1])};";
            return true;
        }

        if (mnemonic == "imul")
        {
            if (operands.Count >= 3)
                translated = $"{Limit(operands[0])} = {Limit(operands[1])} * {Limit(operands[2])};";
            else if (operands.Count == 2)
                translated = $"{Limit(operands[0])} *= {Limit(operands[1])};";
            else
                return false;
            return true;
        }

        if (mnemonic is "inc" or "dec")
        {
            if (operands.Count == 0)
                return false;
            translated = $"{Limit(operands[0])} {(mnemonic == "inc" ? "+= 1" : "-= 1")};";
            return true;
        }

        if (mnemonic is "neg" or "not")
        {
            if (operands.Count == 0)
                return false;
            translated = $"{Limit(operands[0])} = {(mnemonic == "neg" ? "-" : "~")}{Limit(operands[0])};";
            return true;
        }

        if (mnemonic is "rol" or "ror")
        {
            if (operands.Count < 2)
                return false;
            string operation = mnemonic == "rol" ? "rotate_left" : "rotate_right";
            translated = $"{operation}({Limit(operands[0])}, {Limit(operands[1])});";
            return true;
        }

        if (mnemonic is "btc" or "btr" or "bts")
        {
            if (operands.Count < 2)
                return false;
            string operation = mnemonic switch
            {
                "btc" => "bit_test_complement",
                "btr" => "bit_test_reset",
                _ => "bit_test_set"
            };
            translated = $"{operation}({Limit(operands[0])}, {Limit(operands[1])});";
            return true;
        }

        if (mnemonic is "cmp" or "test")
        {
            if (operands.Count < 2)
                return false;
            translated = $"/* flags = {mnemonic}({Limit(operands[0])}, {Limit(operands[1])}) */";
            return true;
        }

        if (mnemonic == "push")
        {
            if (operands.Count == 0)
                return false;
            translated = $"stack_push({Limit(operands[0])});";
            return true;
        }

        if (mnemonic == "pop")
        {
            if (operands.Count == 0)
                return false;
            translated = $"{Limit(operands[0])} = stack_pop();";
            return true;
        }

        if (mnemonic == "leave")
        {
            translated = "restore_frame_and_stack();";
            return true;
        }

        if (mnemonic is "mul" or "div" or "idiv")
        {
            if (operands.Count == 0)
                return false;
            translated = $"accumulator_{mnemonic}({Limit(operands[0])});";
            return true;
        }

        if (mnemonic == "xchg")
        {
            if (operands.Count < 2)
                return false;
            translated = $"swap({Limit(operands[0])}, {Limit(operands[1])});";
            return true;
        }

        return false;
    }

    private static string[] SplitOperands(string instructionText)
    {
        int separator = instructionText.IndexOf(' ');
        if (separator < 0 || separator + 1 >= instructionText.Length)
            return Array.Empty<string>();

        string text = instructionText[(separator + 1)..].Trim();
        if (text.Length == 0)
            return Array.Empty<string>();

        var result = new List<string>();
        int squareDepth = 0;
        int roundDepth = 0;
        int start = 0;

        for (int index = 0; index < text.Length; index++)
        {
            switch (text[index])
            {
                case '[': squareDepth++; break;
                case ']': squareDepth = Math.Max(0, squareDepth - 1); break;
                case '(': roundDepth++; break;
                case ')': roundDepth = Math.Max(0, roundDepth - 1); break;
                case ',' when squareDepth == 0 && roundDepth == 0:
                    result.Add(text[start..index].Trim());
                    start = index + 1;
                    break;
            }
        }

        result.Add(text[start..].Trim());
        return result.ToArray();
    }

    private static string BranchCondition(string mnemonic) => mnemonic switch
    {
        "je" or "jz" => "ZF == 1",
        "jne" or "jnz" => "ZF == 0",
        "jc" or "jb" or "jnae" => "CF == 1",
        "jnc" or "jae" or "jnb" => "CF == 0",
        "jbe" or "jna" => "(CF == 1 || ZF == 1)",
        "ja" or "jnbe" => "(CF == 0 && ZF == 0)",
        "js" => "SF == 1",
        "jns" => "SF == 0",
        "jo" => "OF == 1",
        "jno" => "OF == 0",
        "jp" or "jpe" => "PF == 1",
        "jnp" or "jpo" => "PF == 0",
        "jl" or "jnge" => "SF != OF",
        "jge" or "jnl" => "SF == OF",
        "jle" or "jng" => "(ZF == 1 || SF != OF)",
        "jg" or "jnle" => "(ZF == 0 && SF == OF)",
        "loop" => "counter != 0 after decrement",
        "loope" or "loopz" => "(counter != 0 && ZF == 1)",
        "loopne" or "loopnz" => "(counter != 0 && ZF == 0)",
        "jcxz" or "jecxz" or "jrcxz" => "count_register == 0",
        _ => "branch_condition_flags"
    };

    private static string FormatLabelOrAddress(ulong target, HashSet<ulong> instructionIps) =>
        instructionIps.Contains(target) ? $"L_{target:X}" : $"VA_0x{target:X}";

    private static string Limit(string value) =>
        value.Length <= MaximumOperandCharacters
            ? value
            : value[..(MaximumOperandCharacters - 1)] + "…";
}
