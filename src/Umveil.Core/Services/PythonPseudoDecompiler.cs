using System.Text;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Generates a bounded, best-effort Python-like pseudocode preview from CPython 3.11 wordcode.
/// It does not claim to restore original source or verify CPython execution semantics.
/// </summary>
public static class PythonPseudoDecompiler
{
    private const int MaximumOutputCharacters = 12 * 1024;
    private const int MaximumOutputLines = 384;
    private const int MaximumStackItems = 256;
    private const int MaximumExpressionCharacters = 4096;

    public static string? Build(IReadOnlyList<PythonInstructionInfo> instructions)
    {
        ArgumentNullException.ThrowIfNull(instructions);
        if (instructions.Count == 0)
            return null;

        var output = new StringBuilder();
        var stack = new List<string>();
        var leaders = new HashSet<int> { instructions[0].Offset };
        var targets = new HashSet<int>();
        var offsets = instructions.Select(item => item.Offset).ToHashSet();
        bool truncated = false;
        bool expressionTruncated = false;
        int lineCount = 0;

        foreach (PythonInstructionInfo item in instructions)
        {
            if (item.JumpTarget is int target && offsets.Contains(target))
            {
                targets.Add(target);
                leaders.Add(target);
            }

            if (IsControlTransfer(item.Opcode))
            {
                int fallThrough = item.Offset + 2;
                if (offsets.Contains(fallThrough))
                    leaders.Add(fallThrough);
            }
        }

        Append("# Best-effort Python-like pseudocode; not original source or a verified decompilation.");
        Append("");

        foreach (PythonInstructionInfo item in instructions)
        {
            if (leaders.Contains(item.Offset))
            {
                if (item.Offset != instructions[0].Offset || targets.Contains(item.Offset))
                    Append($"L{item.Offset}:");
                if (item.Offset != instructions[0].Offset)
                {
                    stack.Clear();
                    Append("    # stack state at this control-flow boundary is not reconstructed");
                }
            }

            string op = item.Opcode;
            string operand = item.Operand;

            if (op is "CACHE" or "RESUME" or "NOP" or "EXTENDED_ARG" or "PRECALL" or
                "KW_NAMES" or "COPY_FREE_VARS" or "MAKE_CELL" or "PUSH_EXC_INFO")
                continue;
            if (op == "PUSH_NULL")
            {
                Push(NullSentinel);
                continue;
            }
            if (op == "LOAD_CONST")
            {
                Push(operand);
                continue;
            }
            if (op is "LOAD_FAST" or "LOAD_NAME" or "LOAD_GLOBAL" or "LOAD_DEREF" or
                "LOAD_CLASSDEREF" or "LOAD_CLOSURE")
            {
                if (op == "LOAD_GLOBAL" && operand.StartsWith("NULL + ", StringComparison.Ordinal))
                {
                    Push(NullSentinel);
                    Push(CleanName(operand[7..]));
                }
                else
                {
                    Push(CleanName(operand));
                }
                continue;
            }
            if (op is "LOAD_METHOD" or "LOAD_ATTR")
            {
                string receiver = Pop();
                Push($"{receiver}.{CleanName(operand)}");
                continue;
            }
            if (op is "STORE_FAST" or "STORE_NAME" or "STORE_GLOBAL" or "STORE_DEREF")
            {
                Append($"    {CleanName(operand)} = {Pop()}");
                continue;
            }
            if (op == "STORE_ATTR")
            {
                string receiver = Pop();
                string value = Pop();
                Append($"    {receiver}.{CleanName(operand)} = {value}");
                continue;
            }
            if (op == "DELETE_FAST" || op == "DELETE_NAME" || op == "DELETE_GLOBAL" || op == "DELETE_DEREF")
            {
                Append($"    del {CleanName(operand)}");
                continue;
            }
            if (op == "BINARY_OP")
            {
                string right = Pop();
                string left = Pop();
                string operation = string.IsNullOrWhiteSpace(operand) ? "?" : operand;
                Push($"({left} {operation} {right})");
                continue;
            }
            if (op is "BINARY_SUBSCR")
            {
                string index = Pop();
                string value = Pop();
                Push($"{value}[{index}]");
                continue;
            }
            if (op == "STORE_SUBSCR")
            {
                string index = Pop();
                string container = Pop();
                string value = Pop();
                Append($"    {container}[{index}] = {value}");
                continue;
            }
            if (op == "UNARY_NEGATIVE" || op == "UNARY_POSITIVE" ||
                op == "UNARY_NOT" || op == "UNARY_INVERT")
            {
                string operation = op switch
                {
                    "UNARY_NEGATIVE" => "-", "UNARY_POSITIVE" => "+",
                    "UNARY_NOT" => "not ", _ => "~"
                };
                Push($"({operation}{Pop()})");
                continue;
            }
            if (op == "COMPARE_OP" || op == "IS_OP" || op == "CONTAINS_OP")
            {
                string right = Pop();
                string left = Pop();
                string operation = op switch
                {
                    "IS_OP" => operand == "is not" ? "is not" : "is",
                    "CONTAINS_OP" => operand == "not in" ? "not in" : "in",
                    _ => operand
                };
                Push($"({left} {operation} {right})");
                continue;
            }
            if (op is "BUILD_LIST" or "BUILD_TUPLE" or "BUILD_SET")
            {
                int count = Math.Clamp(item.Argument ?? 0, 0, MaximumStackItems);
                string[] values = PopMany(count);
                (string open, string close) = op switch
                {
                    "BUILD_LIST" => ("[", "]"),
                    "BUILD_TUPLE" => ("(", ")"),
                    _ => ("{", "}")
                };
                string contents = string.Join(", ", values);
                if (op == "BUILD_TUPLE" && values.Length == 1)
                    contents += ",";
                Push(open + contents + close);
                continue;
            }
            if (op == "BUILD_MAP")
            {
                int pairs = Math.Clamp(item.Argument ?? 0, 0, MaximumStackItems / 2);
                var entries = new string[pairs];
                for (int index = pairs - 1; index >= 0; index--)
                {
                    string value = Pop();
                    string key = Pop();
                    entries[index] = $"{key}: {value}";
                }
                Push("{" + string.Join(", ", entries) + "}");
                continue;
            }
            if (op == "BUILD_STRING")
            {
                int count = Math.Clamp(item.Argument ?? 0, 0, MaximumStackItems);
                string[] values = PopMany(count);
                Push("$\"" + string.Concat(values.Select(value => "{" + value + "}")) + "\"");
                continue;
            }
            if (op == "FORMAT_VALUE")
            {
                Push($"str({Pop()})");
                continue;
            }
            if (op == "BUILD_SLICE")
            {
                int count = Math.Clamp(item.Argument ?? 2, 2, 3);
                string[] values = PopMany(count);
                Push($"{values[0]}:{values[1]}{(count == 3 ? ":" + values[2] : string.Empty)}");
                continue;
            }
            if (op == "GET_ITER")
            {
                Push($"iter({Pop()})");
                continue;
            }
            if (op == "POP_TOP")
            {
                string value = Pop();
                if (!string.IsNullOrWhiteSpace(value) && value != NullSentinel)
                    Append($"    {value}");
                continue;
            }
            if (op == "COPY")
            {
                if (stack.Count == 0)
                {
                    Push(UnknownValue);
                    continue;
                }
                int depth = Math.Clamp(item.Argument ?? 1, 1, stack.Count);
                Push(stack[^depth]);
                continue;
            }
            if (op == "SWAP")
            {
                if (stack.Count == 0)
                    continue;
                int depth = Math.Clamp(item.Argument ?? 1, 1, stack.Count);
                if (depth > 1)
                    (stack[^1], stack[^depth]) = (stack[^depth], stack[^1]);
                continue;
            }
            if (op == "CALL")
            {
                int count = Math.Clamp(item.Argument ?? 0, 0, MaximumStackItems);
                string[] arguments = PopMany(count);
                string callable = Pop();
                if (stack.Count > 0 && stack[^1] == NullSentinel)
                    _ = Pop();
                else if (stack.Count > 0 && stack[^1] == UnknownValue)
                    _ = Pop();
                Push($"{callable}({string.Join(", ", arguments)})");
                continue;
            }
            if (op == "CALL_FUNCTION_EX")
            {
                string arguments = Pop();
                string callable = Pop();
                if (stack.Count > 0 && stack[^1] == NullSentinel)
                    _ = Pop();
                Push($"{callable}(*{arguments})");
                continue;
            }
            if (op == "IMPORT_NAME")
            {
                _ = Pop();
                _ = Pop();
                Push($"import_module({CleanName(operand)})");
                continue;
            }
            if (op == "IMPORT_FROM")
            {
                Push($"{Pop()}.{CleanName(operand)}");
                continue;
            }
            if (op == "RETURN_VALUE")
            {
                Append($"    return {Pop()}");
                continue;
            }
            if (op == "RETURN_GENERATOR")
            {
                Append("    # generator function");
                continue;
            }
            if (op == "YIELD_VALUE")
            {
                Append($"    yield {Pop()}");
                Push(UnknownValue);
                continue;
            }
            if (op is "RAISE_VARARGS" or "RERAISE")
            {
                int count = op == "RERAISE" ? 0 : Math.Clamp(item.Argument ?? 0, 0, 2);
                string[] errors = PopMany(count);
                Append(count == 0 ? "    raise" : $"    raise {string.Join(", ", errors)}");
                continue;
            }
            if (IsConditionalJump(op))
            {
                string condition = Pop();
                bool jumpWhenTrue = op is "POP_JUMP_FORWARD_IF_TRUE" or "POP_JUMP_BACKWARD_IF_TRUE";
                bool jumpWhenFalse = op is "POP_JUMP_FORWARD_IF_FALSE" or "POP_JUMP_BACKWARD_IF_FALSE";
                string expression = jumpWhenTrue ? condition : jumpWhenFalse ? $"not ({condition})" :
                    op.Contains("NOT_NONE", StringComparison.Ordinal) ? $"{condition} is not None" :
                    op.Contains("NONE", StringComparison.Ordinal) ? $"{condition} is None" :
                    op == "JUMP_IF_TRUE_OR_POP" ? condition : $"not ({condition})";
                Append($"    if {expression}: goto L{item.JumpTarget?.ToString() ?? "?"}");
                continue;
            }
            if (op is "JUMP_FORWARD" or "JUMP_BACKWARD" or "JUMP_BACKWARD_NO_INTERRUPT")
            {
                Append($"    goto L{item.JumpTarget?.ToString() ?? "?"}");
                continue;
            }
            if (op == "FOR_ITER")
            {
                Append($"    # iterator next; exhausted -> L{item.JumpTarget?.ToString() ?? "?"}");
                stack.Clear();
                continue;
            }
            if (op == "GET_LEN")
            {
                Push($"len({Peek()})");
                continue;
            }
            if (op == "LOAD_ASSERTION_ERROR")
            {
                Push("AssertionError");
                continue;
            }
            if (op is "BEFORE_WITH" or "BEFORE_ASYNC_WITH" or "END_ASYNC_FOR" or
                "WITH_EXCEPT_START" or "PUSH_EXC_INFO" or "POP_EXCEPT" or
                "LIST_APPEND" or "SET_ADD" or "MAP_ADD" or "LIST_EXTEND" or
                "SET_UPDATE" or "DICT_MERGE" or "DICT_UPDATE" or "MAKE_FUNCTION" or
                "UNPACK_SEQUENCE" or "UNPACK_EX" or "MATCH_MAPPING" or "MATCH_SEQUENCE" or
                "MATCH_KEYS" or "MATCH_CLASS" or "BUILD_CONST_KEY_MAP" or "BUILD_CLASS")
            {
                Append($"    # {op} {operand}".TrimEnd());
                stack.Clear();
                continue;
            }

            Append($"    # unsupported or unmodelled: {op} {operand}".TrimEnd());
            stack.Clear();
        }

        if (expressionTruncated)
            Append("    # one or more inferred expressions were shortened by the expression-size limit");
        if (truncated)
            output.AppendLine("    # pseudocode truncated by the per-code-object output limit");
        return output.ToString();

        void Push(string value)
        {
            if (value.Length > MaximumExpressionCharacters)
            {
                value = value[..(MaximumExpressionCharacters - 1)] + "…";
                expressionTruncated = true;
            }

            if (stack.Count < MaximumStackItems)
                stack.Add(value);
            else
                stack[^1] = UnknownValue;
        }

        string Pop()
        {
            if (stack.Count == 0)
                return UnknownValue;
            string value = stack[^1];
            stack.RemoveAt(stack.Count - 1);
            return value;
        }

        string Peek() => stack.Count == 0 ? UnknownValue : stack[^1];

        string[] PopMany(int count)
        {
            var values = new string[count];
            for (int index = count - 1; index >= 0; index--)
                values[index] = Pop();
            return values;
        }

        void Append(string line)
        {
            if (output.Length >= MaximumOutputCharacters - 96 || lineCount >= MaximumOutputLines - 1)
            {
                truncated = true;
                return;
            }
            int remaining = MaximumOutputCharacters - 96 - output.Length;
            output.AppendLine(line.Length <= remaining ? line : line[..Math.Max(0, remaining)]);
            lineCount++;
        }
    }

    private const string NullSentinel = "<NULL>";
    private const string UnknownValue = "<unknown>";

    private static string CleanName(string value)
    {
        string name = value.Trim();
        if (name.Length >= 2 && name[0] == '\'' && name[^1] == '\'')
            return name[1..^1].Replace("\\'", "'", StringComparison.Ordinal)
                .Replace("\\\\", "\\", StringComparison.Ordinal);
        return name;
    }

    private static bool IsConditionalJump(string opcode) =>
        opcode is "JUMP_IF_FALSE_OR_POP" or "JUMP_IF_TRUE_OR_POP" or
            "POP_JUMP_FORWARD_IF_FALSE" or "POP_JUMP_FORWARD_IF_TRUE" or
            "POP_JUMP_FORWARD_IF_NOT_NONE" or "POP_JUMP_FORWARD_IF_NONE" or
            "POP_JUMP_BACKWARD_IF_NOT_NONE" or "POP_JUMP_BACKWARD_IF_NONE" or
            "POP_JUMP_BACKWARD_IF_FALSE" or "POP_JUMP_BACKWARD_IF_TRUE";

    private static bool IsControlTransfer(string opcode) =>
        IsConditionalJump(opcode) ||
        opcode is "FOR_ITER" or "JUMP_FORWARD" or "JUMP_BACKWARD" or
            "JUMP_BACKWARD_NO_INTERRUPT" or "RETURN_VALUE" or "RAISE_VARARGS" or "RERAISE";
}
