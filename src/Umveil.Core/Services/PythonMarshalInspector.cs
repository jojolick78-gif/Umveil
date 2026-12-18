using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Text;

namespace Umveil.Core.Services;

using Umveil.Core.Models;

/// <summary>
/// Bounded, read-only marshal parser for CPython 3.11-3.13 code objects.
/// No Python runtime, pickle loader or code execution is involved.
/// </summary>
public static class PythonMarshalInspector
{
    private const int MaximumPayloadBytes = 32 * 1024 * 1024;
    private const int MaximumObjects = 100_000;
    private const int MaximumContainerEntries = 65_536;
    private const int MaximumReferences = 100_000;
    private const int MaximumDepth = 64;
    private const int MaximumBlobBytes = 8 * 1024 * 1024;
    private const int MaximumCodeObjects = 256;
    private const int MaximumInstructions = 8192;
    private const int MaximumInstructionsPerCodeObject = 4096;
    private const int MaximumExceptionHandlersPerCodeObject = 2048;
    private const int MaximumExceptionHandlers = 8192;
    private const int MaximumPseudoCodeCharacters = 64 * 1024;

    // Base opcode maps generated from the CPython 3.12 and 3.13 release sources.
    // Specialized, instrumented and compiler-only pseudo-opcodes are intentionally excluded.
    private static readonly IReadOnlyDictionary<byte, string> Cpython312OpcodeNames =
        new Dictionary<byte, string>
    {
        [0] = "CACHE",
        [1] = "POP_TOP",
        [2] = "PUSH_NULL",
        [3] = "INTERPRETER_EXIT",
        [4] = "END_FOR",
        [5] = "END_SEND",
        [9] = "NOP",
        [11] = "UNARY_NEGATIVE",
        [12] = "UNARY_NOT",
        [15] = "UNARY_INVERT",
        [17] = "RESERVED",
        [25] = "BINARY_SUBSCR",
        [26] = "BINARY_SLICE",
        [27] = "STORE_SLICE",
        [30] = "GET_LEN",
        [31] = "MATCH_MAPPING",
        [32] = "MATCH_SEQUENCE",
        [33] = "MATCH_KEYS",
        [35] = "PUSH_EXC_INFO",
        [36] = "CHECK_EXC_MATCH",
        [37] = "CHECK_EG_MATCH",
        [49] = "WITH_EXCEPT_START",
        [50] = "GET_AITER",
        [51] = "GET_ANEXT",
        [52] = "BEFORE_ASYNC_WITH",
        [53] = "BEFORE_WITH",
        [54] = "END_ASYNC_FOR",
        [55] = "CLEANUP_THROW",
        [60] = "STORE_SUBSCR",
        [61] = "DELETE_SUBSCR",
        [68] = "GET_ITER",
        [69] = "GET_YIELD_FROM_ITER",
        [71] = "LOAD_BUILD_CLASS",
        [74] = "LOAD_ASSERTION_ERROR",
        [75] = "RETURN_GENERATOR",
        [83] = "RETURN_VALUE",
        [85] = "SETUP_ANNOTATIONS",
        [87] = "LOAD_LOCALS",
        [89] = "POP_EXCEPT",
        [90] = "STORE_NAME",
        [91] = "DELETE_NAME",
        [92] = "UNPACK_SEQUENCE",
        [93] = "FOR_ITER",
        [94] = "UNPACK_EX",
        [95] = "STORE_ATTR",
        [96] = "DELETE_ATTR",
        [97] = "STORE_GLOBAL",
        [98] = "DELETE_GLOBAL",
        [99] = "SWAP",
        [100] = "LOAD_CONST",
        [101] = "LOAD_NAME",
        [102] = "BUILD_TUPLE",
        [103] = "BUILD_LIST",
        [104] = "BUILD_SET",
        [105] = "BUILD_MAP",
        [106] = "LOAD_ATTR",
        [107] = "COMPARE_OP",
        [108] = "IMPORT_NAME",
        [109] = "IMPORT_FROM",
        [110] = "JUMP_FORWARD",
        [114] = "POP_JUMP_IF_FALSE",
        [115] = "POP_JUMP_IF_TRUE",
        [116] = "LOAD_GLOBAL",
        [117] = "IS_OP",
        [118] = "CONTAINS_OP",
        [119] = "RERAISE",
        [120] = "COPY",
        [121] = "RETURN_CONST",
        [122] = "BINARY_OP",
        [123] = "SEND",
        [124] = "LOAD_FAST",
        [125] = "STORE_FAST",
        [126] = "DELETE_FAST",
        [127] = "LOAD_FAST_CHECK",
        [128] = "POP_JUMP_IF_NOT_NONE",
        [129] = "POP_JUMP_IF_NONE",
        [130] = "RAISE_VARARGS",
        [131] = "GET_AWAITABLE",
        [132] = "MAKE_FUNCTION",
        [133] = "BUILD_SLICE",
        [134] = "JUMP_BACKWARD_NO_INTERRUPT",
        [135] = "MAKE_CELL",
        [136] = "LOAD_CLOSURE",
        [137] = "LOAD_DEREF",
        [138] = "STORE_DEREF",
        [139] = "DELETE_DEREF",
        [140] = "JUMP_BACKWARD",
        [141] = "LOAD_SUPER_ATTR",
        [142] = "CALL_FUNCTION_EX",
        [143] = "LOAD_FAST_AND_CLEAR",
        [144] = "EXTENDED_ARG",
        [145] = "LIST_APPEND",
        [146] = "SET_ADD",
        [147] = "MAP_ADD",
        [149] = "COPY_FREE_VARS",
        [150] = "YIELD_VALUE",
        [151] = "RESUME",
        [152] = "MATCH_CLASS",
        [155] = "FORMAT_VALUE",
        [156] = "BUILD_CONST_KEY_MAP",
        [157] = "BUILD_STRING",
        [162] = "LIST_EXTEND",
        [163] = "SET_UPDATE",
        [164] = "DICT_MERGE",
        [165] = "DICT_UPDATE",
        [171] = "CALL",
        [172] = "KW_NAMES",
        [173] = "CALL_INTRINSIC_1",
        [174] = "CALL_INTRINSIC_2",
        [175] = "LOAD_FROM_DICT_OR_GLOBALS",
        [176] = "LOAD_FROM_DICT_OR_DEREF"
    };

    private static readonly IReadOnlyDictionary<byte, string> Cpython313OpcodeNames =
        new Dictionary<byte, string>
    {
        [0] = "CACHE",
        [1] = "BEFORE_ASYNC_WITH",
        [2] = "BEFORE_WITH",
        [4] = "BINARY_SLICE",
        [5] = "BINARY_SUBSCR",
        [6] = "CHECK_EG_MATCH",
        [7] = "CHECK_EXC_MATCH",
        [8] = "CLEANUP_THROW",
        [9] = "DELETE_SUBSCR",
        [10] = "END_ASYNC_FOR",
        [11] = "END_FOR",
        [12] = "END_SEND",
        [13] = "EXIT_INIT_CHECK",
        [14] = "FORMAT_SIMPLE",
        [15] = "FORMAT_WITH_SPEC",
        [16] = "GET_AITER",
        [17] = "RESERVED",
        [18] = "GET_ANEXT",
        [19] = "GET_ITER",
        [20] = "GET_LEN",
        [21] = "GET_YIELD_FROM_ITER",
        [22] = "INTERPRETER_EXIT",
        [23] = "LOAD_ASSERTION_ERROR",
        [24] = "LOAD_BUILD_CLASS",
        [25] = "LOAD_LOCALS",
        [26] = "MAKE_FUNCTION",
        [27] = "MATCH_KEYS",
        [28] = "MATCH_MAPPING",
        [29] = "MATCH_SEQUENCE",
        [30] = "NOP",
        [31] = "POP_EXCEPT",
        [32] = "POP_TOP",
        [33] = "PUSH_EXC_INFO",
        [34] = "PUSH_NULL",
        [35] = "RETURN_GENERATOR",
        [36] = "RETURN_VALUE",
        [37] = "SETUP_ANNOTATIONS",
        [38] = "STORE_SLICE",
        [39] = "STORE_SUBSCR",
        [40] = "TO_BOOL",
        [41] = "UNARY_INVERT",
        [42] = "UNARY_NEGATIVE",
        [43] = "UNARY_NOT",
        [44] = "WITH_EXCEPT_START",
        [45] = "BINARY_OP",
        [46] = "BUILD_CONST_KEY_MAP",
        [47] = "BUILD_LIST",
        [48] = "BUILD_MAP",
        [49] = "BUILD_SET",
        [50] = "BUILD_SLICE",
        [51] = "BUILD_STRING",
        [52] = "BUILD_TUPLE",
        [53] = "CALL",
        [54] = "CALL_FUNCTION_EX",
        [55] = "CALL_INTRINSIC_1",
        [56] = "CALL_INTRINSIC_2",
        [57] = "CALL_KW",
        [58] = "COMPARE_OP",
        [59] = "CONTAINS_OP",
        [60] = "CONVERT_VALUE",
        [61] = "COPY",
        [62] = "COPY_FREE_VARS",
        [63] = "DELETE_ATTR",
        [64] = "DELETE_DEREF",
        [65] = "DELETE_FAST",
        [66] = "DELETE_GLOBAL",
        [67] = "DELETE_NAME",
        [68] = "DICT_MERGE",
        [69] = "DICT_UPDATE",
        [70] = "ENTER_EXECUTOR",
        [71] = "EXTENDED_ARG",
        [72] = "FOR_ITER",
        [73] = "GET_AWAITABLE",
        [74] = "IMPORT_FROM",
        [75] = "IMPORT_NAME",
        [76] = "IS_OP",
        [77] = "JUMP_BACKWARD",
        [78] = "JUMP_BACKWARD_NO_INTERRUPT",
        [79] = "JUMP_FORWARD",
        [80] = "LIST_APPEND",
        [81] = "LIST_EXTEND",
        [82] = "LOAD_ATTR",
        [83] = "LOAD_CONST",
        [84] = "LOAD_DEREF",
        [85] = "LOAD_FAST",
        [86] = "LOAD_FAST_AND_CLEAR",
        [87] = "LOAD_FAST_CHECK",
        [88] = "LOAD_FAST_LOAD_FAST",
        [89] = "LOAD_FROM_DICT_OR_DEREF",
        [90] = "LOAD_FROM_DICT_OR_GLOBALS",
        [91] = "LOAD_GLOBAL",
        [92] = "LOAD_NAME",
        [93] = "LOAD_SUPER_ATTR",
        [94] = "MAKE_CELL",
        [95] = "MAP_ADD",
        [96] = "MATCH_CLASS",
        [97] = "POP_JUMP_IF_FALSE",
        [98] = "POP_JUMP_IF_NONE",
        [99] = "POP_JUMP_IF_NOT_NONE",
        [100] = "POP_JUMP_IF_TRUE",
        [101] = "RAISE_VARARGS",
        [102] = "RERAISE",
        [103] = "RETURN_CONST",
        [104] = "SEND",
        [105] = "SET_ADD",
        [106] = "SET_FUNCTION_ATTRIBUTE",
        [107] = "SET_UPDATE",
        [108] = "STORE_ATTR",
        [109] = "STORE_DEREF",
        [110] = "STORE_FAST",
        [111] = "STORE_FAST_LOAD_FAST",
        [112] = "STORE_FAST_STORE_FAST",
        [113] = "STORE_GLOBAL",
        [114] = "STORE_NAME",
        [115] = "SWAP",
        [116] = "UNPACK_EX",
        [117] = "UNPACK_SEQUENCE",
        [118] = "YIELD_VALUE",
        [149] = "RESUME"
    };

    public static PythonCodeInspection? TryInspect(Stream stream, long fileLength, ushort magicNumber)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead || !stream.CanSeek || fileLength < PythonBytecodeInspector.HeaderSize + 1 ||
            fileLength > stream.Length || fileLength - PythonBytecodeInspector.HeaderSize > MaximumPayloadBytes)
            return null;

        // The marshal representation of code objects is version-specific. CPython 3.11-3.13
        // share the locals-plus/qualname/exception-table layout; other versions stay header-only.
        if (magicNumber is not (3495 or 3531 or 3571))
            return null;

        try
        {
            stream.Position = PythonBytecodeInspector.HeaderSize;
            var reader = new MarshalReader(stream, fileLength);
            MarshalValue root = reader.ReadObject(0);
            if (root.Code is null)
                throw new InvalidDataException("The root marshal object is not a code object.");

            var codeObjects = new List<PythonCodeObjectInfo>();
            var allInstructions = new List<PythonInstructionInfo>();
            var allBasicBlocks = new List<PythonBasicBlockInfo>();
            var allCallSites = new List<PythonCallSiteInfo>();
            var allExceptionHandlers = new List<PythonExceptionHandlerInfo>();
            var visited = new HashSet<CodeData>();
            var notes = new List<string>();
            int remainingInstructions = MaximumInstructions;
            int remainingExceptionHandlers = MaximumExceptionHandlers;
            int remainingPseudoCodeCharacters = MaximumPseudoCodeCharacters;

            VisitCodeObject(root.Code, string.Empty, codeObjects, allInstructions, allBasicBlocks, allCallSites,
                allExceptionHandlers, visited, ref remainingInstructions, ref remainingExceptionHandlers,
                ref remainingPseudoCodeCharacters, notes, magicNumber);
            if (remainingPseudoCodeCharacters == 0)
                notes.Add($"Python-like pseudocode output reached the {MaximumPseudoCodeCharacters:N0}-character per-file limit.");


            if (reader.Position < fileLength)
                notes.Add($"The marshal payload has {fileLength - reader.Position:N0} trailing byte(s) after the root object.");
            if (reader.Position > fileLength)
                throw new InvalidDataException("The marshal reader crossed the declared file boundary.");

            notes.Add("Marshal code-object fields were decoded by the bounded Umveil reader; Python code was never loaded or executed.");
            if (magicNumber == 3495)
                notes.Add("Instruction names and operands use the CPython 3.11 base opcode table. Inline CACHE entries are retained as raw code units; 3.11 basic blocks, exception edges and pseudocode use the 3.11 instruction semantics.");
            else if (magicNumber == 3531)
                notes.Add("Instruction names use the CPython 3.12 base opcode table. Operands are preserved as raw numeric arguments only; no 3.12 CFG, exception-edge or pseudocode semantics are claimed.");
            else
                notes.Add("Instruction names use the CPython 3.13 base opcode table. Operands are preserved as raw numeric arguments only; no 3.13 CFG, exception-edge or pseudocode semantics are claimed.");
            notes.Add("This output is bytecode inspection, not source reconstruction, bytecode verification or proof of runtime behavior.");

            return new PythonCodeInspection(
                root.Code.Name,
                root.Code.QualifiedName,
                root.Code.FileName,
                root.Code.FirstLine,
                codeObjects,
                allInstructions,
                allBasicBlocks,
                allCallSites,
                allExceptionHandlers,
                reader.ObjectsRead,
                notes);
        }
        catch (Exception ex) when (ex is EndOfStreamException or InvalidDataException or OverflowException or
                                   DecoderFallbackException or ArgumentOutOfRangeException or FormatException)
        {
            return null;
        }
    }

    private static void VisitCodeObject(
        CodeData code,
        string parentName,
        List<PythonCodeObjectInfo> codeObjects,
        List<PythonInstructionInfo> allInstructions,
        List<PythonBasicBlockInfo> allBasicBlocks,
        List<PythonCallSiteInfo> allCallSites,
        List<PythonExceptionHandlerInfo> allExceptionHandlers,
        HashSet<CodeData> visited,
        ref int remainingInstructions,
        ref int remainingExceptionHandlers,
        ref int remainingPseudoCodeCharacters,
        List<string> notes,
        ushort magicNumber)
    {
        bool decodeKnownOpcodes = magicNumber == 3495;
        bool decodeVersionedNames = magicNumber is 3531 or 3571;
        if (!visited.Add(code))
            return;
        if (codeObjects.Count >= MaximumCodeObjects)
        {
            if (!notes.Contains($"Nested code-object display is capped at {MaximumCodeObjects} objects."))
                notes.Add($"Nested code-object display is capped at {MaximumCodeObjects} objects.");
            return;
        }

        IReadOnlyList<PythonInstructionInfo> instructions = decodeKnownOpcodes
            ? DecodeInstructions(code, code.QualifiedName, remainingInstructions, notes)
            : decodeVersionedNames
                ? DecodeVersionedInstructionNames(code, code.QualifiedName, remainingInstructions, magicNumber, notes)
                : Array.Empty<PythonInstructionInfo>();
        remainingInstructions -= instructions.Count;
        allInstructions.AddRange(instructions);
        IReadOnlyList<PythonExceptionHandlerInfo> exceptionHandlers = decodeKnownOpcodes
            ? ParseExceptionTable(code.QualifiedName, code.ExceptionTable, code.CodeBytes.Length,
                instructions, remainingExceptionHandlers, notes)
            : Array.Empty<PythonExceptionHandlerInfo>();
        remainingExceptionHandlers -= exceptionHandlers.Count;
        IReadOnlyList<PythonBasicBlockInfo> basicBlocks = decodeKnownOpcodes
            ? BuildBasicBlocks(code.QualifiedName, instructions, code.CodeBytes.Length, exceptionHandlers, notes)
            : Array.Empty<PythonBasicBlockInfo>();
        IReadOnlyList<PythonCallSiteInfo> callSites = decodeKnownOpcodes
            ? BuildCallSites(code.QualifiedName, instructions)
            : Array.Empty<PythonCallSiteInfo>();
        allBasicBlocks.AddRange(basicBlocks);
        allCallSites.AddRange(callSites);
        allExceptionHandlers.AddRange(exceptionHandlers);

        string? pseudoCode = null;
        if (decodeKnownOpcodes && instructions.Count > 0 && remainingPseudoCodeCharacters > 0)
        {
            string? generated = PythonPseudoDecompiler.Build(instructions);
            if (generated is not null)
            {
                int used = Math.Min(generated.Length, remainingPseudoCodeCharacters);
                pseudoCode = generated[..used];
                remainingPseudoCodeCharacters -= used;
                if (used < generated.Length)
                    notes.Add($"Code object {code.QualifiedName}: pseudocode was truncated by the per-file character limit.");
            }
        }

        codeObjects.Add(new PythonCodeObjectInfo(
            parentName,
            code.Name,
            code.QualifiedName,
            code.FileName,
            code.FirstLine,
            code.ArgCount,
            code.PosOnlyArgCount,
            code.KwOnlyArgCount,
            code.StackSize,
            code.Flags,
            code.CodeBytes.Length,
            code.Constants.Items?.Count ?? 0,
            code.Names.Items?.Count ?? 0,
            code.LocalsPlusNames.Items?.Count ?? 0,
            basicBlocks,
            instructions,
            pseudoCode));

        List<MarshalValue>? constants = code.Constants.Items;
        if (constants is null)
            return;

        foreach (MarshalValue value in constants)
        {
            if (value.Code is { } nested)
                VisitCodeObject(nested, code.QualifiedName, codeObjects, allInstructions,
                    allBasicBlocks, allCallSites, allExceptionHandlers, visited, ref remainingInstructions,
                    ref remainingExceptionHandlers, ref remainingPseudoCodeCharacters, notes, magicNumber);
        }
    }

    private static IReadOnlyList<PythonInstructionInfo> DecodeVersionedInstructionNames(
        CodeData code,
        string parentName,
        int remainingBudget,
        ushort magicNumber,
        List<string> notes)
    {
        byte[] bytes = code.CodeBytes;
        if ((bytes.Length & 1) != 0)
            throw new InvalidDataException($"Odd-sized CPython {VersionLabel(magicNumber)} bytecode array in {code.QualifiedName}.");

        int maximum = Math.Min(MaximumInstructionsPerCodeObject, Math.Max(0, remainingBudget));
        if (maximum == 0)
        {
            if (bytes.Length > 0)
                notes.Add($"Instruction display for {code.QualifiedName} was omitted because the global instruction budget was reached.");
            return Array.Empty<PythonInstructionInfo>();
        }

        IReadOnlyDictionary<byte, string> names =
            magicNumber == 3531 ? Cpython312OpcodeNames : Cpython313OpcodeNames;
        byte haveArgument = magicNumber == 3531 ? (byte)90 : (byte)44;
        byte extendedArgOpcode = magicNumber == 3531 ? (byte)144 : (byte)71;
        var result = new List<PythonInstructionInfo>(Math.Min(bytes.Length / 2, maximum));
        uint extended = 0;
        bool hasPendingExtendedArgument = false;
        int unknownOpcodes = 0;

        for (int offset = 0; offset < bytes.Length; offset += 2)
        {
            byte opcode = bytes[offset];
            byte rawArgument = bytes[offset + 1];
            uint argument = (extended << 8) | rawArgument;
            bool hasArgument = opcode >= haveArgument;
            string opcodeName = names.TryGetValue(opcode, out string? resolvedName)
                ? resolvedName
                : $"UNKNOWN_{opcode:D3}";

            if (opcodeName.StartsWith("UNKNOWN_", StringComparison.Ordinal))
                unknownOpcodes++;

            if (opcode == extendedArgOpcode)
            {
                if (extended > 0x00FF_FFFF)
                    throw new InvalidDataException($"CPython {VersionLabel(magicNumber)} EXTENDED_ARG chain exceeds 32 bits.");
                result.Add(new PythonInstructionInfo(parentName, offset, opcodeName,
                    rawArgument, $"raw-arg={rawArgument}"));
                extended = argument;
                hasPendingExtendedArgument = true;
                continue;
            }

            string operand = hasArgument
                ? $"raw-arg={argument.ToString(CultureInfo.InvariantCulture)}"
                : string.Empty;
            if (opcode == 0 && rawArgument != 0)
                operand = $"cache-data=0x{rawArgument:X2}";

            result.Add(new PythonInstructionInfo(parentName, offset, opcodeName,
                hasArgument ? (int)Math.Min(argument, int.MaxValue) : null, operand));
            extended = 0;
            hasPendingExtendedArgument = false;

            if (result.Count >= maximum && offset + 2 < bytes.Length)
            {
                notes.Add($"Instruction display for {code.QualifiedName} was capped at {maximum} entries.");
                break;
            }
        }

        if (hasPendingExtendedArgument)
            throw new InvalidDataException($"CPython {VersionLabel(magicNumber)} bytecode in {code.QualifiedName} ends with an incomplete EXTENDED_ARG prefix.");

        if (unknownOpcodes > 0)
            notes.Add($"Code object {code.QualifiedName}: retained {unknownOpcodes} unmapped CPython {VersionLabel(magicNumber)} opcode(s) as UNKNOWN entries with raw arguments.");
        return result;
    }

    private static string VersionLabel(ushort magicNumber) => magicNumber switch
    {
        3531 => "3.12",
        3571 => "3.13",
        _ => "unknown"
    };

    private static IReadOnlyList<PythonInstructionInfo> DecodeInstructions(
        CodeData code, string parentName, int remainingBudget, List<string> notes)
    {
        byte[] bytes = code.CodeBytes;
        if ((bytes.Length & 1) != 0)
            throw new InvalidDataException($"Odd-sized CPython 3.11 bytecode array in {code.QualifiedName}.");

        int maximum = Math.Min(MaximumInstructionsPerCodeObject, Math.Max(0, remainingBudget));
        if (maximum == 0)
        {
            if (bytes.Length > 0)
                notes.Add($"Instruction display for {code.QualifiedName} was omitted because the global instruction budget was reached.");
            return Array.Empty<PythonInstructionInfo>();
        }
        var result = new List<PythonInstructionInfo>(Math.Min(bytes.Length / 2, maximum));
        uint extended = 0;

        for (int offset = 0; offset < bytes.Length; offset += 2)
        {
            byte opcode = bytes[offset];
            byte rawArgument = bytes[offset + 1];
            string opcodeName = OpcodeName(opcode);
            uint argument = (extended << 8) | rawArgument;
            bool hasArgument = opcode >= 90;

            if (opcode == 144) // EXTENDED_ARG
            {
                if (extended > 0x00FF_FFFF)
                    throw new InvalidDataException("CPython EXTENDED_ARG chain exceeds 32 bits.");
                result.Add(new PythonInstructionInfo(parentName, offset, opcodeName, rawArgument, string.Empty));
                extended = argument;
                continue;
            }

            string operand = hasArgument ? ResolveOperand(code, opcode, argument, offset, bytes.Length) : string.Empty;
            if (opcode == 0 && rawArgument != 0)
                operand = $"cache-data=0x{rawArgument:X2}";

            int? jumpTarget = ComputeJumpTarget(opcode, argument, offset);
            result.Add(new PythonInstructionInfo(parentName, offset, opcodeName,
                hasArgument ? (int)Math.Min(argument, int.MaxValue) : null, operand, jumpTarget));
            extended = 0;

            if (result.Count >= maximum && offset + 2 < bytes.Length)
            {
                notes.Add($"Instruction display for {code.QualifiedName} was capped at {maximum} entries.");
                break;
            }
        }

        return result;
    }

    private static string ResolveOperand(CodeData code, byte opcode, uint argument, int offset, int codeLength)
    {
        if (opcode == 100) // LOAD_CONST
            return ResolveTupleItem(code.Constants, argument);
        if (opcode is 90 or 91 or 95 or 96 or 97 or 98 or 101 or 106 or 108 or 109 or 160)
            return ResolveTupleItem(code.Names, argument);
        if (opcode == 172) // KW_NAMES
            return ResolveTupleItem(code.Constants, argument);
        if (opcode == 116) // LOAD_GLOBAL: low bit requests a NULL push
            return $"{((argument & 1) != 0 ? "NULL + " : string.Empty)}{ResolveTupleItem(code.Names, argument >> 1)}";
        if (opcode is 124 or 125 or 126 or 135 or 136 or 137 or 138 or 139 or 148)
            return ResolveTupleItem(code.LocalsPlusNames, argument);

        if (opcode is 93 or 110 or 111 or 112 or 114 or 115 or 121 or 123 or 128 or 129 or 134 or 140 or
            173 or 174 or 175 or 176)
        {
            bool backwards = opcode is 134 or 140 or 173 or 174 or 175 or 176;
            long displacement = checked((long)argument * 2 * (backwards ? -1 : 1));
            long target = checked(offset + 2L + displacement);
            return target >= 0 && target < codeLength
                ? $"-> {target}"
                : $"-> {target} (outside code)";
        }

        if (opcode == 107) // COMPARE_OP
        {
            string[] comparisons = ["<", "<=", "==", "!=", ">", ">="];
            return argument < comparisons.Length ? comparisons[(int)argument] : $"compare-op {argument}";
        }
        if (opcode == 117)
            return argument == 0 ? "is" : argument == 1 ? "is not" : $"is-op {argument}";
        if (opcode == 118)
            return argument == 0 ? "in" : argument == 1 ? "not in" : $"contains-op {argument}";
        if (opcode == 122) // BINARY_OP
        {
            string[] operations = ["+", "&", "//", "<<", "@", "*", "%", "|", "**", ">>", "-", "/", "^",
                "+=", "&=", "//=", "<<=", "@=", "*=", "%=", "|=", "**=", ">>=", "-=", "/=", "^="];
            return argument < operations.Length ? operations[(int)argument] : $"binary-op {argument}";
        }

        return argument.ToString(CultureInfo.InvariantCulture);
    }

    private static int? ComputeJumpTarget(byte opcode, uint argument, int offset)
    {
        bool isJump = opcode is 93 or 110 or 111 or 112 or 114 or 115 or 121 or 123 or 128 or 129 or
            134 or 140 or 173 or 174 or 175 or 176;
        if (!isJump)
            return null;

        bool backwards = opcode is 134 or 140 or 173 or 174 or 175 or 176;
        long displacement = checked((long)argument * 2 * (backwards ? -1 : 1));
        long target = checked(offset + 2L + displacement);
        return target is >= int.MinValue and <= int.MaxValue ? (int)target : null;
    }

    private static IReadOnlyList<PythonExceptionHandlerInfo> ParseExceptionTable(
        string codeObjectName,
        byte[] table,
        int codeLength,
        IReadOnlyList<PythonInstructionInfo> instructions,
        int remainingBudget,
        List<string> notes)
    {
        if (table.Length == 0)
            return Array.Empty<PythonExceptionHandlerInfo>();

        var instructionOffsets = instructions.Select(item => item.Offset).ToHashSet();
        bool completeDecode = instructions.Count > 0 &&
            instructions[^1].Offset + 2 == codeLength;
        var handlers = new List<PythonExceptionHandlerInfo>();
        int position = 0;
        int entryCount = 0;

        while (position < table.Length)
        {
            if (++entryCount > MaximumExceptionHandlersPerCodeObject)
                throw new InvalidDataException($"Python exception table for {codeObjectName} exceeds the {MaximumExceptionHandlersPerCodeObject}-entry limit.");

            uint startUnits = ReadExceptionVarInt(table, ref position, isEntryStart: true);
            uint lengthUnits = ReadExceptionVarInt(table, ref position, isEntryStart: false);
            uint targetUnits = ReadExceptionVarInt(table, ref position, isEntryStart: false);
            uint depthAndLasti = ReadExceptionVarInt(table, ref position, isEntryStart: false);

            long startLong = checked((long)startUnits * 2);
            long endLong = checked(startLong + checked((long)lengthUnits * 2));
            long targetLong = checked((long)targetUnits * 2);
            if (lengthUnits == 0 || endLong > codeLength || targetLong >= codeLength)
                throw new InvalidDataException($"Python exception table for {codeObjectName} contains an out-of-range entry.");

            int start = checked((int)startLong);
            int end = checked((int)endLong);
            int target = checked((int)targetLong);
            bool boundariesResolved = instructionOffsets.Contains(start) &&
                instructionOffsets.Contains(target) &&
                (end == codeLength || instructionOffsets.Contains(end));

            if (completeDecode && !boundariesResolved)
                throw new InvalidDataException($"Python exception table for {codeObjectName} points to a non-instruction boundary.");

            handlers.Add(new PythonExceptionHandlerInfo(
                codeObjectName, start, end, target,
                checked((int)(depthAndLasti >> 1)), (depthAndLasti & 1) != 0));
        }

        if (!completeDecode && handlers.Any(handler =>
            !instructionOffsets.Contains(handler.StartOffset) ||
            !instructionOffsets.Contains(handler.TargetOffset) ||
            (handler.EndOffset != codeLength && !instructionOffsets.Contains(handler.EndOffset))))
        {
            notes.Add($"Exception-table instruction-boundary validation for {codeObjectName} is partial because its bytecode instruction display was truncated.");
        }

        if (handlers.Count > remainingBudget)
        {
            notes.Add($"Exception-handler display for {codeObjectName} was capped by the per-file {MaximumExceptionHandlers}-entry limit.");
            return handlers.Take(Math.Max(0, remainingBudget)).ToArray();
        }

        return handlers;
    }

    private static uint ReadExceptionVarInt(byte[] table, ref int position, bool isEntryStart)
    {
        if (position >= table.Length)
            throw new InvalidDataException("Truncated CPython exception-table varint.");

        byte current = table[position++];
        if (isEntryStart ? (current & 0x80) == 0 : (current & 0x80) != 0)
            throw new InvalidDataException("Invalid CPython exception-table entry marker.");

        ulong value = (uint)(current & 0x3F);
        int byteCount = 1;
        while ((current & 0x40) != 0)
        {
            if (position >= table.Length)
                throw new InvalidDataException("Truncated CPython exception-table continuation.");
            if (++byteCount > 6)
                throw new InvalidDataException("CPython exception-table varint exceeds its encoding limit.");

            current = table[position++];
            if ((current & 0x80) != 0)
                throw new InvalidDataException("Unexpected entry marker inside a CPython exception-table varint.");

            value = (value << 6) | (uint)(current & 0x3F);
            if (value > uint.MaxValue)
                throw new InvalidDataException("CPython exception-table varint exceeds 32 bits.");
        }

        return (uint)value;
    }

    private static IReadOnlyList<PythonBasicBlockInfo> BuildBasicBlocks(
        string codeObjectName,
        IReadOnlyList<PythonInstructionInfo> instructions,
        int codeLength,
        IReadOnlyList<PythonExceptionHandlerInfo> exceptionHandlers,
        List<string> notes)
    {
        if (instructions.Count == 0)
            return Array.Empty<PythonBasicBlockInfo>();

        var instructionOffsets = instructions.Select(item => item.Offset).ToHashSet();
        var leaders = new SortedSet<int> { instructions[0].Offset };
        bool invalidTargetNoted = false;

        var resolvedHandlers = new List<PythonExceptionHandlerInfo>();
        foreach (PythonExceptionHandlerInfo handler in exceptionHandlers)
        {
            bool boundariesResolved = instructionOffsets.Contains(handler.StartOffset) &&
                instructionOffsets.Contains(handler.TargetOffset) &&
                (handler.EndOffset == codeLength || instructionOffsets.Contains(handler.EndOffset));
            if (!boundariesResolved)
            {
                notes.Add($"Exception edge for {codeObjectName} at {handler.StartOffset} was omitted because its bytecode boundary is outside the decoded instruction window.");
                continue;
            }

            resolvedHandlers.Add(handler);
            leaders.Add(handler.StartOffset);
            if (handler.EndOffset < codeLength)
                leaders.Add(handler.EndOffset);
            leaders.Add(handler.TargetOffset);
        }

        for (int index = 0; index < instructions.Count; index++)
        {
            PythonInstructionInfo instruction = instructions[index];
            if (instruction.JumpTarget is int target)
            {
                if (instructionOffsets.Contains(target))
                    leaders.Add(target);
                else if (!invalidTargetNoted)
                {
                    notes.Add($"At least one branch target in {codeObjectName} is not a decoded instruction boundary; that edge is omitted from the control-flow view.");
                    invalidTargetNoted = true;
                }
            }

            if ((IsBranch(instruction.Opcode) || IsTerminal(instruction.Opcode)) &&
                index + 1 < instructions.Count)
                leaders.Add(instructions[index + 1].Offset);
        }

        int[] starts = leaders.ToArray();
        var blocks = new List<PythonBasicBlockInfo>(starts.Length);
        var blockEdges = new List<int[]>(starts.Length);
        var blockIndexByOffset = starts
            .Select((offset, index) => (offset, index))
            .ToDictionary(item => item.offset, item => item.index);
        for (int blockIndex = 0; blockIndex < starts.Length; blockIndex++)
        {
            int start = starts[blockIndex];
            int nextStart = blockIndex + 1 < starts.Length ? starts[blockIndex + 1] : int.MaxValue;
            PythonInstructionInfo[] blockInstructions = instructions
                .Where(item => item.Offset >= start && item.Offset < nextStart)
                .ToArray();
            if (blockInstructions.Length == 0)
            {
                blockEdges.Add(Array.Empty<int>());
                continue;
            }

            PythonInstructionInfo last = blockInstructions[^1];
            var successors = new SortedSet<int>();
            bool unconditional = IsUnconditionalJump(last.Opcode);
            bool conditional = IsConditionalJump(last.Opcode);
            bool terminal = IsTerminal(last.Opcode);

            if ((unconditional || conditional) && last.JumpTarget is int branchTarget &&
                instructionOffsets.Contains(branchTarget))
                successors.Add(branchTarget);

            if (conditional && blockIndex + 1 < starts.Length)
                successors.Add(starts[blockIndex + 1]);
            else if (!unconditional && !terminal && blockIndex + 1 < starts.Length)
                successors.Add(starts[blockIndex + 1]);

            int blockEnd = checked(last.Offset + 2);
            var exceptionalTargets = new SortedSet<int>();
            foreach (PythonExceptionHandlerInfo handler in resolvedHandlers)
            {
                if (start >= handler.StartOffset && blockEnd <= handler.EndOffset)
                    exceptionalTargets.Add(handler.TargetOffset);
            }

            var graphSuccessors = new SortedSet<int>();
            foreach (int successorOffset in successors)
            {
                if (blockIndexByOffset.TryGetValue(successorOffset, out int successorIndex))
                    graphSuccessors.Add(successorIndex);
            }
            foreach (int exceptionalOffset in exceptionalTargets)
            {
                if (blockIndexByOffset.TryGetValue(exceptionalOffset, out int successorIndex))
                    graphSuccessors.Add(successorIndex);
            }
            blockEdges.Add(graphSuccessors.ToArray());

            string successorText = string.Join(", ", successors);
            if (exceptionalTargets.Count > 0)
            {
                string exceptionalText = string.Join(", ", exceptionalTargets.Select(target => $"EXC->{target}"));
                successorText = successorText.Length == 0 ? exceptionalText : successorText + ", " + exceptionalText;
            }

            blocks.Add(new PythonBasicBlockInfo(
                codeObjectName,
                blocks.Count,
                start,
                blockEnd,
                last.Opcode,
                successorText));
        }

        bool hasCompleteInstructionView = instructions[^1].Offset + 2 == codeLength;
        if (!hasCompleteInstructionView)
        {
            notes.Add($"The bytecode view for {codeObjectName} was truncated before the end of its code array; reachability is unknown because successor edges may be missing.");
            return blocks.Select(block => block with { IsReachable = null }).ToArray();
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
                $"Code object {codeObjectName}: {unreachableBlockCount} basic block(s) are unreachable from bytecode offset 0 in the modeled CFG; conservative exception edges are included.");
        }

        return blocks;
    }

    private static IReadOnlyList<PythonCallSiteInfo> BuildCallSites(
        string codeObjectName,
        IReadOnlyList<PythonInstructionInfo> instructions)
    {
        var callSites = new List<PythonCallSiteInfo>();
        for (int index = 0; index < instructions.Count; index++)
        {
            PythonInstructionInfo call = instructions[index];
            if (call.Opcode is not ("CALL" or "CALL_FUNCTION_EX"))
                continue;

            PythonInstructionInfo? nameLoad = null;
            int firstCandidate = Math.Max(0, index - 10);
            for (int previous = index - 1; previous >= firstCandidate; previous--)
            {
                PythonInstructionInfo candidate = instructions[previous];
                if (candidate.Opcode is "LOAD_GLOBAL" or "LOAD_NAME" or "LOAD_METHOD" or "LOAD_ATTR")
                {
                    nameLoad = candidate;
                    break;
                }
            }

            string targetHint = nameLoad is null || string.IsNullOrWhiteSpace(nameLoad.Operand)
                ? "Unresolved or dynamic target"
                : nameLoad.Operand;
            string evidence = nameLoad is null
                ? "No nearby global/name/attribute load was found; this is not a resolved call edge."
                : $"Nearby {nameLoad.Opcode} at byte offset {nameLoad.Offset}; low-confidence name hint only, not a resolved call edge.";

            callSites.Add(new PythonCallSiteInfo(
                codeObjectName, call.Offset, call.Opcode, call.Argument, targetHint, evidence));
        }

        return callSites;
    }

    private static bool IsUnconditionalJump(string opcode) =>
        opcode is "JUMP_FORWARD" or "JUMP_BACKWARD" or "JUMP_BACKWARD_NO_INTERRUPT";

    private static bool IsConditionalJump(string opcode) =>
        opcode is "FOR_ITER" or "JUMP_IF_FALSE_OR_POP" or "JUMP_IF_TRUE_OR_POP" or
            "JUMP_IF_NOT_EXC_MATCH" or "POP_JUMP_FORWARD_IF_FALSE" or "POP_JUMP_FORWARD_IF_TRUE" or
            "POP_JUMP_FORWARD_IF_NOT_NONE" or "POP_JUMP_FORWARD_IF_NONE" or "POP_JUMP_BACKWARD_IF_NOT_NONE" or
            "POP_JUMP_BACKWARD_IF_NONE" or "POP_JUMP_BACKWARD_IF_FALSE" or "POP_JUMP_BACKWARD_IF_TRUE" or "SEND";

    private static bool IsBranch(string opcode) =>
        IsUnconditionalJump(opcode) || IsConditionalJump(opcode);

    private static bool IsTerminal(string opcode) =>
        opcode is "RETURN_VALUE" or "RERAISE" or "RAISE_VARARGS";

    private static string ResolveTupleItem(MarshalValue tuple, uint index)
    {
        List<MarshalValue>? items = tuple.Items;
        if (items is null || index >= items.Count)
            return $"<invalid index {index}>";
        return FormatValue(items[(int)index]);
    }

    private static string FormatValue(MarshalValue value, int depth = 0)
    {
        if (depth >= 4)
            return "…";
        if (value.Code is { } code)
            return $"<code object {code.QualifiedName}>";

        if (value.Items is { } items)
        {
            if (value.Tag == (byte)'{')
            {
                var pairs = new List<string>();
                for (int index = 0; index + 1 < items.Count && pairs.Count < 8; index += 2)
                    pairs.Add($"{FormatValue(items[index], depth + 1)}: {FormatValue(items[index + 1], depth + 1)}");
                return "{" + string.Join(", ", pairs) + (items.Count / 2 > pairs.Count ? ", …" : string.Empty) + "}";
            }

            string open = value.Tag switch
            {
                (byte)'(' or (byte)')' => "(",
                (byte)'[' => "[",
                (byte)'<' => "{",
                (byte)'>' => "frozenset({",
                _ => "["
            };
            string close = value.Tag switch
            {
                (byte)'(' or (byte)')' => ")",
                (byte)'[' => "]",
                (byte)'<' => "}",
                (byte)'>' => "})",
                _ => "]"
            };
            string contents = string.Join(", ", items.Take(8).Select(item => FormatValue(item, depth + 1)));
            if (items.Count > 8)
                contents += string.IsNullOrEmpty(contents) ? "…" : ", …";
            if ((value.Tag == (byte)'(' || value.Tag == (byte)')') && items.Count == 1)
                contents += ",";
            if ((value.Tag == (byte)'<' || value.Tag == (byte)'>') && items.Count == 0)
                return value.Tag == (byte)'>' ? "frozenset()" : "set()";
            return open + contents + close;
        }

        return value.Scalar switch
        {
            null => "None",
            string text => $"'{Escape(text)}'",
            byte[] bytes => $"b'{Convert.ToHexString(bytes.AsSpan(0, Math.Min(bytes.Length, 24)))}'{(bytes.Length > 24 ? "…" : string.Empty)}",
            bool boolean => boolean ? "True" : "False",
            double number => number.ToString("R", CultureInfo.InvariantCulture),
            BigInteger integer => integer.ToString(CultureInfo.InvariantCulture),
            _ => Convert.ToString(value.Scalar, CultureInfo.InvariantCulture) ?? string.Empty
        };
    }

    private static string Escape(string value)
    {
        string text = value.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("'", "\\'", StringComparison.Ordinal)
            .Replace("\r", "\\r", StringComparison.Ordinal)
            .Replace("\n", "\\n", StringComparison.Ordinal);
        return text.Length > 96 ? text[..96] + "…" : text;
    }

    private static string OpcodeName(byte opcode) => opcode switch
    {
        0 => "CACHE", 1 => "POP_TOP", 2 => "PUSH_NULL", 9 => "NOP",
        10 => "UNARY_POSITIVE", 11 => "UNARY_NEGATIVE", 12 => "UNARY_NOT", 15 => "UNARY_INVERT",
        25 => "BINARY_SUBSCR", 30 => "GET_LEN", 31 => "MATCH_MAPPING", 32 => "MATCH_SEQUENCE",
        33 => "MATCH_KEYS", 35 => "PUSH_EXC_INFO", 36 => "CHECK_EXC_MATCH", 37 => "CHECK_EG_MATCH",
        49 => "WITH_EXCEPT_START", 50 => "GET_AITER", 51 => "GET_ANEXT", 52 => "BEFORE_ASYNC_WITH",
        53 => "BEFORE_WITH", 54 => "END_ASYNC_FOR", 60 => "STORE_SUBSCR", 61 => "DELETE_SUBSCR",
        68 => "GET_ITER", 69 => "GET_YIELD_FROM_ITER", 70 => "PRINT_EXPR", 71 => "LOAD_BUILD_CLASS",
        74 => "LOAD_ASSERTION_ERROR", 75 => "RETURN_GENERATOR", 82 => "LIST_TO_TUPLE", 83 => "RETURN_VALUE",
        84 => "IMPORT_STAR", 85 => "SETUP_ANNOTATIONS", 86 => "YIELD_VALUE", 87 => "ASYNC_GEN_WRAP",
        88 => "PREP_RERAISE_STAR", 89 => "POP_EXCEPT", 90 => "STORE_NAME", 91 => "DELETE_NAME",
        92 => "UNPACK_SEQUENCE", 93 => "FOR_ITER", 94 => "UNPACK_EX", 95 => "STORE_ATTR",
        96 => "DELETE_ATTR", 97 => "STORE_GLOBAL", 98 => "DELETE_GLOBAL", 99 => "SWAP",
        100 => "LOAD_CONST", 101 => "LOAD_NAME", 102 => "BUILD_TUPLE", 103 => "BUILD_LIST",
        104 => "BUILD_SET", 105 => "BUILD_MAP", 106 => "LOAD_ATTR", 107 => "COMPARE_OP",
        108 => "IMPORT_NAME", 109 => "IMPORT_FROM", 110 => "JUMP_FORWARD", 111 => "JUMP_IF_FALSE_OR_POP",
        112 => "JUMP_IF_TRUE_OR_POP", 114 => "POP_JUMP_FORWARD_IF_FALSE", 115 => "POP_JUMP_FORWARD_IF_TRUE",
        116 => "LOAD_GLOBAL", 117 => "IS_OP", 118 => "CONTAINS_OP", 119 => "RERAISE", 120 => "COPY", 121 => "JUMP_IF_NOT_EXC_MATCH",
        122 => "BINARY_OP", 123 => "SEND", 124 => "LOAD_FAST", 125 => "STORE_FAST", 126 => "DELETE_FAST",
        128 => "POP_JUMP_FORWARD_IF_NOT_NONE", 129 => "POP_JUMP_FORWARD_IF_NONE", 130 => "RAISE_VARARGS",
        131 => "GET_AWAITABLE", 132 => "MAKE_FUNCTION", 133 => "BUILD_SLICE",
        134 => "JUMP_BACKWARD_NO_INTERRUPT", 135 => "MAKE_CELL", 136 => "LOAD_CLOSURE",
        137 => "LOAD_DEREF", 138 => "STORE_DEREF", 139 => "DELETE_DEREF", 140 => "JUMP_BACKWARD",
        142 => "CALL_FUNCTION_EX", 144 => "EXTENDED_ARG", 145 => "LIST_APPEND", 146 => "SET_ADD",
        147 => "MAP_ADD", 148 => "LOAD_CLASSDEREF", 149 => "COPY_FREE_VARS", 151 => "RESUME",
        152 => "MATCH_CLASS", 155 => "FORMAT_VALUE", 156 => "BUILD_CONST_KEY_MAP", 157 => "BUILD_STRING",
        160 => "LOAD_METHOD", 162 => "LIST_EXTEND", 163 => "SET_UPDATE", 164 => "DICT_MERGE",
        165 => "DICT_UPDATE", 166 => "PRECALL", 171 => "CALL", 172 => "KW_NAMES",
        173 => "POP_JUMP_BACKWARD_IF_NOT_NONE", 174 => "POP_JUMP_BACKWARD_IF_NONE",
        175 => "POP_JUMP_BACKWARD_IF_FALSE", 176 => "POP_JUMP_BACKWARD_IF_TRUE",
        _ => $"OP_{opcode:D3}"
    };

    private sealed class MarshalReader
    {
        private readonly Stream _stream;
        private readonly long _fileLength;
        private readonly List<MarshalValue?> _references = new();
        public int ObjectsRead { get; private set; }
        public long Position => _stream.Position;

        public MarshalReader(Stream stream, long fileLength)
        {
            _stream = stream;
            _fileLength = fileLength;
        }

        public MarshalValue ReadObject(int depth)
        {
            if (depth > MaximumDepth)
                throw new InvalidDataException("Marshal nesting limit exceeded.");
            if (++ObjectsRead > MaximumObjects)
                throw new InvalidDataException("Marshal object-count limit exceeded.");

            byte rawType = ReadByte();
            bool hasReference = (rawType & 0x80) != 0;
            byte type = (byte)(rawType & 0x7F);
            int referenceSlot = hasReference ? ReserveReference() : -1;

            MarshalValue Complete(MarshalValue value)
            {
                if (referenceSlot >= 0)
                    _references[referenceSlot] = value;
                return value;
            }

            switch (type)
            {
                case (byte)'0':
                    if (hasReference) throw new InvalidDataException("TYPE_NULL cannot carry FLAG_REF.");
                    return MarshalValue.Null;
                case (byte)'N': return Complete(MarshalValue.Simple(type, null));
                case (byte)'F': return Complete(MarshalValue.Simple(type, false));
                case (byte)'T': return Complete(MarshalValue.Simple(type, true));
                case (byte)'S': return Complete(MarshalValue.Simple(type, "StopIteration"));
                case (byte)'.': return Complete(MarshalValue.Simple(type, "Ellipsis"));
                case (byte)'i': return Complete(MarshalValue.Simple(type, ReadInt32()));
                case (byte)'I': return Complete(MarshalValue.Simple(type, ReadInt64()));
                case (byte)'l': return Complete(MarshalValue.Simple(type, ReadBigInteger()));
                case (byte)'f':
                    return Complete(MarshalValue.Simple(type, ReadAsciiFloat()));
                case (byte)'g':
                    return Complete(MarshalValue.Simple(type, ReadDouble()));
                case (byte)'x':
                    return Complete(MarshalValue.Simple(type, $"({ReadAsciiFloat():R}, {ReadAsciiFloat():R})"));
                case (byte)'y':
                    return Complete(MarshalValue.Simple(type, $"({ReadDouble():R}, {ReadDouble():R})"));
                case (byte)'s':
                    return Complete(MarshalValue.Simple(type, ReadLengthPrefixedBytes()));
                case (byte)'a':
                case (byte)'A':
                    return Complete(MarshalValue.Simple(type, ReadLengthPrefixedString(requireAscii: true)));
                case (byte)'z':
                case (byte)'Z':
                    return Complete(MarshalValue.Simple(type, ReadShortString()));
                case (byte)'u':
                case (byte)'t':
                    return Complete(MarshalValue.Simple(type, ReadLengthPrefixedString(requireAscii: false)));
                case (byte)'r':
                    if (hasReference) throw new InvalidDataException("TYPE_REF cannot carry FLAG_REF.");
                    int reference = ReadInt32();
                    if (reference < 0 || reference >= _references.Count || _references[reference] is not { } referenced)
                        throw new InvalidDataException("Invalid marshal object reference.");
                    return referenced;
                case (byte)'(':
                case (byte)')':
                    {
                        int count = type == (byte)')' ? ReadByte() : ReadCount();
                        ValidateContainerCount(count);
                        var tuple = MarshalValue.Container(type);
                        if (referenceSlot >= 0) _references[referenceSlot] = tuple;
                        for (int i = 0; i < count; i++)
                            tuple.Items!.Add(ReadObject(depth + 1));
                        return tuple;
                    }
                case (byte)'[':
                    {
                        int count = ReadCount();
                        ValidateContainerCount(count);
                        var list = MarshalValue.Container(type);
                        if (referenceSlot >= 0) _references[referenceSlot] = list;
                        for (int i = 0; i < count; i++)
                            list.Items!.Add(ReadObject(depth + 1));
                        return list;
                    }
                case (byte)'<':
                case (byte)'>':
                    {
                        int count = ReadCount();
                        ValidateContainerCount(count);
                        var set = MarshalValue.Container(type);
                        if (referenceSlot >= 0) _references[referenceSlot] = set;
                        for (int i = 0; i < count; i++)
                            set.Items!.Add(ReadObject(depth + 1));
                        return set;
                    }
                case (byte)'{':
                    {
                        var dictionary = MarshalValue.Container(type);
                        if (referenceSlot >= 0) _references[referenceSlot] = dictionary;
                        int pairs = 0;
                        while (true)
                        {
                            MarshalValue key = ReadObject(depth + 1);
                            if (key.Tag == (byte)'0') break;
                            if (++pairs > MaximumContainerEntries)
                                throw new InvalidDataException("Marshal dictionary item limit exceeded.");
                            MarshalValue value = ReadObject(depth + 1);
                            if (value.Tag == (byte)'0')
                                throw new InvalidDataException("Marshal dictionary value is null.");
                            dictionary.Items!.Add(key);
                            dictionary.Items!.Add(value);
                        }
                        return dictionary;
                    }
                case (byte)'c':
                    {
                        var codeValue = MarshalValue.CodeObject(new CodeData());
                        if (referenceSlot >= 0) _references[referenceSlot] = codeValue;
                        codeValue.Code!.ReadFrom(this, depth + 1);
                        return codeValue;
                    }
                default:
                    throw new InvalidDataException($"Unsupported marshal type tag 0x{type:X2}.");
            }
        }

        public byte ReadByte()
        {
            int value = _stream.ReadByte();
            if (value < 0 || Position > _fileLength)
                throw new EndOfStreamException();
            return (byte)value;
        }

        public int ReadInt32() => BinaryPrimitives.ReadInt32LittleEndian(ReadExact(4));
        private long ReadInt64() => BinaryPrimitives.ReadInt64LittleEndian(ReadExact(8));
        private double ReadDouble() => BitConverter.Int64BitsToDouble(ReadInt64());

        public byte[] ReadExact(int count)
        {
            if (count < 0 || count > MaximumBlobBytes || count > _fileLength - Position)
                throw new InvalidDataException("Marshal byte range exceeds its limit or file boundary.");
            byte[] bytes = new byte[count];
            _stream.ReadExactly(bytes);
            return bytes;
        }

        private int ReadCount()
        {
            int count = ReadInt32();
            ValidateContainerCount(count);
            return count;
        }

        private int ReadLength()
        {
            int length = ReadInt32();
            if (length < 0 || length > MaximumBlobBytes)
                throw new InvalidDataException("Marshal string or byte-array length exceeds its limit.");
            return length;
        }

        private static void ValidateContainerCount(int count)
        {
            if (count < 0 || count > MaximumContainerEntries)
                throw new InvalidDataException("Marshal container length is outside the configured limit.");
        }

        private int ReserveReference()
        {
            if (_references.Count >= MaximumReferences)
                throw new InvalidDataException("Marshal reference-table limit exceeded.");
            _references.Add(null);
            return _references.Count - 1;
        }

        private byte[] ReadLengthPrefixedBytes()
        {
            int length = ReadLength();
            return ReadExact(length);
        }

        private string ReadLengthPrefixedString(bool requireAscii)
        {
            int length = ReadLength();
            return DecodeString(ReadExact(length), requireAscii);
        }

        private string ReadShortString()
        {
            int length = ReadByte();
            return DecodeString(ReadExact(length), requireAscii: true);
        }

        private static string DecodeString(byte[] bytes, bool requireAscii)
        {
            if (requireAscii && bytes.Any(value => value > 0x7F))
                throw new InvalidDataException("Non-ASCII data in an ASCII marshal string.");
            return new UTF8Encoding(false, true).GetString(bytes);
        }

        private double ReadAsciiFloat()
        {
            int length = ReadByte();
            string text = Encoding.ASCII.GetString(ReadExact(length));
            if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out double value))
                throw new InvalidDataException("Invalid marshal ASCII float.");
            return value;
        }

        private BigInteger ReadBigInteger()
        {
            int signedDigitCount = ReadInt32();
            if (signedDigitCount == int.MinValue || Math.Abs((long)signedDigitCount) > 4096)
                throw new InvalidDataException("Marshal long integer digit count exceeds its limit.");

            int digitCount = Math.Abs(signedDigitCount);
            BigInteger value = BigInteger.Zero;
            for (int i = 0; i < digitCount; i++)
            {
                ushort digit = BinaryPrimitives.ReadUInt16LittleEndian(ReadExact(2));
                if (digit > 0x7FFF)
                    throw new InvalidDataException("Marshal long integer digit exceeds 15 bits.");
                value |= (BigInteger)digit << (i * 15);
            }
            return signedDigitCount < 0 ? -value : value;
        }
    }

    private sealed class CodeData
    {
        public int ArgCount { get; private set; }
        public int PosOnlyArgCount { get; private set; }
        public int KwOnlyArgCount { get; private set; }
        public int StackSize { get; private set; }
        public int Flags { get; private set; }
        public byte[] CodeBytes { get; private set; } = Array.Empty<byte>();
        public MarshalValue Constants { get; private set; } = MarshalValue.Container((byte)'(');
        public MarshalValue Names { get; private set; } = MarshalValue.Container((byte)'(');
        public MarshalValue LocalsPlusNames { get; private set; } = MarshalValue.Container((byte)'(');
        public byte[] LocalsPlusKinds { get; private set; } = Array.Empty<byte>();
        public string FileName { get; private set; } = string.Empty;
        public string Name { get; private set; } = string.Empty;
        public string QualifiedName { get; private set; } = string.Empty;
        public int FirstLine { get; private set; }
        public byte[] LineTable { get; private set; } = Array.Empty<byte>();
        public byte[] ExceptionTable { get; private set; } = Array.Empty<byte>();

        public void ReadFrom(MarshalReader reader, int depth)
        {
            ArgCount = reader.ReadInt32();
            PosOnlyArgCount = reader.ReadInt32();
            KwOnlyArgCount = reader.ReadInt32();
            StackSize = reader.ReadInt32();
            Flags = reader.ReadInt32();

            MarshalValue code = reader.ReadObject(depth);
            Constants = reader.ReadObject(depth);
            Names = reader.ReadObject(depth);
            LocalsPlusNames = reader.ReadObject(depth);
            MarshalValue kinds = reader.ReadObject(depth);
            MarshalValue fileName = reader.ReadObject(depth);
            MarshalValue name = reader.ReadObject(depth);
            MarshalValue qualName = reader.ReadObject(depth);
            FirstLine = reader.ReadInt32();
            MarshalValue lineTable = reader.ReadObject(depth);
            MarshalValue exceptionTable = reader.ReadObject(depth);

            CodeBytes = RequireBytes(code, "co_code");
            if (Constants.Items is null || Constants.Tag != (byte)'(' && Constants.Tag != (byte)')')
                throw new InvalidDataException("Code object co_consts is not a tuple.");
            if (Names.Items is null || Names.Tag != (byte)'(' && Names.Tag != (byte)')')
                throw new InvalidDataException("Code object co_names is not a tuple.");
            if (LocalsPlusNames.Items is null || LocalsPlusNames.Tag != (byte)'(' && LocalsPlusNames.Tag != (byte)')')
                throw new InvalidDataException("Code object co_localsplusnames is not a tuple.");
            LocalsPlusKinds = RequireBytes(kinds, "co_localspluskinds");
            FileName = RequireString(fileName, "co_filename");
            Name = RequireString(name, "co_name");
            QualifiedName = RequireString(qualName, "co_qualname");
            LineTable = RequireBytes(lineTable, "co_linetable");
            ExceptionTable = RequireBytes(exceptionTable, "co_exceptiontable");

            if (ArgCount < 0 || PosOnlyArgCount < 0 || KwOnlyArgCount < 0 ||
                PosOnlyArgCount > ArgCount || StackSize < 0 || StackSize > 1_000_000 ||
                ArgCount > 65_535 || KwOnlyArgCount > 65_535)
                throw new InvalidDataException("Invalid code-object argument or stack metadata.");
            if (CodeBytes.Length > MaximumBlobBytes || (CodeBytes.Length & 1) != 0)
                throw new InvalidDataException("Invalid or oversized wordcode array.");
            if (LocalsPlusNames.Items!.Count != LocalsPlusKinds.Length)
                throw new InvalidDataException("co_localsplusnames and co_localspluskinds have different lengths.");
        }

        private static byte[] RequireBytes(MarshalValue value, string field) =>
            value.Scalar is byte[] bytes ? bytes : throw new InvalidDataException($"{field} is not a marshal bytes object.");

        private static string RequireString(MarshalValue value, string field) =>
            value.Scalar is string text ? text : throw new InvalidDataException($"{field} is not a marshal string.");
    }

    private sealed class MarshalValue
    {
        public byte Tag { get; }
        public object? Scalar { get; }
        public List<MarshalValue>? Items { get; }
        public CodeData? Code { get; }

        private MarshalValue(byte tag, object? scalar = null, List<MarshalValue>? items = null, CodeData? code = null)
        {
            Tag = tag; Scalar = scalar; Items = items; Code = code;
        }

        public static MarshalValue Null { get; } = new((byte)'0');
        public static MarshalValue Simple(byte tag, object? scalar) => new(tag, scalar);
        public static MarshalValue Container(byte tag) => new(tag, items: new List<MarshalValue>());
        public static MarshalValue CodeObject(CodeData code) => new((byte)'c', code: code);
    }
}
