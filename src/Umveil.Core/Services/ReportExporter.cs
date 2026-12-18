using System.Net;
using System.Text;
using System.Text.Json;
using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Produces offline JSON and HTML reports. All untrusted strings are HTML-encoded.
/// </summary>
public sealed class ReportExporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public string CreateJson(AnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return JsonSerializer.Serialize(new
        {
            schemaVersion = 1,
            generatedAtUtc = DateTimeOffset.UtcNow,
            analysis = result
        }, JsonOptions);
    }

    public string CreateHtml(AnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var html = new StringBuilder(16_384);
        string E(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);
        string Row(string label, string? value) =>
            $"<tr><th>{E(label)}</th><td>{E(value)}</td></tr>";

        html.AppendLine("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
        html.AppendLine("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
        html.AppendLine($"<title>Umveil report — {E(result.FileName)}</title>");
        html.AppendLine("<style>body{font:14px/1.55 Segoe UI,Arial,sans-serif;background:#edf3fa;color:#233b54;margin:0;padding:32px}main{max-width:1200px;margin:0 auto;background:#fff;border:1px solid #b9cde0;border-radius:8px;padding:28px;box-shadow:0 4px 18px rgba(45,88,126,.10)}h1,h2{font-weight:600}h2{margin-top:32px;border-bottom:1px solid #c7d9eb;padding-bottom:8px}p,small{color:#5b7188}table{border-collapse:collapse;width:100%;margin:12px 0 24px}th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #dce7f1;vertical-align:top}th{color:#3e6183;font-weight:600;width:220px}code{font-family:Consolas,monospace;overflow-wrap:anywhere}.tag{color:#246fa9;font-weight:700;letter-spacing:.08em}</style>");
        html.AppendLine("</head><body><main>");
        html.AppendLine("<p class=\"tag\">UMVEIL / STATIC INSPECTION REPORT</p>");
        html.AppendLine($"<h1>{E(result.FileName)}</h1>");
        html.AppendLine("<p>The inspected file was not executed. Findings are heuristic and require manual verification.</p>");
        html.AppendLine("<h2>File metadata</h2><table>");
        html.Append(Row("Full path", result.FullPath));
        html.Append(Row("Detected format", result.DetectedFormat));
        html.Append(Row("Detection confidence", result.FormatConfidence));
        html.Append(Row("Size (bytes)", result.SizeBytes.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        html.Append(Row("Architecture", result.Architecture));
        html.Append(Row("Runtime / language", result.RuntimeOrLanguage));
        html.Append(Row("Subsystem", result.Subsystem));
        html.Append(Row("Entry point", result.EntryPointDisplay ?? (result.EntryPointRva is uint rva ? $"0x{rva:X8}" : null)));
        html.Append(Row("Last modified UTC", result.LastWriteTimeUtc.ToString("O")));
        html.Append(Row("SHA-256", result.Sha256));
        html.AppendLine("</table>");

        html.AppendLine("<h2>Static API indicators</h2><table><thead><tr><th>Signal</th><th>Category</th><th>Library</th><th>Function</th><th>Explanation</th></tr></thead><tbody>");
        foreach (PeApiIndicator item in result.ApiIndicators)
            html.AppendLine($"<tr><td>{E(item.Signal)}</td><td>{E(item.Category)}</td><td>{E(item.Library)}</td><td>{E(item.Function)}</td><td>{E(item.Explanation)}</td></tr>");
        html.AppendLine("</tbody></table>");

        html.AppendLine("<h2>PE sections</h2><table><thead><tr><th>Section</th><th>Virtual address</th><th>Virtual size</th><th>Raw size</th><th>Characteristics</th></tr></thead><tbody>");
        foreach (PeSectionInfo item in result.Sections)
            html.AppendLine($"<tr><td>{E(item.Name)}</td><td>0x{item.VirtualAddress:X8}</td><td>{item.VirtualSize}</td><td>{item.RawSize}</td><td>{E(item.Characteristics)}</td></tr>");
        html.AppendLine("</tbody></table>");

        html.AppendLine("<h2>PE structural review</h2><table><thead><tr><th>Rule</th><th>Severity</th><th>Finding</th><th>Evidence</th><th>Confidence</th></tr></thead><tbody>");
        foreach (PeSecurityFinding item in result.PeSecurityFindings)
            html.AppendLine($"<tr><td>{E(item.RuleId)}</td><td>{E(item.Severity)}</td><td><strong>{E(item.Title)}</strong><br>{E(item.Description)}<br><small>{E(item.Recommendation)}</small></td><td><code>{E(item.Evidence)}</code></td><td>{E(item.Confidence)}</td></tr>");
        html.AppendLine("</tbody></table>");

        if (result.MachO is { } machO)
        {
            html.AppendLine("<h2>Mach-O metadata</h2><table>");
            html.Append(Row("Container", machO.IsUniversal ? "Universal / fat" : "Thin"));
            html.Append(Row("Class", machO.Class));
            html.Append(Row("Endianness", machO.Endianness));
            html.Append(Row("File type", machO.FileType));
            html.Append(Row("Architecture", machO.Architecture));
            html.Append(Row("Entry point", machO.EntryPoint));
            html.Append(Row("Flags", $"0x{machO.Flags:X8}"));
            html.AppendLine("</table>");

            html.AppendLine("<h2>Mach-O slices</h2><table><thead><tr><th>Architecture</th><th>CPU type</th><th>CPU subtype</th><th>Class</th><th>File type</th><th>File offset</th><th>File size</th><th>Commands</th><th>Segments</th><th>Sections</th><th>Entry point</th></tr></thead><tbody>");
            foreach (MachOSliceInfo item in machO.Slices)
                html.AppendLine($"<tr><td>{E(item.Architecture)}</td><td>{E(item.CpuType)}</td><td>{E(item.CpuSubtype)}</td><td>{E(item.Class)}</td><td>{E(item.FileType)}</td><td><code>{E(item.FileOffset.ToString(System.Globalization.CultureInfo.InvariantCulture))}</code></td><td><code>{E(item.FileSize.ToString(System.Globalization.CultureInfo.InvariantCulture))}</code></td><td>{item.LoadCommandCount}</td><td>{item.SegmentCount}</td><td>{item.SectionCount}</td><td><code>{E(item.EntryPoint)}</code></td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Mach-O load commands</h2><table><thead><tr><th>Command</th><th>Size</th><th>Summary</th></tr></thead><tbody>");
            foreach (MachOLoadCommandInfo item in machO.LoadCommands)
                html.AppendLine($"<tr><td>{E(item.Command)}</td><td>{item.Size}</td><td>{E(item.Summary)}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Mach-O segments</h2><table><thead><tr><th>Segment</th><th>VM address</th><th>VM size</th><th>File offset</th><th>File size</th><th>Maximum protection</th><th>Initial protection</th><th>Sections</th></tr></thead><tbody>");
            foreach (MachOSegmentInfo item in machO.Segments)
                html.AppendLine($"<tr><td>{E(item.Name)}</td><td><code>{E(item.VirtualAddress)}</code></td><td><code>{E(item.VirtualSize)}</code></td><td><code>{E(item.FileOffset)}</code></td><td><code>{E(item.FileSize)}</code></td><td>{E(item.MaximumProtection)}</td><td>{E(item.InitialProtection)}</td><td>{item.SectionCount}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Mach-O sections</h2><table><thead><tr><th>Section</th><th>Segment</th><th>Address</th><th>Size</th><th>File offset</th><th>Flags</th></tr></thead><tbody>");
            foreach (MachOSectionInfo item in machO.Sections)
                html.AppendLine($"<tr><td>{E(item.Name)}</td><td>{E(item.Segment)}</td><td><code>{E(item.Address)}</code></td><td><code>{E(item.Size)}</code></td><td><code>{E(item.FileOffset)}</code></td><td>0x{item.Flags:X8}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Mach-O symbols (LC_SYMTAB)</h2><table><thead><tr><th>Name</th><th>Type</th><th>Binding</th><th>Section</th><th>Description</th><th>Value</th></tr></thead><tbody>");
            foreach (MachOSymbolInfo item in machO.Symbols)
                html.AppendLine($"<tr><td><code>{E(item.Name)}</code></td><td>{E(item.Type)}</td><td>{E(item.Binding)}</td><td>{E(item.Section)}</td><td><code>{E(item.Description)}</code></td><td><code>{E(item.Value)}</code></td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Mach-O notes</h2><ul>");
            foreach (string note in machO.Notes)
                html.AppendLine($"<li>{E(note)}</li>");
            html.AppendLine("</ul>");
        }

        if (result.Elf is { } elf)
        {
            html.AppendLine("<h2>ELF metadata</h2><table>");
            html.Append(Row("Class", elf.Class));
            html.Append(Row("Endianness", elf.Endianness));
            html.Append(Row("OS ABI", elf.OsAbi));
            html.Append(Row("File type", elf.FileType));
            html.Append(Row("Architecture", elf.Architecture));
            html.Append(Row("Entry point", elf.EntryPoint));
            html.Append(Row("ELF flags", $"0x{elf.Flags:X8}"));
            html.Append(Row("Declared section count", elf.DeclaredSectionCount.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            html.Append(Row("Declared program-header count", elf.DeclaredProgramHeaderCount.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            html.AppendLine("</table>");

            html.AppendLine("<h2>ELF sections</h2><table><thead><tr><th>Name</th><th>Type</th><th>Address</th><th>File offset</th><th>Size</th><th>Flags</th></tr></thead><tbody>");
            foreach (ElfSectionInfo item in elf.Sections)
                html.AppendLine($"<tr><td>{E(item.Name)}</td><td>{E(item.Type)}</td><td><code>{E(item.Address)}</code></td><td><code>{E(item.Offset)}</code></td><td><code>{E(item.Size)}</code></td><td>{E(item.Flags)}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>ELF program headers</h2><table><thead><tr><th>Type</th><th>File offset</th><th>Virtual address</th><th>File size</th><th>Memory size</th><th>Permissions</th></tr></thead><tbody>");
            foreach (ElfProgramHeaderInfo item in elf.ProgramHeaders)
                html.AppendLine($"<tr><td>{E(item.Type)}</td><td><code>{E(item.Offset)}</code></td><td><code>{E(item.VirtualAddress)}</code></td><td><code>{E(item.FileSize)}</code></td><td><code>{E(item.MemorySize)}</code></td><td>{E(item.Permissions)}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>ELF dependencies</h2><ul>");
            foreach (string dependency in elf.Dependencies)
                html.AppendLine($"<li><code>{E(dependency)}</code></li>");
            html.AppendLine("</ul>");
            html.AppendLine("<h2>ELF dynamic symbols</h2><table><thead><tr><th>Name</th><th>Binding</th><th>Type</th><th>Visibility</th><th>Section</th><th>Value</th><th>Size</th></tr></thead><tbody>");
            foreach (ElfDynamicSymbolInfo item in elf.DynamicSymbols)
                html.AppendLine($"<tr><td><code>{E(item.Name)}</code></td><td>{E(item.Binding)}</td><td>{E(item.Type)}</td><td>{E(item.Visibility)}</td><td>{E(item.Section)}</td><td><code>{E(item.Value)}</code></td><td><code>{E(item.Size)}</code></td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>ELF relocations (REL / RELA)</h2><table><thead><tr><th>Relocation section</th><th>Target section</th><th>Format</th><th>Offset</th><th>Type</th><th>Symbol</th><th>Addend</th></tr></thead><tbody>");
            foreach (ElfRelocationInfo item in elf.Relocations)
                html.AppendLine($"<tr><td><code>{E(item.RelocationSection)}</code></td><td><code>{E(item.TargetSection)}</code></td><td>{E(item.Format)}</td><td><code>{E(item.Offset)}</code></td><td><code>{E(item.Type)}</code></td><td><code>{E(item.Symbol)}</code></td><td>{E(item.Addend)}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>ELF structural review</h2><table><thead><tr><th>Rule</th><th>Severity</th><th>Finding</th><th>Evidence</th><th>Confidence</th></tr></thead><tbody>");
            foreach (ElfSecurityFinding item in elf.SecurityFindings)
                html.AppendLine($"<tr><td>{E(item.RuleId)}</td><td>{E(item.Severity)}</td><td><strong>{E(item.Title)}</strong><br>{E(item.Description)}<br><small>{E(item.Recommendation)}</small></td><td><code>{E(item.Evidence)}</code></td><td>{E(item.Confidence)}</td></tr>");
            html.AppendLine("</tbody></table>");
        }

        if (result.JavaClass is { } javaClass)
        {
            html.AppendLine("<h2>Java class metadata</h2><table>");
            html.Append(Row("Class", javaClass.ClassName));
            html.Append(Row("Superclass", javaClass.SuperClassName));
            html.Append(Row("Class access", javaClass.AccessFlags));
            html.Append(Row("Class-file version", $"{javaClass.MajorVersion}.{javaClass.MinorVersion}"));
            html.Append(Row("Source file", javaClass.SourceFile));
            html.Append(Row("Interfaces", string.Join(", ", javaClass.Interfaces)));
            html.AppendLine("</table>");

            html.AppendLine("<h2>Java constant-pool tag counts</h2><table><thead><tr><th>Tag</th><th>Count</th></tr></thead><tbody>");
            foreach (JavaConstantPoolTagCount item in javaClass.ConstantPoolTagCounts)
                html.AppendLine($"<tr><td>{E(item.Tag)}</td><td>{item.Count}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Java fields</h2><table><thead><tr><th>Name</th><th>Descriptor</th><th>Access</th><th>Attributes</th></tr></thead><tbody>");
            foreach (JavaMemberInfo item in javaClass.Fields)
                html.AppendLine($"<tr><td><code>{E(item.Name)}</code></td><td><code>{E(item.Descriptor)}</code></td><td>{E(item.AccessFlags)}</td><td>{item.AttributeCount}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Java methods and bytecode</h2><table><thead><tr><th>Name</th><th>Descriptor</th><th>Access</th><th>Code bytes</th><th>Max stack</th><th>Max locals</th><th>Instructions</th><th>Attributes</th></tr></thead><tbody>");
            foreach (JavaMemberInfo item in javaClass.Methods)
                html.AppendLine($"<tr><td><code>{E(item.Name)}</code></td><td><code>{E(item.Descriptor)}</code></td><td>{E(item.AccessFlags)}</td><td>{item.CodeLength?.ToString() ?? "—"}</td><td>{item.MaxStack?.ToString() ?? "—"}</td><td>{item.MaxLocals?.ToString() ?? "—"}</td><td>{item.InstructionCount?.ToString() ?? "—"}</td><td>{item.AttributeCount}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Java-like pseudocode preview (best effort, not original source)</h2><table><thead><tr><th>Method</th><th>Descriptor</th><th>Pseudocode</th></tr></thead><tbody>");
            foreach (JavaMemberInfo item in javaClass.Methods.Where(method => !string.IsNullOrWhiteSpace(method.PseudoCode)))
                html.AppendLine($"<tr><td><code>{E(item.Name)}</code></td><td><code>{E(item.Descriptor)}</code></td><td><pre>{E(item.PseudoCode)}</pre></td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Java bytecode instructions</h2><table><thead><tr><th>Method</th><th>Descriptor</th><th>Offset</th><th>Size</th><th>Opcode</th><th>Operand</th><th>Branch targets</th></tr></thead><tbody>");
            foreach (JavaInstructionInfo item in javaClass.Instructions)
                html.AppendLine($"<tr><td><code>{E(item.MethodName)}</code></td><td><code>{E(item.MethodDescriptor)}</code></td><td>{item.Offset}</td><td>{item.Size}</td><td><code>{E(item.Opcode)}</code></td><td><code>{E(item.Operand)}</code></td><td>{E(item.BranchTargets)}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Java basic blocks</h2><table><thead><tr><th>Method</th><th>Descriptor</th><th>Block</th><th>Start</th><th>End (exclusive)</th><th>Terminator</th><th>Reachable</th><th>Successors</th></tr></thead><tbody>");
            foreach (JavaBasicBlockInfo item in javaClass.BasicBlocks)
                html.AppendLine($"<tr><td><code>{E(item.MethodName)}</code></td><td><code>{E(item.MethodDescriptor)}</code></td><td>{item.BlockIndex}</td><td>{item.StartOffset}</td><td>{item.EndOffset}</td><td><code>{E(item.Terminator)}</code></td><td>{(item.IsReachable ? "Reachable" : "Unreachable")}</td><td>{E(item.Successors)}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Java exception handlers</h2><table><thead><tr><th>Method</th><th>Descriptor</th><th>Protected start</th><th>Protected end (exclusive)</th><th>Handler offset</th><th>Catch type</th></tr></thead><tbody>");
            foreach (JavaExceptionHandlerInfo item in javaClass.ExceptionHandlers)
                html.AppendLine($"<tr><td><code>{E(item.MethodName)}</code></td><td><code>{E(item.MethodDescriptor)}</code></td><td>{item.StartOffset}</td><td>{item.EndOffset}</td><td>{item.HandlerOffset}</td><td><code>{E(item.CatchType)}</code></td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Java call-site hints</h2><table><thead><tr><th>Method</th><th>Descriptor</th><th>Offset</th><th>Opcode</th><th>Target</th><th>Evidence / limitation</th></tr></thead><tbody>");
            foreach (JavaCallSiteInfo item in javaClass.CallSites)
                html.AppendLine($"<tr><td><code>{E(item.MethodName)}</code></td><td><code>{E(item.MethodDescriptor)}</code></td><td>{item.Offset}</td><td><code>{E(item.Opcode)}</code></td><td>{E(item.Target)}</td><td>{E(item.Evidence)}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Java same-class symbolic call graph</h2><table><thead><tr><th>Caller</th><th>Target owner</th><th>Target method</th><th>Descriptor</th><th>Offset</th><th>Opcode</th><th>Resolution</th></tr></thead><tbody>");
            foreach (JavaResolvedCallInfo item in javaClass.ResolvedCallGraph)
                html.AppendLine($"<tr><td><code>{E(item.CallerName)}{E(item.CallerDescriptor)}</code></td><td><code>{E(item.TargetOwner)}</code></td><td><code>{E(item.TargetName)}</code></td><td><code>{E(item.TargetDescriptor)}</code></td><td>{item.Offset}</td><td><code>{E(item.Opcode)}</code></td><td>{E(item.Resolution)}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Java constant pool</h2><table><thead><tr><th>Index</th><th>Tag</th><th>Value</th></tr></thead><tbody>");
            foreach (JavaConstantPoolInfo item in javaClass.ConstantPool)
                html.AppendLine($"<tr><td>{item.Index}</td><td>{E(item.Tag)}</td><td><code>{E(item.Value)}</code></td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Java attributes</h2><table><thead><tr><th>Scope</th><th>Name</th><th>Length</th></tr></thead><tbody>");
            foreach (JavaAttributeInfo item in javaClass.Attributes)
                html.AppendLine($"<tr><td>{E(item.Scope)}</td><td>{E(item.Name)}</td><td>{item.Length}</td></tr>");
            html.AppendLine("</tbody></table>");
            html.AppendLine("<h2>Java inspection notes</h2><ul>");
            foreach (string note in javaClass.Notes)
                html.AppendLine($"<li>{E(note)}</li>");
            html.AppendLine("</ul>");
        }

        if (result.PythonBytecode is { } python)
        {
            html.AppendLine("<h2>Python bytecode header</h2><table>");
            html.Append(Row("Interpreter", python.PythonVersion));
            html.Append(Row("Magic number", python.MagicNumber.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            html.Append(Row("Flags", $"0x{python.Flags:X8}"));
            html.Append(Row("Cache mode", python.CacheMode));
            html.Append(Row("Hash-based cache", python.IsHashBased ? "Yes" : "No"));
            html.Append(Row("Check source", python.CheckSource ? "Yes" : "No"));
            html.Append(Row("Source hash", python.SourceHash));
            html.Append(Row("Source timestamp (Unix seconds)", python.SourceTimestamp?.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            html.Append(Row("Source size", python.SourceSize?.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            html.Append(Row("Root marshal type", $"{python.MarshalRootType} (0x{python.MarshalRootTag:X2})"));
            html.Append(Row("Marshal payload bytes (not decoded)", python.MarshalPayloadBytes.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            html.AppendLine("</table><h2>Python bytecode inspection notes</h2><ul>");
            foreach (string note in python.Notes)
                html.AppendLine($"<li>{E(note)}</li>");
            html.AppendLine("</ul>");
        }

        if (result.PythonCode is { } pythonCode)
        {
            html.AppendLine("<h2>Python code objects</h2><table><thead><tr><th>Parent</th><th>Name</th><th>Qualified name</th><th>File</th><th>First line</th><th>Arguments</th><th>Stack</th><th>Code bytes</th><th>Constants</th><th>Names</th><th>Locals</th><th>Instructions</th></tr></thead><tbody>");
            foreach (PythonCodeObjectInfo item in pythonCode.CodeObjects)
                html.AppendLine($"<tr><td>{E(item.ParentName)}</td><td><code>{E(item.Name)}</code></td><td>{E(item.QualifiedName)}</td><td>{E(item.FileName)}</td><td>{item.FirstLine}</td><td>{item.ArgCount} / {item.PosOnlyArgCount} / {item.KwOnlyArgCount}</td><td>{item.StackSize}</td><td>{item.CodeBytes}</td><td>{item.ConstantCount}</td><td>{item.NameCount}</td><td>{item.LocalNameCount}</td><td>{item.Instructions.Count}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Python-like pseudocode preview (best effort, not original source)</h2><table><thead><tr><th>Code object</th><th>Pseudocode</th></tr></thead><tbody>");
            foreach (PythonCodeObjectInfo item in pythonCode.CodeObjects.Where(code => !string.IsNullOrWhiteSpace(code.PseudoCode)))
                html.AppendLine($"<tr><td><code>{E(item.QualifiedName)}</code></td><td><pre>{E(item.PseudoCode)}</pre></td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Python control-flow blocks</h2><table><thead><tr><th>Code object</th><th>Block</th><th>Start</th><th>End</th><th>Terminator</th><th>Reachable</th><th>Successors</th></tr></thead><tbody>");
            foreach (PythonBasicBlockInfo item in pythonCode.BasicBlocks)
            {
                string reachability = item.IsReachable switch
                {
                    true => "Reachable",
                    false => "Unreachable",
                    null => "Unknown"
                };
                html.AppendLine($"<tr><td>{E(item.CodeObjectName)}</td><td>{item.BlockIndex}</td><td>{item.StartOffset}</td><td>{item.EndOffset}</td><td><code>{E(item.Terminator)}</code></td><td>{reachability}</td><td>{E(item.Successors)}</td></tr>");
            }
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Python exception handlers (CPython 3.11)</h2><table><thead><tr><th>Code object</th><th>Start (inclusive)</th><th>End (exclusive)</th><th>Handler target</th><th>Stack depth</th><th>Push lasti</th></tr></thead><tbody>");
            foreach (PythonExceptionHandlerInfo item in pythonCode.ExceptionHandlers)
                html.AppendLine($"<tr><td><code>{E(item.CodeObjectName)}</code></td><td>{item.StartOffset}</td><td>{item.EndOffset}</td><td>{item.TargetOffset}</td><td>{item.StackDepth}</td><td>{item.PushLastInstruction}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Python call-site hints</h2><table><thead><tr><th>Code object</th><th>Offset</th><th>Opcode</th><th>Target hint</th><th>Evidence / limitation</th></tr></thead><tbody>");
            foreach (PythonCallSiteInfo item in pythonCode.CallSites)
                html.AppendLine($"<tr><td>{E(item.CodeObjectName)}</td><td>{item.Offset}</td><td><code>{E(item.Opcode)}</code></td><td>{E(item.TargetHint)}</td><td>{E(item.Evidence)}</td></tr>");
            html.AppendLine("</tbody></table>");

            html.AppendLine("<h2>Python instructions</h2><table><thead><tr><th>Code object</th><th>Offset</th><th>Opcode</th><th>Argument</th><th>Resolved operand</th></tr></thead><tbody>");
            foreach (PythonInstructionInfo item in pythonCode.Instructions)
                html.AppendLine($"<tr><td>{E(item.CodeObjectName)}</td><td>{item.Offset}</td><td><code>{E(item.Opcode)}</code></td><td>{item.Argument?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "—"}</td><td><code>{E(item.Operand)}</code></td></tr>");
            html.AppendLine("</tbody></table>");
            html.AppendLine("<h2>Python marshal inspection notes</h2><ul>");
            foreach (string note in pythonCode.Notes)
                html.AppendLine($"<li>{E(note)}</li>");
            html.AppendLine("</ul>");
        }

        html.AppendLine("<h2>PE imports</h2><table><thead><tr><th>Library</th><th>Function</th><th>Resolution</th><th>IAT RVA</th></tr></thead><tbody>");
        foreach (PeImportInfo item in result.Imports)
            html.AppendLine($"<tr><td>{E(item.Library)}</td><td>{E(item.Function)}</td><td>{E(item.Resolution)}</td><td>0x{item.IatRva:X8}</td></tr>");
        html.AppendLine("</tbody></table>");

        html.AppendLine("<h2>PE exports</h2><table><thead><tr><th>Symbol</th><th>Ordinal</th><th>RVA</th><th>Forwarder</th></tr></thead><tbody>");
        foreach (PeExportInfo item in result.Exports)
            html.AppendLine($"<tr><td>{E(item.Name)}</td><td>{item.Ordinal}</td><td>0x{item.AddressRva:X8}</td><td>{E(item.Forwarder)}</td></tr>");
        html.AppendLine("</tbody></table>");

        html.AppendLine("<h2>Source review findings</h2><table><thead><tr><th>Rule</th><th>Severity</th><th>Confidence</th><th>Location</th><th>Finding / evidence</th><th>Recommendation</th></tr></thead><tbody>");
        foreach (SourceFinding item in result.SourceFindings)
        {
            string location = string.IsNullOrWhiteSpace(item.SourceFile)
                ? $"Line {item.LineNumber}"
                : $"{E(item.SourceFile)} · Line {item.LineNumber}";
            html.AppendLine($"<tr><td>{E(item.RuleId)}</td><td>{E(item.Severity)}</td><td>{E(item.Confidence)}</td><td>{location}</td><td><strong>{E(item.Title)}</strong><br>{E(item.Description)}<br><code>{E(item.Evidence)}</code></td><td>{E(item.Recommendation)}</td></tr>");
        }
        html.AppendLine("</tbody></table>");

        if (result.CSharpControlFlowGraphs is { Count: > 0 } csharpGraphs)
        {
            html.AppendLine("<h2>C# control-flow graphs (Roslyn)</h2><table><thead><tr><th>Member</th><th>Block</th><th>Kind</th><th>Source lines</th><th>Fall-through</th><th>Conditional</th><th>Branch value</th></tr></thead><tbody>");
            foreach (CSharpControlFlowGraphInfo graph in csharpGraphs)
            foreach (CSharpControlFlowBlockInfo block in graph.Blocks)
                html.AppendLine($"<tr><td>{E(graph.MemberName)}</td><td>B{block.Ordinal} / {graph.BlockCount}</td><td>{E(block.Kind)}</td><td>{(block.StartLine > 0 ? $"L{block.StartLine}–L{block.EndLine}" : "—")}</td><td>{E(block.FallThroughSuccessor)}</td><td>{E(block.ConditionalSuccessor)}</td><td><code>{E(block.BranchValue)}</code></td></tr>");
            html.AppendLine("</tbody></table>");
        }

        html.AppendLine("<h2>Archive entries</h2><table><thead><tr><th>Path</th><th>Uncompressed</th><th>Compressed</th><th>Ratio</th><th>Warnings</th></tr></thead><tbody>");
        foreach (ArchiveEntryInfo item in result.ArchiveEntries)
        {
            var warnings = new List<string>();
            if (item.IsUnsafePath) warnings.Add("Unsafe path");
            if (item.IsSuspiciousCompression) warnings.Add("High compression ratio");
            html.AppendLine($"<tr><td><code>{E(item.Path)}</code></td><td>{item.UncompressedBytes}</td><td>{item.CompressedBytes}</td><td>{E(item.CompressionRatio)}</td><td>{E(string.Join(", ", warnings))}</td></tr>");
        }
        html.AppendLine("</tbody></table>");

        IReadOnlyList<ArchiveClassInfo> archiveClasses =
            result.ArchiveClasses ?? Array.Empty<ArchiveClassInfo>();
        if (archiveClasses.Count > 0)
        {
            html.AppendLine("<h2>Java classes in archives</h2><table><thead><tr><th>Archive entry</th><th>Class</th><th>Superclass</th><th>Version</th><th>Fields</th><th>Methods</th><th>Source file</th></tr></thead><tbody>");
            foreach (ArchiveClassInfo item in archiveClasses)
                html.AppendLine($"<tr><td><code>{E(item.EntryPath)}</code></td><td><code>{E(item.ClassName)}</code></td><td><code>{E(item.SuperClassName)}</code></td><td>{E(item.Version)}</td><td>{item.FieldCount}</td><td>{item.MethodCount}</td><td>{E(item.SourceFile)}</td></tr>");
            html.AppendLine("</tbody></table>");
        }

        if (result.ArchiveJavaCallGraph is { Count: > 0 } archiveJavaCallGraph)
        {
            html.AppendLine("<h2>Java cross-class call graph (archive scope)</h2><table><thead><tr><th>Caller entry</th><th>Caller method</th><th>Target entry</th><th>Target method</th><th>Bytecode offset</th><th>Opcode</th><th>Resolution / limitation</th></tr></thead><tbody>");
            foreach (ArchiveJavaCallEdge item in archiveJavaCallGraph)
                html.AppendLine($"<tr><td><code>{E(item.CallerEntryPath)}</code></td><td><code>{E(item.CallerClassName)}.{E(item.CallerMethodName)}{E(item.CallerMethodDescriptor)}</code></td><td><code>{E(item.TargetEntryPath)}</code></td><td><code>{E(item.TargetClassName)}.{E(item.TargetMethodName)}{E(item.TargetMethodDescriptor)}</code></td><td>{item.Offset}</td><td><code>{E(item.Opcode)}</code></td><td>{E(item.Resolution)}</td></tr>");
            html.AppendLine("</tbody></table>");
        }

        if (result.BinaryStrings is { } binaryStrings)
        {
            html.AppendLine("<h2>Embedded strings</h2>");
            html.AppendLine($"<p>{E(binaryStrings.Strings.Count.ToString(System.Globalization.CultureInfo.InvariantCulture))} strings · {E(binaryStrings.Engine)} · scanned {E(binaryStrings.ScannedBytes.ToString(System.Globalization.CultureInfo.InvariantCulture))} bytes{(binaryStrings.Truncated ? " · bounded scan; more results may exist" : string.Empty)}</p>");
            if (binaryStrings.ContentProfile is { } profile)
                html.AppendLine($"<p>Content profile: Shannon entropy {profile.ShannonEntropyBits:F3} bits/byte · printable ASCII {profile.PrintablePercent:F1}% · zero bytes {profile.ZeroBytePercent:F1}% · sampled {profile.SampledBytes} bytes. Descriptive metrics only; not a malware verdict.</p>");
            html.AppendLine("<table><thead><tr><th>File offset</th><th>Encoding</th><th>Value</th></tr></thead><tbody>");
            foreach (BinaryStringInfo item in binaryStrings.Strings)
                html.AppendLine($"<tr><td><code>0x{item.Offset:X}</code></td><td>{E(item.Encoding)}</td><td><code>{E(item.Value)}</code></td></tr>");
            html.AppendLine("</tbody></table>");
        }

        html.AppendLine("<h2>Inspection notes</h2><ul>");
        foreach (string note in result.Notes)
            html.AppendLine($"<li>{E(note)}</li>");
        html.AppendLine("</ul>");
        html.AppendLine($"<p><small>Generated by Umveil at {DateTimeOffset.UtcNow:O}. Static analysis only.</small></p>");
        html.AppendLine("</main></body></html>");
        return html.ToString();
    }
}
