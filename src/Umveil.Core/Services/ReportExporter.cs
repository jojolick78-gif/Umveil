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
        html.AppendLine("<style>body{font:14px/1.5 Segoe UI,Arial,sans-serif;background:#111416;color:#e7e9e8;margin:0;padding:32px}main{max-width:1200px;margin:0 auto}h1,h2{font-weight:600}h2{margin-top:32px;border-bottom:1px solid #343c40;padding-bottom:8px}p,small{color:#929b9d}table{border-collapse:collapse;width:100%;margin:12px 0 24px}th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #30373a;vertical-align:top}th{color:#b7bebb;font-weight:600;width:220px}code{font-family:Consolas,monospace;overflow-wrap:anywhere}.tag{color:#d97845;font-weight:600}</style>");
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
        html.Append(Row("Entry point RVA", result.EntryPointRva is uint rva ? $"0x{rva:X8}" : null));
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

        html.AppendLine("<h2>PE imports</h2><table><thead><tr><th>Library</th><th>Function</th><th>Resolution</th><th>IAT RVA</th></tr></thead><tbody>");
        foreach (PeImportInfo item in result.Imports)
            html.AppendLine($"<tr><td>{E(item.Library)}</td><td>{E(item.Function)}</td><td>{E(item.Resolution)}</td><td>0x{item.IatRva:X8}</td></tr>");
        html.AppendLine("</tbody></table>");

        html.AppendLine("<h2>PE exports</h2><table><thead><tr><th>Symbol</th><th>Ordinal</th><th>RVA</th><th>Forwarder</th></tr></thead><tbody>");
        foreach (PeExportInfo item in result.Exports)
            html.AppendLine($"<tr><td>{E(item.Name)}</td><td>{item.Ordinal}</td><td>0x{item.AddressRva:X8}</td><td>{E(item.Forwarder)}</td></tr>");
        html.AppendLine("</tbody></table>");

        html.AppendLine("<h2>Source review findings</h2><table><thead><tr><th>Rule</th><th>Severity</th><th>Location</th><th>Finding / evidence</th><th>Recommendation</th></tr></thead><tbody>");
        foreach (SourceFinding item in result.SourceFindings)
            html.AppendLine($"<tr><td>{E(item.RuleId)}</td><td>{E(item.Severity)}</td><td>Line {item.LineNumber}</td><td><strong>{E(item.Title)}</strong><br>{E(item.Description)}<br><code>{E(item.Evidence)}</code></td><td>{E(item.Recommendation)}</td></tr>");
        html.AppendLine("</tbody></table>");

        html.AppendLine("<h2>Archive entries</h2><table><thead><tr><th>Path</th><th>Uncompressed</th><th>Compressed</th><th>Ratio</th><th>Warnings</th></tr></thead><tbody>");
        foreach (ArchiveEntryInfo item in result.ArchiveEntries)
        {
            var warnings = new List<string>();
            if (item.IsUnsafePath) warnings.Add("Unsafe path");
            if (item.IsSuspiciousCompression) warnings.Add("High compression ratio");
            html.AppendLine($"<tr><td><code>{E(item.Path)}</code></td><td>{item.UncompressedBytes}</td><td>{item.CompressedBytes}</td><td>{E(item.CompressionRatio)}</td><td>{E(string.Join(", ", warnings))}</td></tr>");
        }
        html.AppendLine("</tbody></table>");

        html.AppendLine("<h2>Inspection notes</h2><ul>");
        foreach (string note in result.Notes)
            html.AppendLine($"<li>{E(note)}</li>");
        html.AppendLine("</ul>");
        html.AppendLine($"<p><small>Generated by Umveil at {DateTimeOffset.UtcNow:O}. Static analysis only.</small></p>");
        html.AppendLine("</main></body></html>");
        return html.ToString();
    }
}
