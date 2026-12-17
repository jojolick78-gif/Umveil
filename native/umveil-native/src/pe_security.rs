use std::ffi::{c_char, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

const MAX_SECTIONS: usize = 96;
const MAX_FINDINGS: usize = 128;
const SECTION_EXECUTE: u32 = 0x2000_0000;
const SECTION_WRITE: u32 = 0x8000_0000;
const DYNAMIC_BASE: u16 = 0x0040;
const NX_COMPAT: u16 = 0x0100;
const GUARD_CF: u16 = 0x4000;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NativePeSection {
    pub name: [u8; 8],
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub raw_pointer: u32,
    pub characteristics: u32,
}

#[derive(Clone)]
struct Finding {
    rule_id: &'static str,
    severity: &'static str,
    title: &'static str,
    evidence: String,
    description: &'static str,
    recommendation: &'static str,
    confidence: &'static str,
}

fn section_name(section: &NativePeSection, index: usize) -> String {
    let end = section.name.iter().position(|byte| *byte == 0).unwrap_or(8);
    let name = String::from_utf8_lossy(&section.name[..end]);
    let name = name.trim_end_matches(' ');
    if name.is_empty() { format!("section_{index}") } else { name.to_string() }
}

fn virtual_end(section: &NativePeSection) -> u64 {
    section.virtual_address as u64 + section.virtual_size.max(section.raw_size) as u64
}

fn analyze(
    sections: &[NativePeSection],
    declared_section_count: u32,
    entry_point_rva: u32,
    dll_characteristics: u16,
    size_of_headers: u32,
    size_of_image: u32,
    certificate_table_offset: u32,
    certificate_table_size: u32,
    file_length: u64,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut add = |rule_id, severity, title, evidence: String, description, recommendation, confidence| {
        if findings.len() < MAX_FINDINGS {
            findings.push(Finding {
                rule_id, severity, title, evidence, description, recommendation, confidence
            });
        }
    };

    if size_of_headers as u64 > file_length {
        add("UMV-PE-015", "High", "PE headers extend beyond end of file",
            format!("SizeOfHeaders 0x{size_of_headers:X}; file size 0x{file_length:X}."),
            "The optional header declares a header range larger than the inspected file.",
            "Treat the image as truncated or malformed and verify SizeOfHeaders and the section table.",
            "High");
    }

    if declared_section_count as usize != sections.len() {
        add("UMV-PE-012", "Medium", "Section table is incomplete",
            format!("Declared {declared_section_count}; parsed {}.", sections.len()),
            "The PE header declares a different number of sections than Umveil could safely read. Some section metadata may be missing.",
            "Inspect the section table and confirm every declared section header is present.",
            "High");
    }

    for (index, section) in sections.iter().enumerate() {
        let name = section_name(section, index);
        let executable = section.characteristics & SECTION_EXECUTE != 0;
        let writable = section.characteristics & SECTION_WRITE != 0;
        if executable && writable {
            add("UMV-PE-001", "Medium", "Section is both writable and executable",
                format!("{name}: characteristics 0x{:08X}.", section.characteristics),
                "A writable and executable section can permit code modification followed by execution. Some runtimes and packers legitimately use this layout.",
                "Review why the section needs both permissions; separate writable data from executable code where possible.",
                "High");
        }

        if section.raw_size > 0 &&
            section.raw_pointer as u64 + section.raw_size as u64 > file_length {
            add("UMV-PE-007", "High", "Section raw data extends beyond end of file",
                format!("{name}: offset 0x{:08X}, size 0x{:08X}, file size 0x{file_length:X}.",
                    section.raw_pointer, section.raw_size),
                "The section's declared on-disk range is not fully contained in the file. This may indicate a truncated or malformed image.",
                "Treat the file as malformed until its section table and actual file length have been reconciled.",
                "High");
        }

        if section.raw_size > 0 && section.raw_pointer < size_of_headers {
            add("UMV-PE-009", "Medium", "Section raw data overlaps PE headers",
                format!("{name}: raw offset 0x{:08X} is below SizeOfHeaders 0x{size_of_headers:08X}.",
                    section.raw_pointer),
                "The section's raw data begins inside the range declared for PE headers. Overlapping header and section data can confuse parsers.",
                "Review the file with an independent PE parser and verify the declared header and section offsets.",
                "High");
        }
    }

    for i in 0..sections.len() {
        let a = &sections[i];
        let a_va_start = a.virtual_address as u64;
        let a_va_end = virtual_end(a);

        for (j, b) in sections.iter().enumerate().skip(i + 1) {
            let b_va_start = b.virtual_address as u64;
            let b_va_end = virtual_end(b);

            // A virtual range still exists for sections such as .bss with RawSize == 0.
            if a_va_start < b_va_end && b_va_start < a_va_end {
                add("UMV-PE-013", "Medium", "Section virtual ranges overlap",
                    format!("{} [0x{a_va_start:X}-0x{a_va_end:X}) overlaps {} [0x{b_va_start:X}-0x{b_va_end:X}).",
                        section_name(a, i), section_name(b, j)),
                    "Two sections claim overlapping virtual address ranges. This is unusual but can occur in specialized images.",
                    "Review section alignment and compare virtual ranges using an independent PE parser.",
                    "Medium");
            }

            // Raw file ranges only overlap when both sections contribute bytes to the file.
            if a.raw_size == 0 || b.raw_size == 0 {
                continue;
            }

            let a_raw_start = a.raw_pointer as u64;
            let a_raw_end = a_raw_start + a.raw_size as u64;
            let b_raw_start = b.raw_pointer as u64;
            let b_raw_end = b_raw_start + b.raw_size as u64;
            if a_raw_start < b_raw_end && b_raw_start < a_raw_end {
                add("UMV-PE-008", "Medium", "Section raw ranges overlap",
                    format!("{} [0x{a_raw_start:X}-0x{a_raw_end:X}) overlaps {} [0x{b_raw_start:X}-0x{b_raw_end:X}).",
                        section_name(a, i), section_name(b, j)),
                    "Two section headers describe overlapping ranges in the file. Different tools may interpret the same bytes as different sections.",
                    "Inspect both section headers and compare the file with a trusted PE parsing tool.",
                    "High");
            }
        }
    }

    if entry_point_rva != 0 {
        let entry_section = sections.iter().any(|section| {
            let start = section.virtual_address as u64;
            let end = virtual_end(section);
            entry_point_rva as u64 >= start &&
                (entry_point_rva as u64) < end &&
                section.characteristics & SECTION_EXECUTE != 0
        });
        if !entry_section {
            add("UMV-PE-006", "Medium", "Entry point is not inside an executable section",
                format!("Entry point RVA 0x{entry_point_rva:08X}."),
                "The declared entry point does not fall inside a section marked executable. This may indicate an unusual or malformed image.",
                "Confirm the entry-point RVA, section virtual ranges and executable permission flags.",
                "High");
        }
    }

    if dll_characteristics & DYNAMIC_BASE == 0 {
        add("UMV-PE-002", "Low", "ASLR compatibility flag is not set",
            format!("DllCharacteristics 0x{dll_characteristics:04X}; DYNAMIC_BASE is absent."),
            "The PE header does not advertise support for address-space layout randomization. This is a mitigation observation, not proof of exploitability.",
            "For supported executable images, enable relocation information and build with ASLR support.",
            "High");
    }
    if dll_characteristics & NX_COMPAT == 0 {
        add("UMV-PE-003", "Low", "DEP / NX compatibility flag is not set",
            format!("DllCharacteristics 0x{dll_characteristics:04X}; NX_COMPAT is absent."),
            "The PE header does not advertise compatibility with hardware-enforced data execution prevention.",
            "For supported executable images, build with DEP / NX compatibility enabled and verify runtime requirements.",
            "High");
    }
    if dll_characteristics & GUARD_CF == 0 {
        add("UMV-PE-004", "Info", "Control Flow Guard flag is not set",
            format!("DllCharacteristics 0x{dll_characteristics:04X}; GUARD_CF is absent."),
            "The PE header does not advertise Control Flow Guard instrumentation. This flag alone does not establish whether CFG is available or enforced for the process.",
            "Consider enabling Control Flow Guard in supported toolchains and validate the load configuration directory.",
            "High");
    }

    let any_certificate_field = certificate_table_offset != 0 || certificate_table_size != 0;
    let has_certificate = certificate_table_offset != 0 && certificate_table_size != 0;
    if any_certificate_field && !has_certificate {
        add("UMV-PE-010", "High", "Certificate table directory is incomplete",
            format!("File offset 0x{certificate_table_offset:08X}, size 0x{certificate_table_size:08X}."),
            "The PE security directory has only one of its offset and size fields set.",
            "Verify the security directory against the PE specification and a trusted parser.",
            "High");
    } else if has_certificate &&
        certificate_table_offset as u64 + certificate_table_size as u64 > file_length {
        add("UMV-PE-010", "High", "Certificate table exceeds end of file",
            format!("File offset 0x{certificate_table_offset:08X}, size 0x{certificate_table_size:08X}, file size 0x{file_length:X}."),
            "The security directory's file-offset range is not contained in the file.",
            "Treat the certificate directory as malformed and verify the image with an independent parser.",
            "High");
    } else if !has_certificate {
        add("UMV-PE-005", "Info", "No embedded Authenticode certificate table",
            "IMAGE_DIRECTORY_ENTRY_SECURITY is absent.".to_string(),
            "No embedded Authenticode certificate table was found. The file may still be signed through an external catalog; this check does not validate signer trust.",
            "Check the file's signature and publisher with Windows or another trusted signature-verification tool.",
            "High");
    }

    let mut known_end = size_of_headers as u64;
    for section in sections {
        if section.raw_size == 0 { continue; }
        let end = section.raw_pointer as u64 + section.raw_size as u64;
        if end <= file_length && end > known_end { known_end = end; }
    }
    if known_end < file_length {
        let trailing = file_length - known_end;
        let certificate_is_tail = has_certificate &&
            certificate_table_offset as u64 == known_end &&
            certificate_table_offset as u64 + certificate_table_size as u64 == file_length;
        if !certificate_is_tail {
            add("UMV-PE-011", "Info", "Data exists after the last section's raw data",
                format!("{trailing} trailing byte(s), starting at file offset 0x{known_end:X}."),
                "The file contains trailing bytes not covered by parsed headers or section raw ranges. This may be an overlay, appended metadata, or a valid custom format.",
                "Inspect the trailing bytes and determine whether they are documented application data, a signature-related region, or an unexpected overlay.",
                "Medium");
        }
    }

    if size_of_image != 0 {
        let max_virtual_end = sections.iter().map(virtual_end).max().unwrap_or(0);
        if max_virtual_end > size_of_image as u64 {
            add("UMV-PE-014", "High", "Section virtual range exceeds SizeOfImage",
                format!("Observed end 0x{max_virtual_end:X}; SizeOfImage 0x{size_of_image:08X}."),
                "At least one declared section extends beyond the total image size recorded in the optional header.",
                "Verify section alignment, virtual sizes and SizeOfImage with a trusted PE parser.",
                "High");
        }
    }

    findings
}

fn serialize_findings(findings: &[Finding]) -> String {
    let mut json = String::with_capacity(findings.len() * 320 + 32);
    json.push_str("{\"findings\":[");
    for (index, finding) in findings.iter().enumerate() {
        if index > 0 { json.push(','); }
        json.push_str("{\"ruleId\":\""); json.push_str(finding.rule_id);
        json.push_str("\",\"severity\":\""); json.push_str(finding.severity);
        json.push_str("\",\"title\":\""); json.push_str(&crate::json_escape(finding.title));
        json.push_str("\",\"evidence\":\""); json.push_str(&crate::json_escape(&finding.evidence));
        json.push_str("\",\"description\":\""); json.push_str(&crate::json_escape(finding.description));
        json.push_str("\",\"recommendation\":\""); json.push_str(&crate::json_escape(finding.recommendation));
        json.push_str("\",\"confidence\":\""); json.push_str(finding.confidence);
        json.push_str("\"}");
    }
    json.push_str("]}");
    json
}

fn error_json(message: &str) -> String {
    format!("{{\"error\":\"{}\"}}", crate::json_escape(message))
}

#[no_mangle]
pub unsafe extern "C" fn umveil_analyze_pe_security(
    sections_ptr: *const NativePeSection,
    section_count: usize,
    declared_section_count: u32,
    entry_point_rva: u32,
    dll_characteristics: u16,
    size_of_headers: u32,
    size_of_image: u32,
    certificate_table_offset: u32,
    certificate_table_size: u32,
    file_length: u64,
) -> *mut c_char {
    if section_count > MAX_SECTIONS || (section_count > 0 && sections_ptr.is_null()) {
        return CString::new(error_json("Invalid PE section array.")).unwrap().into_raw();
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let sections: &[NativePeSection] = if section_count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(sections_ptr, section_count) }
        };
        let findings = analyze(
            sections,
            declared_section_count,
            entry_point_rva,
            dll_characteristics,
            size_of_headers,
            size_of_image,
            certificate_table_offset,
            certificate_table_size,
            file_length,
        );
        serialize_findings(&findings)
    }));

    let json = result.unwrap_or_else(|_| error_json("Native PE security analyzer failed."));
    CString::new(json)
        .unwrap_or_else(|_| CString::new(error_json("Native PE analyzer returned invalid JSON.")).unwrap())
        .into_raw()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(name: &[u8], va: u32, virtual_size: u32, raw_size: u32,
               raw_pointer: u32, characteristics: u32) -> NativePeSection {
        let mut name_bytes = [0u8; 8];
        let len = name.len().min(8);
        name_bytes[..len].copy_from_slice(&name[..len]);
        NativePeSection {
            name: name_bytes, virtual_address: va, virtual_size, raw_size,
            raw_pointer, characteristics
        }
    }

    #[test]
    fn reports_header_bounds_and_missing_mitigations() {
        let findings = analyze(&[], 0, 0, 0, 0x200, 0, 0, 0, 0x100);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"UMV-PE-015"));
        assert!(ids.contains(&"UMV-PE-002"));
        assert!(ids.contains(&"UMV-PE-003"));
        assert!(ids.contains(&"UMV-PE-004"));
        assert!(ids.contains(&"UMV-PE-005"));
    }

    #[test]
    fn reports_writable_executable_and_overlapping_sections() {
        let sections = [
            section(b".one", 0x1000, 0x200, 0x200, 0x200, SECTION_EXECUTE | SECTION_WRITE),
            section(b".two", 0x1100, 0x200, 0x200, 0x300, SECTION_EXECUTE),
        ];
        let findings = analyze(&sections, 2, 0x1000, 0x0140, 0x200, 0x2000, 0, 0, 0x600);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"UMV-PE-001"));
        assert!(ids.contains(&"UMV-PE-008"));
        assert!(ids.contains(&"UMV-PE-013"));
    }

    #[test]
    fn reports_virtual_overlap_when_bss_has_no_raw_bytes() {
        let sections = [
            section(b".data", 0x1000, 0x200, 0x200, 0x200, 0xC0000040),
            section(b".bss", 0x1100, 0x200, 0, 0, 0xC0000080),
        ];
        let findings = analyze(&sections, 2, 0, 0x0140, 0x200, 0x3000, 0, 0, 0x600);
        assert!(findings.iter().any(|finding| finding.rule_id == "UMV-PE-013"));
        assert!(!findings.iter().any(|finding| finding.rule_id == "UMV-PE-008"));
    }

    #[test]
    fn reports_entry_point_outside_executable_sections() {
        let sections = [section(b".data", 0x1000, 0x200, 0x200, 0x200, 0x40000040)];
        let findings = analyze(&sections, 1, 0x1000, 0x0140, 0x200, 0x2000, 0x500, 0x100, 0x600);
        assert!(findings.iter().any(|finding| finding.rule_id == "UMV-PE-006"));
    }
}