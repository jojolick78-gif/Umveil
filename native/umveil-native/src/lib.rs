use std::ffi::{c_char, c_void, CString};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::slice;
use std::thread;

mod pe_security;

const MAX_SCAN_BYTES: u64 = 50 * 1024 * 1024 * 1024;
const CHUNK_BYTES: usize = 8 * 1024 * 1024;
const MAX_STRING_LENGTH: usize = 512;
const MIN_STRING_LENGTH: usize = 5;
const WORKER_LIMIT: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FoundString { offset: u64, encoding: &'static str, value: String }

fn printable(byte: u8) -> bool { (0x20..=0x7e).contains(&byte) }

struct ContentProfile {
    frequencies: [u64; 256],
    sampled: u64,
    printable: u64,
    zero: u64,
}
impl Default for ContentProfile {
    fn default() -> Self {
        Self { frequencies: [0; 256], sampled: 0, printable: 0, zero: 0 }
    }
}
impl ContentProfile {
    fn add(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.frequencies[byte as usize] += 1;
            self.sampled += 1;
            if printable(byte) { self.printable += 1; }
            if byte == 0 { self.zero += 1; }
        }
    }
    fn entropy_bits(&self) -> f64 {
        if self.sampled == 0 { return 0.0; }
        self.frequencies.iter().filter(|&&count| count > 0).map(|&count| {
            let p = count as f64 / self.sampled as f64;
            -p * p.log2()
        }).sum()
    }
    fn percent(count: u64, total: u64) -> f64 {
        if total == 0 { 0.0 } else { count as f64 * 100.0 / total as f64 }
    }
}

fn scan_ascii(bytes: &[u8], start: u64, owned_from: u64, owned_until: u64, limit: usize,
              skip_leading_continuation: bool) -> Vec<FoundString> {
    let mut found = Vec::new();
    let mut cursor = 0usize;
    if skip_leading_continuation {
        while cursor < bytes.len() && printable(bytes[cursor]) { cursor += 1; }
    }
    while cursor < bytes.len() && found.len() < limit {
        if !printable(bytes[cursor]) { cursor += 1; continue; }
        let first = cursor;
        while cursor < bytes.len() && printable(bytes[cursor]) { cursor += 1; }
        let length = cursor - first;
        let offset = start + first as u64;
        if offset >= owned_from && offset < owned_until &&
            (MIN_STRING_LENGTH..=MAX_STRING_LENGTH).contains(&length) {
            found.push(FoundString {
                offset, encoding: "ASCII",
                value: String::from_utf8_lossy(&bytes[first..cursor]).into_owned(),
            });
        }
    }
    found
}

fn scan_utf16le(bytes: &[u8], start: u64, owned_from: u64, owned_until: u64, limit: usize)
    -> Vec<FoundString> {
    let mut found = Vec::new();
    let mut cursor = usize::from(start % 2 != 0);
    while cursor + 1 < bytes.len() && found.len() < limit {
        if !printable(bytes[cursor]) || bytes[cursor + 1] != 0 {
            cursor += 2; continue;
        }
        let first = cursor;
        while cursor + 1 < bytes.len() && printable(bytes[cursor]) && bytes[cursor + 1] == 0 {
            cursor += 2;
        }
        let count = (cursor - first) / 2;
        let offset = start + first as u64;
        if offset >= owned_from && offset < owned_until &&
            (MIN_STRING_LENGTH..=MAX_STRING_LENGTH).contains(&count) {
            let value = bytes[first..cursor].chunks_exact(2).map(|pair| pair[0] as char).collect();
            found.push(FoundString { offset, encoding: "UTF-16LE", value });
        }
    }
    found
}

fn scan_window(bytes: &[u8], start: u64, owned_from: u64, owned_until: u64, limit: usize)
    -> Vec<FoundString> {
    let workers = thread::available_parallelism().map(|v| v.get()).unwrap_or(1)
        .min(WORKER_LIMIT).min(bytes.len());
    let mut result = if workers <= 1 || bytes.len() < 1024 * 1024 {
        let skip = start < owned_from && !bytes.is_empty() && printable(bytes[0]);
        scan_ascii(bytes, start, owned_from, owned_until, limit, skip)
    } else {
        let size = bytes.len().div_ceil(workers);
        thread::scope(|scope| {
            let mut jobs = Vec::new();
            for worker in 0..workers {
                let offset = worker * size;
                if offset >= bytes.len() { break; }
                let end = (offset + size).min(bytes.len());
                let lookahead = (end + MAX_STRING_LENGTH + 1).min(bytes.len());
                let slice = &bytes[offset..lookahead];
                let absolute = start + offset as u64;
                let owned_end = (start + end as u64).min(owned_until);
                let skip = (offset > 0 && printable(bytes[offset - 1]))
                    || (offset == 0 && start < owned_from && printable(bytes[0]));
                jobs.push(scope.spawn(move || scan_ascii(
                    slice, absolute, owned_from, owned_end, limit, skip
                )));
            }
            let mut merged = Vec::new();
            for job in jobs { if let Ok(mut values) = job.join() { merged.append(&mut values); } }
            merged
        })
    };
    let remaining = limit.saturating_sub(result.len());
    if remaining > 0 {
        result.extend(scan_utf16le(bytes, start, owned_from, owned_until, remaining));
    }
    result.sort_by_key(|item| item.offset);
    result.dedup_by(|a, b| a.offset == b.offset);
    result.truncate(limit);
    result
}

pub(crate) fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '), c => out.push(c),
        }
    }
    out
}
fn error_json(message: &str) -> String {
    let cancelled = message == "Operation cancelled";
    format!("{{\"engine\":\"Rust native engine\",\"scannedBytes\":0,\"truncated\":false,\"cancelled\":{},\"error\":\"{}\",\"strings\":[]}}",
        if cancelled { "true" } else { "false" }, json_escape(message))
}

fn scan_is_truncated(scanned: u64, initial_file_size: u64, final_file_size: u64, result_limit_reached: bool) -> bool {
    scanned < initial_file_size || scanned < final_file_size || result_limit_reached
}

fn scan_file<C, P>(path: PathBuf, max_results: usize, mut is_cancelled: C, mut progress: P)
    -> Result<String, String>
where C: FnMut() -> bool, P: FnMut(u64, u64) {
    let mut file = File::open(&path).map_err(|e| format!("Unable to open file: {e}"))?;
    let file_size = file.metadata().map_err(|e| format!("Unable to read file metadata: {e}"))?.len();
    let scan_limit = file_size.min(MAX_SCAN_BYTES);
    let result_limit = max_results.clamp(1, 10_000);
    let mut strings = Vec::new();
    let mut profile = ContentProfile::default();
    let mut scanned = 0u64;
    let mut data = Vec::with_capacity(CHUNK_BYTES + MAX_STRING_LENGTH * 2 + 4);
    let mut result_limit_reached = false;
    progress(0, scan_limit);
    while scanned < scan_limit && !result_limit_reached {
        if is_cancelled() { return Err("Operation cancelled".to_string()); }
        let owned_len = (scan_limit - scanned).min(CHUNK_BYTES as u64) as usize;
        let prefix = scanned.min(2) as usize;
        let read_start = scanned - prefix as u64;
        file.seek(SeekFrom::Start(read_start)).map_err(|e| format!("Unable to seek file: {e}"))?;
        data.clear();
        let target = prefix + owned_len + MAX_STRING_LENGTH * 2 + 2;
        data.resize(target, 0);
        let mut filled = 0usize;
        while filled < target {
            let count = file.read(&mut data[filled..]).map_err(|e| format!("Unable to read file: {e}"))?;
            if count == 0 { break; }
            filled += count;
        }
        data.truncate(filled);
        let owned_end = (prefix + owned_len).min(data.len());
        let owned_bytes = owned_end.saturating_sub(prefix);
        if owned_bytes == 0 { break; }
        profile.add(&data[prefix..prefix + owned_bytes]);
        strings.extend(scan_window(&data, read_start, scanned, scanned + owned_bytes as u64,
            result_limit.saturating_sub(strings.len())));
        scanned += owned_bytes as u64;
        result_limit_reached = strings.len() >= result_limit;
        progress(scanned, scan_limit);
        if is_cancelled() { return Err("Operation cancelled".to_string()); }
    }
    let final_file_size = file.metadata()
        .map_err(|e| format!("Unable to recheck file metadata: {e}"))?
        .len();
    let truncated = scan_is_truncated(scanned, file_size, final_file_size, result_limit_reached);
    let mut json = String::with_capacity(strings.iter().map(|s| s.value.len() + 80).sum::<usize>() + 160);
    json.push_str("{\"engine\":\"Rust native engine\",\"scannedBytes\":");
    json.push_str(&scanned.to_string());
    json.push_str(",\"truncated\":");
    json.push_str(if truncated { "true" } else { "false" });
    json.push_str(",\"cancelled\":false,\"profile\":{");
    json.push_str("\"sampledBytes\":"); json.push_str(&profile.sampled.to_string());
    json.push_str(",\"shannonEntropyBits\":"); json.push_str(&profile.entropy_bits().to_string());
    json.push_str(",\"printablePercent\":"); json.push_str(&ContentProfile::percent(profile.printable, profile.sampled).to_string());
    json.push_str(",\"zeroBytePercent\":"); json.push_str(&ContentProfile::percent(profile.zero, profile.sampled).to_string());
    json.push_str("},\"strings\":[");
    for (i, item) in strings.iter().enumerate() {
        if i > 0 { json.push(','); }
        json.push_str("{\"offset\":"); json.push_str(&item.offset.to_string());
        json.push_str(",\"encoding\":\""); json.push_str(item.encoding);
        json.push_str("\",\"value\":\""); json.push_str(&json_escape(&item.value)); json.push_str("\"}");
    }
    json.push_str("]}");
    Ok(json)
}

type CancelCallback = unsafe extern "C" fn(*mut c_void) -> u8;
type ProgressCallback = unsafe extern "C" fn(u64, u64, *mut c_void);

#[no_mangle]
pub unsafe extern "C" fn umveil_extract_ascii_strings_controlled(
    path: *const u16, path_length: usize, max_results: usize,
    cancel_callback: Option<CancelCallback>, progress_callback: Option<ProgressCallback>,
    user_data: *mut c_void) -> *mut c_char {
    if path.is_null() || path_length == 0 || path_length > 32_768 {
        return CString::new(error_json("Invalid file path.")).unwrap().into_raw();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let units = unsafe { slice::from_raw_parts(path, path_length) };
        let text = String::from_utf16(units).map_err(|_| "The path is not valid UTF-16.".to_string())?;
        scan_file(PathBuf::from(text), max_results,
            || cancel_callback.is_some_and(|cb| unsafe { cb(user_data) != 0 }),
            |done,total| { if let Some(cb)=progress_callback { unsafe { cb(done,total,user_data); } } })
    }));
    let json = match result {
        Ok(Ok(json)) => json, Ok(Err(error)) => error_json(&error),
        Err(_) => error_json("Native string scanner encountered an internal error."),
    };
    CString::new(json).unwrap_or_else(|_| CString::new(error_json("Native scanner returned invalid JSON.")).unwrap()).into_raw()
}

#[no_mangle]
pub unsafe extern "C" fn umveil_extract_ascii_strings(
    path: *const u16, path_length: usize, max_results: usize) -> *mut c_char {
    unsafe { umveil_extract_ascii_strings_controlled(path,path_length,max_results,None,None,std::ptr::null_mut()) }
}
#[no_mangle]
pub extern "C" fn umveil_native_version() -> u32 { 1_003 }
#[no_mangle]
pub unsafe extern "C" fn umveil_free_string(value: *mut c_char) {
    if !value.is_null() { let _ = unsafe { CString::from_raw(value) }; }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_ascii_strings_and_offsets() {
        let data=b"\0MZ\0hello world\0this is a second string\0";
        let result=scan_window(data,0,0,data.len() as u64,20);
        assert_eq!(result.len(),2); assert_eq!(result[0].value,"hello world");
        assert_eq!(result[0].offset,4); assert_eq!(result[1].value,"this is a second string");
    }
    #[test]
    fn extracts_utf16le_strings_and_offsets() {
        let marker="Windows UTF16 marker";
        let mut data=vec![0u8;4];
        for unit in marker.encode_utf16(){data.extend_from_slice(&unit.to_le_bytes());}
        data.extend_from_slice(&[0,0]);
        let result=scan_window(&data,0,0,data.len() as u64,20);
        let found=result.iter().find(|s|s.value==marker).unwrap();
        assert_eq!(found.encoding,"UTF-16LE"); assert_eq!(found.offset,4);
    }
    #[test]
    fn preserves_ascii_chunk_boundary_and_offsets() {
        let mut data=vec![0u8;CHUNK_BYTES+MAX_STRING_LENGTH+1];
        let marker=b"crosses chunk boundary"; let start=CHUNK_BYTES-7;
        data[start..start+marker.len()].copy_from_slice(marker);
        let first=scan_window(&data[..CHUNK_BYTES+MAX_STRING_LENGTH+1],0,0,CHUNK_BYTES as u64,20);
        let second=scan_window(&data[CHUNK_BYTES-2..],(CHUNK_BYTES-2) as u64,CHUNK_BYTES as u64,data.len() as u64,20);
        let mut both=first; both.extend(second);
        assert_eq!(both.iter().filter(|s|s.value=="crosses chunk boundary").count(),1);
        assert_eq!(both.iter().find(|s|s.value=="crosses chunk boundary").unwrap().offset,start as u64);
    }
    #[test]
    fn preserves_utf16le_chunk_boundary_and_offsets() {
        let marker = "crosses UTF-16LE chunk boundary";
        let units: Vec<u16> = marker.encode_utf16().collect();
        let start = CHUNK_BYTES - 8;
        let mut data = vec![0u8; CHUNK_BYTES + units.len() * 2 + 4];
        for (index, unit) in units.iter().enumerate() {
            let offset = start + index * 2;
            data[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        }

        let first_length = (CHUNK_BYTES + MAX_STRING_LENGTH * 2 + 2).min(data.len());
        let first = scan_window(&data[..first_length], 0, 0, CHUNK_BYTES as u64, 20);
        let second = scan_window(
            &data[CHUNK_BYTES - 2..],
            (CHUNK_BYTES - 2) as u64,
            CHUNK_BYTES as u64,
            data.len() as u64,
            20,
        );
        let mut both = first;
        both.extend(second);

        let matches: Vec<&FoundString> = both.iter()
            .filter(|item| item.value == marker)
            .collect();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].encoding, "UTF-16LE");
        assert_eq!(matches[0].offset, start as u64);
    }

    #[test]
    fn scans_streamed_file_across_chunk_boundary() {
        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};
        let unique=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path=std::env::temp_dir().join(format!("umveil-stream-test-{}-{unique}.bin",std::process::id()));
        let marker=b"streamed boundary marker";
        let offset=CHUNK_BYTES-9;
        let mut data=vec![0u8;CHUNK_BYTES+1024];
        data[offset..offset+marker.len()].copy_from_slice(marker);
        let mut file=File::create(&path).unwrap();file.write_all(&data).unwrap();drop(file);
        let json=scan_file(path.clone(),100,||false,|_,_|{}).unwrap();
        let _=std::fs::remove_file(&path);
        assert!(json.contains("\"value\":\"streamed boundary marker\""));
        assert!(json.contains(&format!("\"offset\":{offset}")));
        assert!(json.contains(&format!("\"scannedBytes\":{}",data.len())));
    }
    #[test]
    fn reports_truncation_when_file_grows_during_scan() {
        assert!(!scan_is_truncated(100, 100, 100, false));
        assert!(scan_is_truncated(100, 100, 120, false));
        assert!(scan_is_truncated(90, 100, 80, false));
        assert!(scan_is_truncated(100, 100, 100, true));
    }

    #[test]
    fn cancellation_is_checked_between_windows() {
        use std::io::Write;
        let path=std::env::temp_dir().join(format!("umveil-cancel-test-{}.bin",std::process::id()));
        let mut file=File::create(&path).unwrap(); file.write_all(&vec![0u8;CHUNK_BYTES+16]).unwrap(); drop(file);
        let result=scan_file(path.clone(),100,||true,|_,_|{}); let _=std::fs::remove_file(&path);
        assert_eq!(result.unwrap_err(),"Operation cancelled");
    }
    #[test]
    fn profile_calculates_entropy_and_byte_ratios() {
        let mut profile = ContentProfile::default();
        profile.add(&[0, 0, 255, 255]);
        assert_eq!(profile.sampled, 4);
        assert!((profile.entropy_bits() - 1.0).abs() < 0.0001);
        assert_eq!(ContentProfile::percent(profile.zero, profile.sampled), 50.0);
        assert_eq!(ContentProfile::percent(profile.printable, profile.sampled), 0.0);
    }
    #[test]
    fn json_escapes_quotes_and_backslashes(){assert_eq!(json_escape("a\"b\\c"),"a\\\"b\\\\c");}
}