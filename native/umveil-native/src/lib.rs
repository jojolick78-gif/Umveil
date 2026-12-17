use std::ffi::{c_char, CString};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::slice;
use std::thread;

const MAX_SCAN_BYTES: u64 = 50 * 1024 * 1024 * 1024;
const CHUNK_BYTES: usize = 8 * 1024 * 1024;
const MAX_STRING_LENGTH: usize = 512;
const MIN_STRING_LENGTH: usize = 5;
const WORKER_LIMIT: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FoundString {
    offset: u64,
    value: String,
}

fn is_printable_ascii(value: u8) -> bool {
    (0x20..=0x7e).contains(&value)
}

fn scan_partition(
    bytes: &[u8],
    absolute_start: u64,
    owned_from: u64,
    owned_until: u64,
    result_limit: usize,
    skip_leading_continuation: bool,
) -> Vec<FoundString> {
    let mut found = Vec::new();
    let mut cursor = 0usize;

    if skip_leading_continuation {
        while cursor < bytes.len() && is_printable_ascii(bytes[cursor]) {
            cursor += 1;
        }
    }

    while cursor < bytes.len() && found.len() < result_limit {
        if !is_printable_ascii(bytes[cursor]) {
            cursor += 1;
            continue;
        }

        let start = cursor;
        while cursor < bytes.len() && is_printable_ascii(bytes[cursor]) {
            cursor += 1;
        }

        let length = cursor - start;
        let absolute_offset = absolute_start + start as u64;
        if absolute_offset >= owned_from
            && absolute_offset < owned_until
            && (MIN_STRING_LENGTH..=MAX_STRING_LENGTH).contains(&length)
        {
            found.push(FoundString {
                offset: absolute_offset,
                value: String::from_utf8_lossy(&bytes[start..cursor]).into_owned(),
            });
        }
    }

    found
}

fn scan_bytes(bytes: &[u8], absolute_start: u64, owned_from: u64, owned_until: u64, result_limit: usize) -> Vec<FoundString> {
    if bytes.is_empty() || result_limit == 0 {
        return Vec::new();
    }

    let workers = thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .min(WORKER_LIMIT)
        .min(bytes.len());

    if workers <= 1 || bytes.len() < 1024 * 1024 {
        return scan_partition(bytes, absolute_start, owned_from, owned_until, result_limit, false);
    }

    let chunk_size = bytes.len().div_ceil(workers);
    let mut all = thread::scope(|scope| {
        let mut handles = Vec::new();
        for worker in 0..workers {
            let start = worker * chunk_size;
            if start >= bytes.len() { break; }
            let owned_end = (start + chunk_size).min(bytes.len());
            let scan_end = (owned_end + MAX_STRING_LENGTH + 1).min(bytes.len());
            let slice = &bytes[start..scan_end];
            let worker_start = absolute_start + start as u64;
            let worker_owned_from = owned_from;
            let worker_owned_until = (absolute_start + owned_end as u64).min(owned_until);
            let skip = start > 0 && is_printable_ascii(bytes[start - 1]);
            handles.push(scope.spawn(move || scan_partition(
                slice, worker_start, worker_owned_from, worker_owned_until, result_limit, skip
            )));
        }
        let mut merged = Vec::new();
        for handle in handles {
            if let Ok(mut items) = handle.join() { merged.append(&mut items); }
        }
        merged
    });

    all.sort_by_key(|item| item.offset);
    all.dedup_by(|left, right| left.offset == right.offset);
    all.truncate(result_limit);
    all
}

fn json_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 8);
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            value if value.is_control() => escaped.push(' '),
            value => escaped.push(value),
        }
    }
    escaped
}

fn error_json(message: &str) -> String {
    format!("{{\"engine\":\"Rust native engine\",\"scannedBytes\":0,\"truncated\":false,\"error\":\"{}\",\"strings\":[]}}", json_escape(message))
}

fn scan_file(path: PathBuf, max_results: usize) -> Result<String, String> {
    let mut file = File::open(&path).map_err(|error| format!("Unable to open file: {error}"))?;
    let file_size = file.metadata()
        .map_err(|error| format!("Unable to read file metadata: {error}"))?.len();
    let scan_limit = file_size.min(MAX_SCAN_BYTES);
    let result_limit = max_results.clamp(1, 10_000);
    let mut strings: Vec<FoundString> = Vec::new();
    let mut scanned = 0u64;
    let mut data = Vec::with_capacity(CHUNK_BYTES + MAX_STRING_LENGTH + 2);
    let mut result_limit_reached = false;

    while scanned < scan_limit && !result_limit_reached {
        let owned_len = (scan_limit - scanned).min(CHUNK_BYTES as u64) as usize;
        let read_start = scanned.saturating_sub(1);
        file.seek(SeekFrom::Start(read_start))
            .map_err(|error| format!("Unable to seek file: {error}"))?;
        data.clear();
        let target_len = (if scanned > 0 { 1 } else { 0 }) + owned_len + MAX_STRING_LENGTH + 1;
        data.resize(target_len, 0);
        let mut filled = 0usize;
        while filled < target_len {
            let read = file.read(&mut data[filled..])
                .map_err(|error| format!("Unable to read file: {error}"))?;
            if read == 0 { break; }
            filled += read;
        }
        data.truncate(filled);

        let prefix = usize::from(scanned > 0);
        let owned_end_in_data = (prefix + owned_len).min(data.len());
        let absolute_start = read_start;
        let found = scan_bytes(
            &data,
            absolute_start,
            scanned,
            scanned + (owned_end_in_data.saturating_sub(prefix)) as u64,
            result_limit.saturating_sub(strings.len()),
        );
        strings.extend(found);
        let owned_bytes = owned_end_in_data.saturating_sub(prefix);
        scanned += owned_bytes as u64;
        if strings.len() >= result_limit {
            result_limit_reached = true;
        }
        if owned_end_in_data == prefix { break; }
    }

    let truncated = scanned < file_size || result_limit_reached;
    let mut json = String::with_capacity(strings.iter().map(|item| item.value.len() + 64).sum::<usize>() + 128);
    json.push_str("{\"engine\":\"Rust native engine\",\"scannedBytes\":");
    json.push_str(&scanned.to_string());
    json.push_str(",\"truncated\":");
    json.push_str(if truncated { "true" } else { "false" });
    json.push_str(",\"strings\":[");
    for (index, item) in strings.iter().enumerate() {
        if index > 0 { json.push(','); }
        json.push_str("{\"offset\":");
        json.push_str(&item.offset.to_string());
        json.push_str(",\"encoding\":\"ASCII\",\"value\":\"");
        json.push_str(&json_escape(&item.value));
        json.push_str("\"}");
    }
    json.push_str("]}");
    Ok(json)
}

/// The caller passes a valid UTF-16 path and releases the returned JSON with umveil_free_string.
#[no_mangle]
pub unsafe extern "C" fn umveil_extract_ascii_strings(path: *const u16, path_length: usize, max_results: usize) -> *mut c_char {
    if path.is_null() || path_length == 0 || path_length > 32_768 {
        return CString::new(error_json("Invalid file path.")).expect("valid JSON").into_raw();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let units = unsafe { slice::from_raw_parts(path, path_length) };
        let path_text = String::from_utf16(units).map_err(|_| "The path is not valid UTF-16.".to_string())?;
        scan_file(PathBuf::from(path_text), max_results)
    }));
    let json = match result {
        Ok(Ok(json)) => json,
        Ok(Err(error)) => error_json(&error),
        Err(_) => error_json("Native string scanner encountered an internal error."),
    };
    CString::new(json)
        .unwrap_or_else(|_| CString::new(error_json("Native scanner returned invalid JSON.")).expect("valid JSON"))
        .into_raw()
}

#[no_mangle]
pub extern "C" fn umveil_native_version() -> u32 { 1_001 }

#[no_mangle]
pub unsafe extern "C" fn umveil_free_string(value: *mut c_char) {
    if !value.is_null() { let _ = unsafe { CString::from_raw(value) }; }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ascii_strings_and_offsets() {
        let data = b"\x00MZ\x00hello world\x00this is a second string\x00";
        let result = scan_bytes(data, 0, 0, data.len() as u64, 20);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].value, "hello world");
        assert_eq!(result[0].offset, 4);
        assert_eq!(result[1].value, "this is a second string");
    }

    #[test]
    fn ignores_short_and_overlong_runs() {
        let mut data = b"\x00no\x00".to_vec();
        data.extend(std::iter::repeat_n(b'A', MAX_STRING_LENGTH + 1));
        data.extend_from_slice(b"\x00valid string\x00");
        let result = scan_bytes(&data, 0, 0, data.len() as u64, 20);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].value, "valid string");
    }

    #[test]
    fn preserves_chunk_boundary_context_and_offsets() {
        let mut data = vec![0u8; CHUNK_BYTES + MAX_STRING_LENGTH + 1];
        let start = CHUNK_BYTES - 7;
        data[start..start + b"crosses chunk boundary".len()].copy_from_slice(b"crosses chunk boundary");
        let first = scan_partition(
            &data[..CHUNK_BYTES + MAX_STRING_LENGTH + 1],
            0,
            0,
            CHUNK_BYTES as u64,
            20,
            false,
        );
        let second = scan_partition(
            &data[CHUNK_BYTES..],
            CHUNK_BYTES as u64,
            CHUNK_BYTES as u64,
            data.len() as u64,
            20,
            true,
        );
        let mut combined = first;
        combined.extend(second);
        assert_eq!(combined.iter().filter(|item| item.value == "crosses chunk boundary").count(), 1);
        assert_eq!(combined.iter().find(|item| item.value == "crosses chunk boundary").unwrap().offset, start as u64);
    }

    #[test]
    fn scans_streamed_file_across_chunk_boundary() {
        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "umveil-stream-test-{}-{unique}.bin",
            std::process::id()
        ));

        let marker = b"streamed boundary marker";
        let marker_offset = CHUNK_BYTES - 9;
        let mut data = vec![0u8; CHUNK_BYTES + 1024];
        data[marker_offset..marker_offset + marker.len()].copy_from_slice(marker);

        let mut file = File::create(&path).unwrap();
        file.write_all(&data).unwrap();
        drop(file);

        let json = scan_file(path.clone(), 100).unwrap();
        let _ = std::fs::remove_file(&path);

        assert!(json.contains("\"value\":\"streamed boundary marker\""));
        assert!(json.contains(&format!("\"offset\":{marker_offset}")));
        assert!(json.contains(&format!("\"scannedBytes\":{}", data.len())));
    }

    #[test]
    fn enforces_result_limit() {
        let data = b"\x00first string\x00second string\x00third string\x00";
        let result = scan_bytes(data, 0, 0, data.len() as u64, 2);
        assert_eq!(result.len(), 2);
    }

    #[test]
    fn json_escapes_quotes_and_backslashes() {
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
    }
}
