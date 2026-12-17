use std::ffi::{c_char, CString};
use std::fs::File;
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::slice;
use std::thread;

const MAX_SCAN_BYTES: usize = 64 * 1024 * 1024;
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
    owned_until: u64,
    result_limit: usize,
    skip_leading_continuation: bool,
) -> Vec<FoundString> {
    let mut found = Vec::new();
    let mut cursor = 0usize;

    // A worker must not mistake the tail of a string owned by the previous
    // worker for a new string beginning at its own first byte.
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

        if absolute_offset < owned_until && (MIN_STRING_LENGTH..=MAX_STRING_LENGTH).contains(&length) {
            found.push(FoundString {
                offset: absolute_offset,
                value: String::from_utf8_lossy(&bytes[start..cursor]).into_owned(),
            });
        }
    }

    found
}

fn scan_bytes(bytes: &[u8], result_limit: usize) -> Vec<FoundString> {
    if bytes.is_empty() {
        return Vec::new();
    }

    let workers = thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .min(WORKER_LIMIT)
        .min(bytes.len());

    if workers <= 1 || bytes.len() < 1024 * 1024 {
        return scan_partition(bytes, 0, bytes.len() as u64, result_limit, false);
    }

    let chunk_size = bytes.len().div_ceil(workers);
    let mut all = thread::scope(|scope| {
        let mut handles = Vec::new();

        for worker in 0..workers {
            let start = worker * chunk_size;
            if start >= bytes.len() {
                break;
            }
            let owned_end = (start + chunk_size).min(bytes.len());
            let scan_end = (owned_end + MAX_STRING_LENGTH + 1).min(bytes.len());
            let slice = &bytes[start..scan_end];
            let skip_leading_continuation = start > 0 && is_printable_ascii(bytes[start - 1]);
            handles.push(scope.spawn(move || scan_partition(
                slice, start as u64, owned_end as u64, result_limit, skip_leading_continuation
            )));
        }

        let mut merged = Vec::new();
        for handle in handles {
            if let Ok(mut items) = handle.join() {
                merged.append(&mut items);
            }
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
    format!(
        "{{\"engine\":\"Rust native engine\",\"scannedBytes\":0,\"truncated\":false,\"error\":\"{}\",\"strings\":[]}}",
        json_escape(message)
    )
}

fn scan_file(path: PathBuf, max_results: usize) -> Result<String, String> {
    let mut file = File::open(&path).map_err(|error| format!("Unable to open file: {error}"))?;
    let file_size = file.metadata()
        .map_err(|error| format!("Unable to read file metadata: {error}"))?.len();

    let mut data = Vec::with_capacity(file_size.min(MAX_SCAN_BYTES as u64) as usize);
    file.by_ref().take(MAX_SCAN_BYTES as u64).read_to_end(&mut data)
        .map_err(|error| format!("Unable to read file: {error}"))?;

    let result_limit = max_results.clamp(1, 10_000);
    let strings = scan_bytes(&data, result_limit);
    let truncated = file_size > data.len() as u64 || strings.len() >= result_limit;

    let mut json = String::with_capacity(strings.iter().map(|item| item.value.len() + 64).sum::<usize>() + 128);
    json.push_str("{\"engine\":\"Rust native engine\",\"scannedBytes\":");
    json.push_str(&data.len().to_string());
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
pub unsafe extern "C" fn umveil_extract_ascii_strings(
    path: *const u16,
    path_length: usize,
    max_results: usize,
) -> *mut c_char {
    if path.is_null() || path_length == 0 || path_length > 32_768 {
        return CString::new(error_json("Invalid file path.")).expect("valid JSON").into_raw();
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let units = unsafe { slice::from_raw_parts(path, path_length) };
        let path_text = String::from_utf16(units)
            .map_err(|_| "The path is not valid UTF-16.".to_string())?;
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
pub extern "C" fn umveil_native_version() -> u32 {
    1_000
}

#[no_mangle]
pub unsafe extern "C" fn umveil_free_string(value: *mut c_char) {
    if !value.is_null() {
        let _ = unsafe { CString::from_raw(value) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ascii_strings_and_offsets() {
        let data = b"\x00MZ\x00hello world\x00this is a second string\x00";
        let result = scan_bytes(data, 20);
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
        let result = scan_bytes(&data, 20);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].value, "valid string");
    }

    #[test]
    fn does_not_duplicate_a_string_split_at_a_worker_boundary() {
        let mut data = vec![0u8; 1024];
        data[500..523].copy_from_slice(b"crosses worker boundary");
        data[600..621].copy_from_slice(b"other distinct string");

        let mut left = scan_partition(&data[..1024], 0, 512, 10, false);
        let right = scan_partition(&data[512..], 512, 1024, 10, true);
        left.extend(right);

        assert_eq!(
            left.iter().filter(|item| item.value == "crosses worker boundary").count(),
            1
        );
        assert!(left.iter().any(|item| item.value == "other distinct string"));
        assert!(!left.iter().any(|item| item.value == "worker boundary"));
    }

    #[test]
    fn enforces_result_limit() {
        let data = b"\x00first string\x00second string\x00third string\x00";
        let result = scan_bytes(data, 2);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].value, "first string");
        assert_eq!(result[1].value, "second string");
    }

    #[test]
    fn json_escapes_quotes_and_backslashes() {
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
    }
}
