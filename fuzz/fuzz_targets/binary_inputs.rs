#![no_main]

use hexforge::binary::{parse_binary_pattern, parse_hex_pattern, search_bytes};
use hexforge::formats::{elf, executable, macho, png, zip};
use std::io::Cursor;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let candidate = String::from_utf8_lossy(data);
    let _ = parse_hex_pattern(&candidate);
    let _ = parse_binary_pattern(&candidate);

    if let Ok(pattern) = parse_hex_pattern(&candidate) {
        let _ = search_bytes(data, &pattern, 32);
    }

    if let Some((&seed, haystack)) = data.split_first() {
        let pattern_length = (usize::from(seed) % 16) + 1;
        if haystack.len() >= pattern_length {
            let _ = search_bytes(haystack, &haystack[..pattern_length], 32);
        }
    }

    let _ = elf::inspect(data);
    let _ = macho::inspect(data);
    let _ = png::inspect(data);
    let _ = zip::inspect(data);

    let mut reader = Cursor::new(data);
    let prefix = &data[..data.len().min(64)];
    let _ = executable::inspect(&mut reader, prefix, data.len() as u64);
});
