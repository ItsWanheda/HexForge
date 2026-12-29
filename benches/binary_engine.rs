use hexforge::binary::search_bytes;
use std::hint::black_box;
use std::io::Cursor;
use std::time::Instant;

const SAMPLE_BYTES: usize = 8 * 1024 * 1024;

fn measure(name: &str, data: &[u8], pattern: &[u8], rounds: usize) {
    let started = Instant::now();
    let mut total_matches = 0_u64;

    for _ in 0..rounds {
        let result = search_bytes(Cursor::new(black_box(data)), black_box(pattern), 0)
            .expect("search benchmark input is valid");
        total_matches = total_matches.saturating_add(result.total_matches);
        black_box(result.displayed_offsets);
    }

    let elapsed = started.elapsed();
    let scanned_mib = (data.len() as f64 * rounds as f64) / (1024.0 * 1024.0);
    let throughput = scanned_mib / elapsed.as_secs_f64().max(f64::MIN_POSITIVE);

    println!(
        "{name}: {scanned_mib:.1} MiB scanned in {elapsed:?} ({throughput:.1} MiB/s); {total_matches} matches"
    );
    black_box(total_matches);
}

fn main() {
    let short = [0xDE, 0xAD, 0xBE, 0xEF];
    let long = [
        0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x10, 0x20, 0x30,
        0x40,
    ];
    let mut sample = vec![0x41; SAMPLE_BYTES];
    sample[SAMPLE_BYTES - short.len()..].copy_from_slice(&short);
    measure("4-byte signature", &sample, &short, 8);

    sample[SAMPLE_BYTES - long.len()..].copy_from_slice(&long);
    measure("16-byte signature", &sample, &long, 8);
}
