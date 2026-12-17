use std::error::Error;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const MAX_SEGMENT_SIZE: usize = 16 * 1024 * 1024;
const MAX_RETAINED_SEGMENTS: usize = 1_000_000;

#[derive(Debug)]
struct Segment {
    offset: u64,
    length: usize,
    entropy: f64,
    zero_bytes: u64,
    printable_bytes: u64,
}

pub fn run(path: &Path, segment_size: usize, max_segments: usize) -> Result<(), Box<dyn Error>> {
    if segment_size == 0 || segment_size > MAX_SEGMENT_SIZE {
        return Err(format!("segment size must be between 1 and {MAX_SEGMENT_SIZE} bytes").into());
    }
    if max_segments > MAX_RETAINED_SEGMENTS {
        return Err(format!("maximum segments cannot exceed {MAX_RETAINED_SEGMENTS}").into());
    }

    let mut file = File::open(path)?;
    let file_size = file.metadata()?.len();
    let mut offset = 0_u64;
    let mut total_segments = 0_u64;
    let mut displayed = Vec::new();
    let mut buffer = vec![0_u8; segment_size];

    loop {
        let count = read_up_to(&mut file, &mut buffer)?;
        if count == 0 {
            break;
        }

        let mut frequencies = [0_u64; 256];
        let mut zero_bytes = 0_u64;
        let mut printable_bytes = 0_u64;
        for byte in &buffer[..count] {
            frequencies[*byte as usize] += 1;
            if *byte == 0 {
                zero_bytes += 1;
            }
            if byte.is_ascii_graphic() || *byte == b' ' {
                printable_bytes += 1;
            }
        }
        let entropy = frequencies
            .iter()
            .filter(|frequency| **frequency > 0)
            .map(|frequency| {
                let probability = *frequency as f64 / count as f64;
                -probability * probability.log2()
            })
            .sum::<f64>();

        total_segments += 1;
        if displayed.len() < max_segments {
            displayed.push(Segment {
                offset,
                length: count,
                entropy,
                zero_bytes,
                printable_bytes,
            });
        }
        offset += count as u64;
    }

    println!("HexForge - Offset Map");
    println!("File: {}", path.display());
    println!("Size: {file_size} bytes");
    println!("Segment size: {segment_size} bytes");
    println!("Segments: {total_segments}");
    println!("START            END              SIZE       ENTROPY   ZERO   PRINTABLE");
    for segment in &displayed {
        let end = segment.offset + segment.length as u64 - 1;
        let zero_percent = segment.zero_bytes as f64 / segment.length as f64 * 100.0;
        let printable_percent = segment.printable_bytes as f64 / segment.length as f64 * 100.0;
        println!(
            "0x{:012X}  0x{:012X}  {:>8}  {:>8.4}  {:>5.1}%  {:>8.1}%",
            segment.offset, end, segment.length, segment.entropy, zero_percent, printable_percent
        );
    }
    if total_segments > displayed.len() as u64 {
        println!(
            "Displayed {} of {total_segments} segments.",
            displayed.len()
        );
    }
    Ok(())
}

fn read_up_to<R: Read>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::read_up_to;

    #[test]
    fn reads_short_final_segment() {
        let mut reader = &b"abcde"[..];
        let mut buffer = [0; 4];
        assert_eq!(read_up_to(&mut reader, &mut buffer).unwrap(), 4);
        assert_eq!(read_up_to(&mut reader, &mut buffer).unwrap(), 1);
        assert_eq!(&buffer[..1], b"e");
    }
}
