use crc32fast::Hasher as Crc32Hasher;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const BUFFER_SIZE: usize = 64 * 1024;

pub fn run(path: &Path) -> Result<(), Box<dyn Error>> {
    let mut file = File::open(path)?;
    let (size, crc32, sha256) = calculate(&mut file)?;
    println!("HexForge - Checksum Calculator");
    println!("File: {}", path.display());
    println!("Size: {size} bytes");
    println!("CRC32:  {crc32}");
    println!("SHA256: {sha256}");
    println!("Checksums identify content; they do not establish file authenticity by themselves.");
    Ok(())
}

fn calculate<R: Read>(reader: &mut R) -> std::io::Result<(u64, String, String)> {
    let mut crc = Crc32Hasher::new();
    let mut sha = Sha256::new();
    let mut buffer = [0_u8; BUFFER_SIZE];
    let mut size = 0_u64;

    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        crc.update(&buffer[..count]);
        sha.update(&buffer[..count]);
        size += count as u64;
    }

    let crc32 = format!("{:08X}", crc.finalize());
    let sha256 = format!("{:x}", sha.finalize());
    Ok((size, crc32, sha256))
}

#[cfg(test)]
mod tests {
    use super::calculate;

    #[test]
    fn calculates_known_checksums() {
        let (size, crc, sha) = calculate(&mut &b"123456789"[..]).unwrap();
        assert_eq!(size, 9);
        assert_eq!(crc, "CBF43926");
        assert_eq!(
            sha,
            "15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225"
        );
    }
}
