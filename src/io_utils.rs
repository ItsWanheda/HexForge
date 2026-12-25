use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Open an input file for read-only access and retain its path in any error.
pub fn open_read(path: &Path) -> io::Result<File> {
    File::open(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot open '{}': {error}", path.display()),
        )
    })
}

/// Read once, retrying interruptions as required by the Read contract.
pub fn read_retry<R: Read + ?Sized>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

/// Fill as much of the buffer as possible, stopping only at EOF or when it is full.
pub fn read_up_to<R: Read + ?Sized>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match read_retry(reader, &mut buffer[filled..])? {
            0 => break,
            count => filled += count,
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::{read_retry, read_up_to};
    use std::io::{self, Cursor, Read};

    struct InterruptedOnce {
        interrupted: bool,
        inner: Cursor<Vec<u8>>,
    }

    impl Read for InterruptedOnce {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.inner.read(buffer)
        }
    }

    #[test]
    fn retries_interrupted_reads() {
        let mut reader = InterruptedOnce {
            interrupted: false,
            inner: Cursor::new(b"abc".to_vec()),
        };
        let mut buffer = [0; 3];
        assert_eq!(read_retry(&mut reader, &mut buffer).unwrap(), 3);
        assert_eq!(&buffer, b"abc");
    }

    #[test]
    fn fills_short_reads_until_full_or_eof() {
        let mut reader = Cursor::new(b"abcde".to_vec());
        let mut buffer = [0; 4];
        assert_eq!(read_up_to(&mut reader, &mut buffer).unwrap(), 4);
        assert_eq!(&buffer, b"abcd");
        assert_eq!(read_up_to(&mut reader, &mut buffer).unwrap(), 1);
        assert_eq!(&buffer[..1], b"e");
    }

    struct ShortReader {
        inner: Cursor<Vec<u8>>,
    }

    impl Read for ShortReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = buffer.len().min(2);
            self.inner.read(&mut buffer[..count])
        }
    }

    #[test]
    fn fills_across_repeated_short_reads() {
        let mut reader = ShortReader {
            inner: Cursor::new(b"abcdef".to_vec()),
        };
        let mut buffer = [0; 5];
        assert_eq!(read_up_to(&mut reader, &mut buffer).unwrap(), 5);
        assert_eq!(&buffer, b"abcde");
    }

    #[test]
    fn handles_empty_buffers() {
        let mut reader = Cursor::new(b"data".to_vec());
        assert_eq!(read_up_to(&mut reader, &mut []).unwrap(), 0);
    }
}
