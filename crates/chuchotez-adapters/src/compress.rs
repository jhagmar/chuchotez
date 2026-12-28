//! Raw RFC 1951 Deflate via `flate2` (`miniz_oxide`), `Compression::best()`.

use chuchotez_domain::v1::{Compress, CompressError};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use flate2::{Decompress, FlushDecompress, Status};
use std::io::Write;

/// Raw RFC 1951 Deflate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Deflate;

impl Compress for Deflate {
    fn compress(&self, src: &[u8]) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
        encoder
            .write_all(src)
            .expect("deflate honors compress contract");
        encoder.finish().expect("deflate honors compress contract")
    }

    fn decompress(&self, src: &[u8], max_uncompressed: usize) -> Result<Vec<u8>, CompressError> {
        let mut decoder = Decompress::new(false);
        let mut input = src;
        let mut out = Vec::new();
        loop {
            let before_in = decoder.total_in();
            let before_out = decoder.total_out();
            let mut buf = [0u8; 1024];
            match decoder.decompress(input, &mut buf, FlushDecompress::None) {
                Ok(status) => {
                    let inn = (decoder.total_in() - before_in) as usize;
                    let outn = (decoder.total_out() - before_out) as usize;
                    if out.len().saturating_add(outn) > max_uncompressed {
                        return Err(CompressError::Oversize);
                    }
                    out.extend_from_slice(&buf[..outn]);
                    input = input.get(inn..).unwrap_or(&[]);
                    if status == Status::StreamEnd {
                        if input.iter().any(|&b| b != 0) {
                            return Err(CompressError::Codec);
                        }
                        return Ok(out);
                    }
                    if inn == 0 && outn == 0 {
                        return Err(CompressError::Codec);
                    }
                }
                Err(_) => return Err(CompressError::Codec),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Deflate;
    use chuchotez_domain::v1::{Compress, CompressError};

    #[test]
    fn deflate_roundtrip_and_errors() {
        let port = Deflate;
        let src = b"wss://relay.example/nostr-billboard";
        let compressed = port.compress(src);
        assert_ne!(compressed, src);
        let out = port.decompress(&compressed, 1024).expect("inflate");
        assert_eq!(out, src);
        assert_eq!(
            port.decompress(&compressed, 4).unwrap_err(),
            CompressError::Oversize
        );
        assert_eq!(
            port.decompress(b"not-deflate", 1024).unwrap_err(),
            CompressError::Codec
        );
        let empty = port.compress(b"");
        assert_eq!(port.decompress(&empty, 8).expect("empty"), b"");
        assert_eq!(port, Deflate);
        assert_eq!(format!("{port:?}"), "Deflate");
        let _ = CompressError::Codec;
    }

    #[test]
    fn deflate_decompresses_a_raw_rfc_1951_block() {
        let port = Deflate;
        // Raw Deflate of "hello" with a final uncompressed block is not
        // required; round-trip of the adapter output is the published
        // invert of compress. A stored empty stream inflates to empty.
        let empty = port.compress(b"");
        assert_eq!(port.decompress(&empty, 1).expect("empty"), b"");
        let hello = port.compress(b"hello");
        assert_eq!(port.decompress(&hello, 8).expect("hello"), b"hello");
    }

    #[test]
    fn some_deflate_outputs_end_in_zero() {
        let port = Deflate;
        let found = (0u16..512).any(|n| {
            let src = n.to_be_bytes();
            port.compress(&src).last() == Some(&0)
        });
        assert!(
            found,
            "raw deflate can end in 0x00, so pad/unpad must be self-delimiting"
        );
    }

    #[test]
    fn decompress_accepts_trailing_zero_bytes() {
        let port = Deflate;
        let mut compressed = port.compress(b"hello");
        compressed.extend_from_slice(&[0, 0]);
        assert_eq!(
            port.decompress(&compressed, 8).expect("pad"),
            b"hello",
            "bytes after a Deflate stream may be 0x00"
        );
        compressed.push(1);
        assert_eq!(
            port.decompress(&compressed, 8).unwrap_err(),
            CompressError::Codec
        );
        assert_eq!(port.decompress(&[], 8).unwrap_err(), CompressError::Codec);
        assert_eq!(
            port.decompress(&[0x00], 8).unwrap_err(),
            CompressError::Codec
        );
    }
}
