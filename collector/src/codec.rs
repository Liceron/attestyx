//! Body encoding helpers. The proxy forwards bytes verbatim; only the copy
//! we store is decoded (so a decoding bug can never corrupt agent traffic).

use std::io::Read;

use anyhow::Result;

/// Decode a body according to its `content-encoding`. Unknown or failed
/// encodings return the original bytes unchanged.
pub fn decode(encoding: Option<&str>, body: &[u8]) -> Vec<u8> {
    let Some(enc) = encoding.map(|e| e.trim().to_ascii_lowercase()) else {
        return body.to_vec();
    };
    let result = match enc.as_str() {
        "" | "identity" => return body.to_vec(),
        "gzip" | "x-gzip" => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(body).read_to_end(&mut out).map(|_| out)
        }
        "deflate" => {
            let mut out = Vec::new();
            flate2::read::ZlibDecoder::new(body).read_to_end(&mut out).map(|_| out)
        }
        "zstd" => zstd::stream::decode_all(body),
        other => {
            tracing::debug!("stored body left encoded: unsupported content-encoding {other}");
            return body.to_vec();
        }
    };
    result.unwrap_or_else(|e| {
        tracing::debug!("could not decode {enc} body: {e}");
        body.to_vec()
    })
}

/// Compress for storage.
pub fn pack(data: &[u8]) -> Result<Vec<u8>> {
    Ok(zstd::stream::encode_all(data, 3)?)
}

/// Reverse of [`pack`].
pub fn unpack(data: &[u8]) -> Vec<u8> {
    zstd::stream::decode_all(data).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn gzip_and_zstd_roundtrip() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"hello").unwrap();
        assert_eq!(decode(Some("gzip"), &gz.finish().unwrap()), b"hello");
        let z = zstd::stream::encode_all(&b"world"[..], 1).unwrap();
        assert_eq!(decode(Some("zstd"), &z), b"world");
        assert_eq!(decode(Some("br"), b"raw"), b"raw");
        assert_eq!(unpack(&pack(b"abc").unwrap()), b"abc");
    }
}
