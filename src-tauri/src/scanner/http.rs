use reqwest::Response;
use serde::de::DeserializeOwned;
use std::fmt;

/// Errors returned when reading an HTTP response body with a strict byte cap.
#[derive(Debug)]
pub enum BoundedReadError {
    /// The response advertised a `Content-Length` larger than the configured `max_bytes`.
    ContentLengthExceeded {
        content_length: u64,
        max_bytes: usize,
    },
    /// The streamed (possibly decompressed) body exceeded `max_bytes` where truncation is not allowed.
    StreamLimitExceeded { max_bytes: usize },
    /// Underlying HTTP transport or decompression error while streaming chunks.
    Transport(reqwest::Error),
    /// Failed to deserialize a bounded response body as JSON.
    Json(serde_json::Error),
}

impl fmt::Display for BoundedReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContentLengthExceeded {
                content_length,
                max_bytes,
            } => write!(
                f,
                "Response Content-Length ({} bytes) exceeds limit of {} bytes",
                content_length, max_bytes
            ),
            Self::StreamLimitExceeded { max_bytes } => {
                write!(f, "Response stream exceeded limit of {} bytes", max_bytes)
            }
            Self::Transport(err) => write!(f, "HTTP response stream error: {}", err),
            Self::Json(err) => write!(f, "JSON deserialization error: {}", err),
        }
    }
}

impl std::error::Error for BoundedReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::ContentLengthExceeded { .. } | Self::StreamLimitExceeded { .. } => None,
        }
    }
}

/// Internal streaming reader that enforces both a `Content-Length` pre-check
/// and a hard cap on decompressed bytes yielded by `response.chunk().await`.
/// Returns `(bytes, truncated)`.
async fn read_bounded_bytes_inner(
    mut response: Response,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), BoundedReadError> {
    if let Some(content_length) = response.content_length() {
        if content_length > max_bytes as u64 {
            return Err(BoundedReadError::ContentLengthExceeded {
                content_length,
                max_bytes,
            });
        }
    }

    if max_bytes == 0 {
        return Ok((Vec::new(), false));
    }

    // Cap initial allocation so a spoofed Content-Length near max_bytes cannot cause large upfront allocation.
    let initial_cap = response
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .unwrap_or(0)
        .min(max_bytes)
        .min(64 * 1024);
    let mut buf = Vec::with_capacity(initial_cap);
    let mut truncated = false;

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(BoundedReadError::Transport)?
    {
        if buf.len() >= max_bytes {
            if !chunk.is_empty() {
                truncated = true;
            }
            break;
        }

        let remaining = max_bytes - buf.len();
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }

        buf.extend_from_slice(&chunk);
        if buf.len() == max_bytes {
            // Stop immediately once the cap is reached so the underlying stream is dropped.
            break;
        }
    }

    Ok((buf, truncated))
}

/// Reads an HTTP response body into memory, enforcing a `Content-Length` pre-check
/// and a hard streaming cap of `max_bytes` on decompressed bytes.
pub async fn read_bounded_bytes(
    response: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    let (bytes, _truncated) = read_bounded_bytes_inner(response, max_bytes).await?;
    Ok(bytes)
}

/// Reads an HTTP response body as UTF-8 text (lossy on invalid sequences),
/// enforcing a `Content-Length` pre-check and a hard streaming cap of `max_bytes`.
pub async fn read_bounded_text(
    response: Response,
    max_bytes: usize,
) -> Result<String, BoundedReadError> {
    let bytes = read_bounded_bytes(response, max_bytes).await?;
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()))
}

/// Reads an HTTP response body up to `max_bytes` and parses it as JSON via `serde_json::from_slice`.
/// Rejects responses whose `Content-Length` or streamed body exceeds `max_bytes`.
pub async fn read_bounded_json<T: DeserializeOwned>(
    response: Response,
    max_bytes: usize,
) -> Result<T, BoundedReadError> {
    let (bytes, truncated) = read_bounded_bytes_inner(response, max_bytes).await?;
    if truncated {
        return Err(BoundedReadError::StreamLimitExceeded { max_bytes });
    }
    serde_json::from_slice(&bytes).map_err(BoundedReadError::Json)
}

#[cfg(test)]
pub(crate) mod test_utils {
    /// Generates a valid RFC 1952 gzip payload containing `prefix` (ASCII bytes only)
    /// followed by `repeat_count` copies of `repeat_byte` (ASCII byte), using fixed-Huffman
    /// DEFLATE back-references for high compression ratios (~160x).
    pub(crate) fn build_high_ratio_gzip(
        prefix: &[u8],
        repeat_byte: u8,
        repeat_count: usize,
    ) -> Vec<u8> {
        assert!(prefix.iter().all(|&b| b <= 143));
        assert!(repeat_byte <= 143);

        struct BitWriter {
            bytes: Vec<u8>,
            cur: u8,
            bit_pos: u8,
        }

        impl BitWriter {
            fn new() -> Self {
                Self {
                    bytes: Vec::new(),
                    cur: 0,
                    bit_pos: 0,
                }
            }

            fn write_bits_lsb(&mut self, val: u32, count: u8) {
                for i in 0..count {
                    let bit = ((val >> i) & 1) as u8;
                    self.cur |= bit << self.bit_pos;
                    self.bit_pos += 1;
                    if self.bit_pos == 8 {
                        self.bytes.push(self.cur);
                        self.cur = 0;
                        self.bit_pos = 0;
                    }
                }
            }

            fn write_bits_msb(&mut self, val: u32, count: u8) {
                for i in (0..count).rev() {
                    let bit = ((val >> i) & 1) as u8;
                    self.cur |= bit << self.bit_pos;
                    self.bit_pos += 1;
                    if self.bit_pos == 8 {
                        self.bytes.push(self.cur);
                        self.cur = 0;
                        self.bit_pos = 0;
                    }
                }
            }

            fn finish(mut self) -> Vec<u8> {
                if self.bit_pos > 0 {
                    self.bytes.push(self.cur);
                }
                self.bytes
            }
        }

        fn crc32_update(mut crc: u32, byte: u8) -> u32 {
            crc ^= byte as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
            crc
        }

        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in prefix {
            crc = crc32_update(crc, b);
        }
        for _ in 0..repeat_count {
            crc = crc32_update(crc, repeat_byte);
        }
        crc = !crc;

        let mut bw = BitWriter::new();
        // BFINAL = 1 (1 bit), BTYPE = 01 fixed Huffman (2 bits)
        bw.write_bits_lsb(1, 1);
        bw.write_bits_lsb(1, 2);

        // Emit prefix literals (0..=143 -> 8-bit fixed code 0x30 + b, MSB-first)
        for &b in prefix {
            bw.write_bits_msb(0x30 + b as u32, 8);
        }

        if repeat_count > 0 {
            // Emit first repeat_byte as literal
            bw.write_bits_msb(0x30 + repeat_byte as u32, 8);
            let mut remaining = repeat_count - 1;
            // Length 258 (code 285 -> 8-bit fixed code 0b11000101 = 0xC5), distance 1 (5-bit code 0)
            while remaining >= 258 {
                bw.write_bits_msb(0xC5, 8);
                bw.write_bits_msb(0, 5);
                remaining -= 258;
            }
            for _ in 0..remaining {
                bw.write_bits_msb(0x30 + repeat_byte as u32, 8);
            }
        }

        // End-of-block symbol 256 (7-bit fixed code 0b0000000)
        bw.write_bits_msb(0, 7);
        let deflate_data = bw.finish();

        let total_uncompressed = prefix.len() + repeat_count;
        let mut out = Vec::with_capacity(10 + deflate_data.len() + 8);
        // RFC 1952 GZIP header
        out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
        out.extend_from_slice(&deflate_data);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(total_uncompressed as u32).to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_utils::build_high_ratio_gzip;
    use super::*;
    use serde::Deserialize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Debug, Deserialize, PartialEq)]
    struct SampleJson {
        status: String,
    }

    async fn spawn_mock_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let gzip_payload = std::sync::Arc::new(build_high_ratio_gzip(
                b"GZIP_PREFIX:",
                b'A',
                8 * 1024 * 1024,
            ));

            while let Ok((mut socket, _)) = listener.accept().await {
                let gzip_payload = gzip_payload.clone();
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 2048];
                    let n = socket.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");

                    match path {
                        "/plain-50mb" => {
                            let total: usize = 50 * 1024 * 1024;
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                total
                            );
                            if socket.write_all(header.as_bytes()).await.is_err() {
                                return;
                            }
                            let chunk = vec![b'X'; 16 * 1024];
                            let mut sent = 0;
                            while sent < total {
                                let to_send = (total - sent).min(chunk.len());
                                if socket.write_all(&chunk[..to_send]).await.is_err() {
                                    break;
                                }
                                sent += to_send;
                            }
                        }
                        "/chunked-50mb" => {
                            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            if socket.write_all(header.as_bytes()).await.is_err() {
                                return;
                            }
                            let chunk_data = vec![b'Y'; 16 * 1024];
                            let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
                            let total: usize = 50 * 1024 * 1024;
                            let mut sent = 0;
                            while sent < total {
                                if socket.write_all(chunk_hdr.as_bytes()).await.is_err()
                                    || socket.write_all(&chunk_data).await.is_err()
                                    || socket.write_all(b"\r\n").await.is_err()
                                {
                                    return;
                                }
                                sent += chunk_data.len();
                            }
                            let _ = socket.write_all(b"0\r\n\r\n").await;
                        }
                        "/gzip-bomb" => {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                gzip_payload.len()
                            );
                            let _ = socket.write_all(header.as_bytes()).await;
                            let _ = socket.write_all(&gzip_payload).await;
                        }
                        "/json-ok" => {
                            let body = r#"{"status":"ok"}"#;
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = socket.write_all(header.as_bytes()).await;
                            let _ = socket.write_all(body.as_bytes()).await;
                        }
                        _ => {
                            let _ = socket
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        format!("http://{}", addr)
    }

    #[tokio::test]
    async fn test_content_length_precheck_rejects_50mb_plain() {
        let base = spawn_mock_server().await;
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{}/plain-50mb", base))
            .send()
            .await
            .unwrap();
        let err = read_bounded_bytes(resp, 64 * 1024).await.unwrap_err();
        assert!(matches!(
            err,
            BoundedReadError::ContentLengthExceeded {
                content_length: 52_428_800,
                max_bytes: 65_536
            }
        ));
    }

    #[tokio::test]
    async fn test_chunked_50mb_is_capped_at_limit() {
        let base = spawn_mock_server().await;
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{}/chunked-50mb", base))
            .send()
            .await
            .unwrap();
        let bytes = read_bounded_bytes(resp, 64 * 1024).await.unwrap();
        assert_eq!(bytes.len(), 64 * 1024);
        assert!(bytes.iter().all(|&b| b == b'Y'));
    }

    #[tokio::test]
    async fn test_high_ratio_gzip_is_capped_at_decompressed_limit() {
        let base = spawn_mock_server().await;
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{}/gzip-bomb", base))
            .send()
            .await
            .unwrap();
        // Compressed size is ~52 KiB (< 64 KiB cap), decompressed size is 8 MiB
        assert!(resp.content_length().unwrap_or(0) < 64 * 1024);
        let text = read_bounded_text(resp, 64 * 1024).await.unwrap();
        assert_eq!(text.len(), 64 * 1024);
        assert!(text.starts_with("GZIP_PREFIX:"));
    }

    #[tokio::test]
    async fn test_bounded_json_reads_valid_and_rejects_oversized() {
        let base = spawn_mock_server().await;
        let client = reqwest::Client::new();

        let ok_resp = client
            .get(format!("{}/json-ok", base))
            .send()
            .await
            .unwrap();
        let parsed: SampleJson = read_bounded_json(ok_resp, 1024).await.unwrap();
        assert_eq!(
            parsed,
            SampleJson {
                status: "ok".to_string()
            }
        );

        let oversized_resp = client
            .get(format!("{}/chunked-50mb", base))
            .send()
            .await
            .unwrap();
        let err = read_bounded_json::<SampleJson>(oversized_resp, 1024)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            BoundedReadError::StreamLimitExceeded { max_bytes: 1024 }
        ));
    }
}
