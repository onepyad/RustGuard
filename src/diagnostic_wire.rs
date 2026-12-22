//! A bounded transport for sanitized diagnostic reports, negotiated in the sync reply.
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use miniz_oxide::{deflate::compress_to_vec_zlib, inflate::decompress_to_vec_zlib_with_limit};
use serde_json::{Value, json};
use std::io::Read;

pub const RAW_LIMIT: usize = 6 * 1024 * 1024;
pub const WIRE_LIMIT: usize = 768 * 1024;
const MAX_SYNC_RAW: usize = RAW_LIMIT + 2 * 1024 * 1024;

/// One binary gzip member for the entire sync, without a text wrapper.
pub fn gzip_sync(payload: &mut Value) -> std::io::Result<Vec<u8>> {
    loop {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::best());
        serde_json::to_writer(&mut gzip, payload)?;
        let bytes = gzip.finish()?;
        if bytes.len() <= WIRE_LIMIT {
            return Ok(bytes);
        }
        let report = &mut payload["diagnostic_report"]["report"];
        if let Some(lines) = report["lines"].as_array_mut().filter(|l| !l.is_empty()) {
            lines.drain(..lines.len().div_ceil(2));
            report["status"] = "partial".into();
            report["truncated"] = true.into();
        } else {
            return Err(std::io::Error::other("compressed sync exceeds limit"));
        }
    }
}

pub fn gunzip_sync(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() > WIRE_LIMIT {
        return None;
    }
    let mut decoder = GzDecoder::new(bytes);
    let mut raw = Vec::new();
    decoder
        .by_ref()
        .take(MAX_SYNC_RAW as u64 + 1)
        .read_to_end(&mut raw)
        .ok()?;
    (raw.len() <= MAX_SYNC_RAW && decoder.into_inner().is_empty()).then_some(raw)
}

pub fn encode(mut report: Value, limit: usize, compress: bool) -> Option<Value> {
    let limit = limit.min(if compress { WIRE_LIMIT } else { 192 * 1024 });
    loop {
        let bytes = serde_json::to_vec(&report).ok()?;
        if bytes.len() <= RAW_LIMIT {
            if compress {
                let packed = STANDARD.encode(compress_to_vec_zlib(&bytes, 4));
                if packed.len() + 16 <= limit {
                    return Some(json!({"zlib":packed}));
                }
            } else if bytes.len() <= limit {
                return Some(report);
            }
        }
        let lines = report["lines"].as_array_mut()?;
        if lines.is_empty() {
            return None;
        }
        lines.drain(..lines.len().div_ceil(2));
        report["truncated"] = true.into();
        report["status"] = "partial".into();
    }
}

pub fn decode(value: Value) -> Option<Value> {
    let Some(s) = value.get("zlib") else {
        return (value.to_string().len() <= 192 * 1024).then_some(value);
    };
    let s = s.as_str()?;
    if s.len() > WIRE_LIMIT {
        return None;
    }
    let data = STANDARD.decode(s).ok()?;
    let raw = decompress_to_vec_zlib_with_limit(&data, RAW_LIMIT).ok()?;
    serde_json::from_slice(&raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn gzip_integrity_and_bounds() {
        let mut obj = json!({"diagnostic_report":{"report":{"lines":["debug"]}}});
        let mut bytes = gzip_sync(&mut obj).unwrap();
        assert_eq!(&bytes[..2], &[0x1f, 0x8b]);
        assert_eq!(
            gunzip_sync(&bytes).unwrap(),
            serde_json::to_vec(&obj).unwrap()
        );
        bytes.push(1);
        assert!(gunzip_sync(&bytes).is_none());
        bytes.truncate(bytes.len() - 2);
        assert!(gunzip_sync(&bytes).is_none());
        let mut bomb = GzEncoder::new(Vec::new(), Compression::fast());
        bomb.write_all(&vec![0; MAX_SYNC_RAW + 1]).unwrap();
        assert!(gunzip_sync(&bomb.finish().unwrap()).is_none());
    }
    #[test]
    fn preserves_long_reports_and_handles_legacy_receivers() {
        let lines: Vec<_> = (0..21000)
            .map(|i| {
                format!("2026-12-22T14:00:00Z central_sync lists_rev={i} policy_rev=42 events=0")
            })
            .collect();
        let report = json!({"status":"ok","truncated":false,"lines":lines});
        let encoded = encode(report.clone(), WIRE_LIMIT, true).unwrap();
        assert_eq!(decode(encoded).unwrap(), report);
        let small = decode(encode(report, WIRE_LIMIT, false).unwrap()).unwrap();
        assert_eq!(small["truncated"], true);
        assert_eq!(
            small["lines"].as_array().unwrap().last().unwrap(),
            &lines[20999]
        );
        assert!(decode(json!({"zlib":"invalid!"})).is_none());
    }
}
