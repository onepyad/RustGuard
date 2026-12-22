//! A bounded transport for sanitized diagnostic reports, negotiated in the sync reply.
use base64::{Engine, engine::general_purpose::STANDARD};
use miniz_oxide::{deflate::compress_to_vec_zlib, inflate::decompress_to_vec_zlib_with_limit};
use serde_json::{Value, json};

pub const RAW_LIMIT: usize = 6 * 1024 * 1024;
pub const WIRE_LIMIT: usize = 768 * 1024;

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
