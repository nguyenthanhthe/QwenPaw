//! The Rust port of `src/qwenpaw/agents/utils/media_token_estimate.py`.

#![forbid(unsafe_code)]

use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::{Mutex, OnceLock};

pub const EMPTY_MEDIA_TOKENS: i64 = 10;
pub const IMAGE_FALLBACK_TOKENS: i64 = 2048;
pub const AUDIO_FALLBACK_TOKENS: i64 = 2048;
pub const AUDIO_TOKENS_PER_SECOND: i64 = 10;
pub const AUDIO_MAX_TOKENS: i64 = 100_000;
pub const VIDEO_FALLBACK_TOKENS: i64 = 4096;
pub const FILE_FALLBACK_TOKENS: i64 = 2048;
pub const IMAGE_PATCH_SIZE: i64 = 28;
pub const IMAGE_COST_SAFETY_MARGIN: f64 = 1.10;
pub const IMAGE_MAX_TOKENS: i64 = 16_384;

const CACHE_MAX: usize = 128;

const WAVE_FORMAT_PCM: u16 = 0x0001;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
const KSDATAFORMAT_SUBTYPE_PCM: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];

#[derive(Clone, PartialEq, Eq)]
struct CacheKey {
    media_type: String,
    char_len: usize,
    digest: [u8; 32],
}

static CACHE: Mutex<Vec<(CacheKey, i64)>> = Mutex::new(Vec::new());

fn data_url_re() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)data:([^;,]+)(?:;[^,]*)?;base64,([A-Za-z0-9+/=]+)")
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(Clone::clone)
}

fn data_url_full_re() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\Adata:([^;,]+)(?:;[^,]*)?;base64,([A-Za-z0-9+/=]+)\z")
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(Clone::clone)
}

fn is_py_whitespace(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn py_trim(s: &str) -> &str {
    s.trim_matches(is_py_whitespace)
}

fn cache_key(media_type: &str, data: &str) -> CacheKey {
    let mut hasher = Sha256::new();
    let char_len = if data.is_ascii() {
        let bytes = data.as_bytes();
        hasher.update(&bytes[..bytes.len().min(4096)]);
        if bytes.len() > 256 {
            hasher.update(&bytes[bytes.len() - 256..]);
        }
        bytes.len()
    } else {
        let mut count = 0usize;
        let mut head = Vec::with_capacity(data.len().min(4096));
        let mut ring = [0u16; 256];
        for ch in data.chars() {
            if count < 4096 && ch.is_ascii() {
                head.push(ch as u8);
            }
            ring[count % 256] = if ch.is_ascii() { ch as u16 } else { 0xFFFF };
            count += 1;
        }
        hasher.update(&head);
        if count > 256 {
            let mut tail = Vec::with_capacity(256);
            let start = count % 256;
            for i in 0..256 {
                let v = ring[(start + i) % 256];
                if v != 0xFFFF {
                    tail.push(v as u8);
                }
            }
            hasher.update(&tail);
        }
        count
    };

    let digest: [u8; 32] = hasher.finalize().into();
    CacheKey {
        media_type: media_type.to_string(),
        char_len,
        digest,
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum MediaKind {
    Image,
    Audio,
    Video,
    Text,
    File,
}

fn media_kind(media_type: &str) -> MediaKind {
    let mt = py_trim(media_type).to_lowercase();
    if mt.starts_with("image/") {
        MediaKind::Image
    } else if mt.starts_with("audio/") {
        MediaKind::Audio
    } else if mt.starts_with("video/") {
        MediaKind::Video
    } else if mt.starts_with("text/")
        || matches!(
            mt.as_str(),
            "application/json" | "application/xml" | "application/javascript"
        )
    {
        MediaKind::Text
    } else {
        MediaKind::File
    }
}

fn fallback_tokens(kind: MediaKind) -> i64 {
    match kind {
        MediaKind::Image => IMAGE_FALLBACK_TOKENS,
        MediaKind::Audio => AUDIO_FALLBACK_TOKENS,
        MediaKind::Video => VIDEO_FALLBACK_TOKENS,
        MediaKind::Text | MediaKind::File => FILE_FALLBACK_TOKENS,
    }
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Exact port of `_b64decode` (CPython `base64.b64decode(..., validate=False)`).
fn py_b64decode(data: &str) -> Option<Vec<u8>> {
    let mut compact = Vec::with_capacity(data.len());
    for ch in data.chars() {
        if is_py_whitespace(ch) {
            continue;
        }
        if !ch.is_ascii() {
            return None;
        }
        compact.push(ch as u8);
    }
    let pad = (4 - (compact.len() % 4)) % 4;
    compact.resize(compact.len() + pad, b'=');

    let mut out = Vec::with_capacity(compact.len() * 3 / 4);
    let mut quad_pos: u8 = 0;
    let mut leftchar: u32 = 0;
    let mut pads: u8 = 0;

    for b in compact {
        if b == b'=' {
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos == 2 && pads == 2 {
                    out.push((leftchar >> 4) as u8);
                    quad_pos = 0;
                    break;
                } else if quad_pos == 3 {
                    out.push((leftchar >> 10) as u8);
                    out.push(((leftchar >> 2) & 0xff) as u8);
                    quad_pos = 0;
                    break;
                }
            }
            continue;
        }
        let Some(val) = b64_val(b) else {
            continue;
        };
        pads = 0;
        leftchar = (leftchar << 6) | u32::from(val);
        quad_pos += 1;
        if quad_pos == 4 {
            out.push(((leftchar >> 16) & 0xff) as u8);
            out.push(((leftchar >> 8) & 0xff) as u8);
            out.push((leftchar & 0xff) as u8);
            leftchar = 0;
            quad_pos = 0;
        }
    }

    if quad_pos != 0 {
        return None;
    }
    Some(out)
}

fn text_tokens(raw: &[u8]) -> i64 {
    let Ok(text) = std::str::from_utf8(raw) else {
        return FILE_FALLBACK_TOKENS;
    };
    if text.is_empty() {
        return 0;
    }
    ((raw.len() as f64) / 4.0 + 0.5) as i64
}

fn valid_png_header(raw: &[u8]) -> bool {
    if !raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        return false;
    }
    let mut pos = 8usize;
    let mut saw_ihdr = false;
    while pos + 8 <= raw.len() {
        let len = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
        let cid = &raw[pos + 4..pos + 8];
        if cid == b"IDAT" || cid == b"fdAT" || cid == b"IEND" {
            return saw_ihdr;
        }
        let Some(data_end) = pos.checked_add(8).and_then(|p| p.checked_add(len)) else {
            return false;
        };
        let Some(next) = data_end.checked_add(4) else {
            return false;
        };
        if next > raw.len() {
            return false;
        }
        if cid == b"IHDR" {
            if len < 13 || raw[pos + 8 + 11] != 0 {
                return false;
            }
            saw_ihdr = true;
        }
        pos = next;
    }
    saw_ihdr
}

fn valid_pil_magic(raw: &[u8]) -> bool {
    if raw.starts_with(b"\x89PNG") {
        return valid_png_header(raw);
    }
    if raw.starts_with(b"GIF") {
        return raw.starts_with(b"GIF87a") || raw.starts_with(b"GIF89a");
    }
    if raw.starts_with(b"\xff\xd8") {
        return raw.starts_with(b"\xff\xd8\xff");
    }
    if raw.len() >= 12 && &raw[0..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        return matches!(raw.get(12..16), Some(b"VP8 " | b"VP8L" | b"VP8X"));
    }
    true
}

fn image_tokens(raw: &[u8]) -> i64 {
    if !valid_pil_magic(raw) {
        return IMAGE_FALLBACK_TOKENS;
    }
    let Ok(size) = imagesize::blob_size(raw) else {
        return IMAGE_FALLBACK_TOKENS;
    };
    if size.width == 0 || size.height == 0 {
        return IMAGE_FALLBACK_TOKENS;
    }
    let patches = ((size.width as f64) / (IMAGE_PATCH_SIZE as f64)).ceil()
        * ((size.height as f64) / (IMAGE_PATCH_SIZE as f64)).ceil();
    let scaled = (patches * IMAGE_COST_SAFETY_MARGIN).ceil();
    if !scaled.is_finite() || scaled >= IMAGE_MAX_TOKENS as f64 {
        return IMAGE_MAX_TOKENS;
    }
    (scaled as i64).clamp(1, IMAGE_MAX_TOKENS)
}

fn read_u16_le(slice: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = slice.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(slice: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Exact port of `_wav_duration` matching Python's `wave.open`.
fn wav_duration(raw: &[u8]) -> Option<f64> {
    if raw.len() < 12 || &raw[0..4] != b"RIFF" || &raw[8..12] != b"WAVE" {
        return None;
    }
    let riff_size = read_u32_le(raw, 4)? as usize;
    let riff_end = 8usize.saturating_add(riff_size).min(raw.len());
    let mut pos = 12usize;
    let mut fmt_read = false;
    let mut framerate = 0u32;
    let mut framesize = 0usize;

    while pos + 8 <= riff_end {
        let name = &raw[pos..pos + 4];
        let chunk_size = read_u32_le(raw, pos + 4)? as usize;
        let data_start = pos + 8;
        let data_end = data_start.saturating_add(chunk_size);
        let chunk_data = raw.get(data_start..data_end.min(riff_end))?;

        if name == b"fmt " {
            if chunk_data.len() < 16 {
                return None;
            }
            let format_tag = read_u16_le(chunk_data, 0)?;
            let nchannels = read_u16_le(chunk_data, 2)? as usize;
            framerate = read_u32_le(chunk_data, 4)?;
            let bits_per_sample = read_u16_le(chunk_data, 14)? as usize;

            if format_tag != WAVE_FORMAT_PCM && format_tag != WAVE_FORMAT_EXTENSIBLE {
                return None;
            }
            if format_tag == WAVE_FORMAT_EXTENSIBLE {
                if chunk_data.len() < 40 {
                    return None;
                }
                if &chunk_data[24..40] != KSDATAFORMAT_SUBTYPE_PCM.as_slice() {
                    return None;
                }
            }
            let sampwidth = bits_per_sample.div_ceil(8);
            if sampwidth == 0 || nchannels == 0 {
                return None;
            }
            framesize = nchannels.checked_mul(sampwidth)?;
            fmt_read = true;
        } else if name == b"data" {
            if !fmt_read || framerate == 0 || framesize == 0 {
                return None;
            }
            let nframes = chunk_size / framesize;
            return Some(nframes as f64 / f64::from(framerate));
        }

        let aligned = chunk_size.saturating_add(chunk_size & 1);
        pos = data_start.saturating_add(aligned);
    }

    None
}

fn audio_tokens(raw: &[u8]) -> i64 {
    let Some(duration) = wav_duration(raw) else {
        return AUDIO_FALLBACK_TOKENS;
    };
    if duration <= 0.0 {
        return AUDIO_FALLBACK_TOKENS;
    }
    let scaled = (duration * (AUDIO_TOKENS_PER_SECOND as f64)).ceil();
    if !scaled.is_finite() || scaled >= AUDIO_MAX_TOKENS as f64 {
        return AUDIO_MAX_TOKENS;
    }
    (scaled as i64).clamp(1, AUDIO_MAX_TOKENS)
}

fn estimate_uncached(media_type: &str, data: &str) -> i64 {
    let kind = media_kind(media_type);
    let Some(raw) = py_b64decode(data) else {
        return fallback_tokens(kind);
    };
    match kind {
        MediaKind::Text => text_tokens(&raw),
        MediaKind::Image => image_tokens(&raw),
        MediaKind::Audio => audio_tokens(&raw),
        MediaKind::Video | MediaKind::File => fallback_tokens(kind),
    }
}

fn estimate_inline_ref(media_type: &str, data: &str) -> i64 {
    if data.is_empty() {
        return EMPTY_MEDIA_TOKENS;
    }
    let key = cache_key(media_type, data);
    {
        let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, val)) = cache.iter().find(|(k, _)| k == &key) {
            return *val;
        }
    }
    let value = estimate_uncached(media_type, data);
    {
        let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, val)) = cache.iter().find(|(k, _)| k == &key) {
            return *val;
        }
        if cache.len() >= CACHE_MAX {
            cache.remove(0);
        }
        cache.push((key, value));
    }
    value
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Port of `estimate_inline_media_tokens` (`src/qwenpaw/agents/utils/media_token_estimate.py:38`).
pub fn estimate_inline_media_tokens(media_type: String, data: String) -> Result<i64, String> {
    Ok(estimate_inline_ref(&media_type, &data))
}

/// Port of `estimate_data_url_tokens` (`src/qwenpaw/agents/utils/media_token_estimate.py:53`).
pub fn estimate_data_url_tokens(url: String) -> Result<Option<i64>, String> {
    let stripped = py_trim(&url);
    if !stripped
        .as_bytes()
        .get(..5)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"data:"))
    {
        return Ok(None);
    }
    let re = data_url_full_re()?;
    let Some(caps) = re.captures(stripped) else {
        return Ok(None);
    };
    let (Some(mt), Some(payload)) = (caps.get(1), caps.get(2)) else {
        return Ok(None);
    };
    Ok(Some(estimate_inline_ref(mt.as_str(), payload.as_str())))
}

/// Port of `iter_data_url_spans` (`src/qwenpaw/agents/utils/media_token_estimate.py:64`).
pub fn iter_data_url_spans(text: String) -> Result<Vec<serde_json::Value>, String> {
    let bytes = text.as_bytes();
    if !contains_ascii_ci(bytes, b"data:") || !contains_ascii_ci(bytes, b";base64,") {
        return Ok(Vec::new());
    }
    let re = data_url_re()?;
    let mut out = Vec::new();
    let mut last_byte = 0usize;
    let mut last_char = 0usize;

    for caps in re.captures_iter(&text) {
        let (Some(whole), Some(mt), Some(payload)) = (caps.get(0), caps.get(1), caps.get(2)) else {
            continue;
        };
        let start_byte = whole.start();
        let end_byte = whole.end();
        let start_char = last_char + text[last_byte..start_byte].chars().count();
        let end_char = start_char + text[start_byte..end_byte].chars().count();
        last_byte = end_byte;
        last_char = end_char;

        out.push(serde_json::json!({
            "$tuple": [start_char as i64, end_char as i64, mt.as_str(), payload.as_str()]
        }));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_and_text_tokens() {
        assert_eq!(
            estimate_inline_media_tokens("image/png".into(), String::new()),
            Ok(EMPTY_MEDIA_TOKENS)
        );
        assert_eq!(
            estimate_inline_media_tokens("text/plain".into(), "aGVsbG8=".into()),
            Ok(1)
        );
        assert_eq!(
            estimate_inline_media_tokens("text/plain".into(), "!!!".into()),
            Ok(0)
        );
        assert_eq!(
            estimate_inline_media_tokens("text/plain".into(), "A".into()),
            Ok(FILE_FALLBACK_TOKENS)
        );
    }

    #[test]
    fn test_spans_unicode_offsets() {
        let spans = iter_data_url_spans("中文 DATA:image/png;BASE64,AAAA!".into());
        assert_eq!(
            spans,
            Ok(vec![serde_json::json!({
                "$tuple": [3, 29, "image/png", "AAAA"]
            })])
        );
    }
}
