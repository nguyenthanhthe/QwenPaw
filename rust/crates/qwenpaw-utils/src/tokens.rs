//! Token estimation, inline media token heuristics, and pure-Rust Qwen2 BPE tokenizer loader.
//!
//! Mirrors `src/qwenpaw/agents/utils/estimate_token_counter.py`,
//! `src/qwenpaw/agents/utils/media_token_estimate.py` (consistent with `media-tokens-rs`),
//! and loads HuggingFace `tokenizer.json` bundles from `src/qwenpaw/tokenizer/`.

#![forbid(unsafe_code)]

use qwenpaw_types::{QwenPawError, Result};
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use unicode_normalization::UnicodeNormalization;

pub use qwenpaw_types::usage::fmt_tokens;

// ---------------------------------------------------------------------------
// Text token estimation (`estimate_token_counter.py`)
// ---------------------------------------------------------------------------

pub const DEFAULT_ESTIMATE_DIVISOR: f64 = 4.0;

/// Character/UTF-8 byte-based token counter matching `EstimatedTokenCounter`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EstimatedTokenCounter {
    estimate_divisor: f64,
}

impl Default for EstimatedTokenCounter {
    fn default() -> Self {
        Self {
            estimate_divisor: DEFAULT_ESTIMATE_DIVISOR,
        }
    }
}

impl EstimatedTokenCounter {
    pub fn new(estimate_divisor: f64) -> Result<Self> {
        if estimate_divisor <= 0.0 || !estimate_divisor.is_finite() {
            return Err(QwenPawError::Validation(
                "estimate_divisor cannot be zero".to_string(),
            ));
        }
        Ok(Self { estimate_divisor })
    }

    pub fn estimate_divisor(&self) -> f64 {
        self.estimate_divisor
    }

    /// Estimate token count for `text` using `int(len(text.encode("utf-8")) / divisor + 0.5)`.
    pub fn count(&self, text: &str) -> usize {
        if text.is_empty() {
            return 0;
        }
        ((text.len() as f64) / self.estimate_divisor + 0.5) as usize
    }
}

/// Estimate tokens in `text` using the default divisor (`4.0`).
pub fn estimate_tokens(text: &str) -> usize {
    EstimatedTokenCounter::default().count(text)
}

/// Estimate tokens in `text` using a custom `divisor`.
pub fn estimate_tokens_with_divisor(text: &str, divisor: f64) -> Result<usize> {
    Ok(EstimatedTokenCounter::new(divisor)?.count(text))
}

// ---------------------------------------------------------------------------
// Inline media token estimation (`media_token_estimate.py` / `media-tokens-rs`)
// ---------------------------------------------------------------------------

pub const EMPTY_MEDIA_TOKENS: usize = 10;
pub const IMAGE_FALLBACK_TOKENS: usize = 2048;
pub const AUDIO_FALLBACK_TOKENS: usize = 2048;
pub const AUDIO_TOKENS_PER_SECOND: usize = 10;
pub const AUDIO_MAX_TOKENS: usize = 100_000;
pub const VIDEO_FALLBACK_TOKENS: usize = 4096;
pub const FILE_FALLBACK_TOKENS: usize = 2048;
pub const IMAGE_PATCH_SIZE: usize = 28;
pub const IMAGE_COST_SAFETY_MARGIN: f64 = 1.10;
pub const IMAGE_MAX_TOKENS: usize = 16_384;

const CACHE_MAX: usize = 128;

const WAVE_FORMAT_PCM: u16 = 0x0001;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
const KSDATAFORMAT_SUBTYPE_PCM: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];

/// Character-indexed span of an embedded `data:<mime>;base64,<payload>` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataUrlSpan {
    pub start: usize,
    pub end: usize,
    pub media_type: String,
    pub payload: String,
}

#[derive(Clone, PartialEq, Eq)]
struct CacheKey {
    media_type: String,
    char_len: usize,
    digest: [u8; 32],
}

static MEDIA_CACHE: Mutex<Vec<(CacheKey, usize)>> = Mutex::new(Vec::new());

fn data_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)data:([^;,]+)(?:;[^,]*)?;base64,([A-Za-z0-9+/=]+)")
            .expect("valid static data URL regex")
    })
}

fn data_url_full_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\Adata:([^;,]+)(?:;[^,]*)?;base64,([A-Za-z0-9+/=]+)\z")
            .expect("valid static full data URL regex")
    })
}

fn is_py_whitespace(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn py_trim(s: &str) -> &str {
    s.trim_matches(is_py_whitespace)
}

fn cache_key(media_type: &str, data: &str) -> CacheKey {
    let mut hasher = Sha256::new();
    let mut char_len = 0usize;
    let mut tail: Vec<u8> = Vec::with_capacity(256);
    let mut ring = [0u16; 256];

    for ch in data.chars() {
        if char_len < 4096 && ch.is_ascii() {
            hasher.update([ch as u8]);
        }
        ring[char_len % 256] = if ch.is_ascii() { ch as u16 } else { 0xFFFF };
        char_len += 1;
    }

    if char_len > 256 {
        let start = char_len % 256;
        for i in 0..256 {
            let v = ring[(start + i) % 256];
            if v != 0xFFFF {
                tail.push(v as u8);
            }
        }
        hasher.update(&tail);
    }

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

fn fallback_tokens(kind: MediaKind) -> usize {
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

fn text_tokens(raw: &[u8]) -> usize {
    let Ok(text) = std::str::from_utf8(raw) else {
        return FILE_FALLBACK_TOKENS;
    };
    if text.is_empty() {
        return 0;
    }
    ((raw.len() as f64) / 4.0 + 0.5) as usize
}

fn image_tokens(raw: &[u8]) -> usize {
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
    (scaled as usize).clamp(1, IMAGE_MAX_TOKENS)
}

fn read_u16_le(slice: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = slice.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(slice: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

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

fn audio_tokens(raw: &[u8]) -> usize {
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
    (scaled as usize).clamp(1, AUDIO_MAX_TOKENS)
}

fn estimate_uncached(media_type: &str, data: &str) -> usize {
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

/// Estimate context tokens for one inlined base64 media payload.
pub fn estimate_inline_media_tokens(media_type: &str, data: &str) -> usize {
    if data.is_empty() {
        return EMPTY_MEDIA_TOKENS;
    }
    let key = cache_key(media_type, data);
    {
        let cache = MEDIA_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, val)) = cache.iter().find(|(k, _)| k == &key) {
            return *val;
        }
    }
    let value = estimate_uncached(media_type, data);
    {
        let mut cache = MEDIA_CACHE.lock().unwrap_or_else(|e| e.into_inner());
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

/// Estimate tokens if `url` is a whole-string base64 `data:` URL.
pub fn estimate_data_url_tokens(url: &str) -> Option<usize> {
    let stripped = py_trim(url);
    if !stripped.to_lowercase().starts_with("data:") {
        return None;
    }
    let caps = data_url_full_re().captures(stripped)?;
    let mt = caps.get(1)?.as_str();
    let payload = caps.get(2)?.as_str();
    Some(estimate_inline_media_tokens(mt, payload))
}

/// Find all embedded base64 `data:` URL spans in `text` (Unicode char offsets).
pub fn iter_data_url_spans(text: &str) -> Vec<DataUrlSpan> {
    let lowered = text.to_lowercase();
    if !lowered.contains("data:") || !lowered.contains(";base64,") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut last_byte = 0usize;
    let mut last_char = 0usize;

    for caps in data_url_re().captures_iter(text) {
        let (Some(whole), Some(mt), Some(payload)) = (caps.get(0), caps.get(1), caps.get(2)) else {
            continue;
        };
        let start_byte = whole.start();
        let end_byte = whole.end();
        let start_char = last_char + text[last_byte..start_byte].chars().count();
        let end_char = start_char + text[start_byte..end_byte].chars().count();
        last_byte = end_byte;
        last_char = end_char;

        out.push(DataUrlSpan {
            start: start_char,
            end: end_char,
            media_type: mt.as_str().to_string(),
            payload: payload.as_str().to_string(),
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Pure-Rust Qwen2 Byte-Level BPE Loader (`src/qwenpaw/tokenizer/tokenizer.json`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct HfTokenizerJson {
    #[serde(default)]
    added_tokens: Vec<HfAddedToken>,
    model: HfBpeModel,
}

#[derive(Deserialize)]
struct HfAddedToken {
    id: u32,
    content: String,
    #[serde(default)]
    special: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HfMergeEntry {
    Combined(String),
    Pair(String, String),
}

#[derive(Deserialize)]
struct HfBpeModel {
    vocab: HashMap<String, u32>,
    #[serde(default)]
    merges: Vec<HfMergeEntry>,
}

fn byte_to_unicode_table() -> [char; 256] {
    let mut table = ['\0'; 256];
    let mut present = [false; 256];
    for b in 33u8..=126 {
        table[b as usize] = b as char;
        present[b as usize] = true;
    }
    for b in 161u8..=172 {
        table[b as usize] = char::from(b);
        present[b as usize] = true;
    }
    for b in 174u8..=255 {
        table[b as usize] = char::from(b);
        present[b as usize] = true;
    }
    let mut next_cp: u32 = 256;
    for b in 0..256usize {
        if !present[b] {
            table[b] = char::from_u32(next_cp).unwrap_or('?');
            next_cp += 1;
        }
    }
    table
}

fn pretokenize_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Equivalent to Qwen2 pre-tokenizer regex without negative lookahead
        // (handled cleanly by Rust `regex` crate).
        Regex::new(
            r"(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+",
        )
        .expect("valid static pretokenizer regex")
    })
}

/// Pure-Rust loader for HuggingFace Qwen2 BPE `tokenizer.json` files.
#[derive(Debug, Clone)]
pub struct QwenTokenizer {
    vocab: HashMap<String, u32>,
    merges: HashMap<(String, String), usize>,
    special_tokens: Vec<(String, u32)>,
    byte_encoder: [char; 256],
}

impl QwenTokenizer {
    /// Load a Qwen2 BPE tokenizer from a `tokenizer.json` file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)?;
        Self::from_json_str(&content)
    }

    /// Load a Qwen2 BPE tokenizer from a directory containing `tokenizer.json`.
    pub fn from_dir(dir: &Path) -> Result<Self> {
        Self::from_file(&dir.join("tokenizer.json"))
    }

    /// Parse a `tokenizer.json` payload directly from memory.
    pub fn from_json_str(content: &str) -> Result<Self> {
        let parsed: HfTokenizerJson = serde_json::from_str(content)?;
        let mut merges = HashMap::with_capacity(parsed.model.merges.len());
        for (rank, entry) in parsed.model.merges.into_iter().enumerate() {
            match entry {
                HfMergeEntry::Combined(line) => {
                    if let Some((a, b)) = line.split_once(' ') {
                        merges.insert((a.to_string(), b.to_string()), rank);
                    }
                }
                HfMergeEntry::Pair(a, b) => {
                    merges.insert((a, b), rank);
                }
            }
        }
        let mut vocab = parsed.model.vocab;
        let mut special_tokens = Vec::new();
        for tok in parsed.added_tokens {
            vocab.entry(tok.content.clone()).or_insert(tok.id);
            if tok.special {
                special_tokens.push((tok.content, tok.id));
            }
        }
        // Longest special token first for greedy matching.
        special_tokens.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

        Ok(Self {
            vocab,
            merges,
            special_tokens,
            byte_encoder: byte_to_unicode_table(),
        })
    }

    pub fn vocab_size(&self) -> usize {
        self.vocab.len()
    }

    fn bpe_piece(&self, piece: &str) -> Vec<u32> {
        let mut symbols: Vec<String> = piece
            .as_bytes()
            .iter()
            .map(|&b| self.byte_encoder[b as usize].to_string())
            .collect();
        if symbols.is_empty() {
            return Vec::new();
        }

        loop {
            if symbols.len() < 2 {
                break;
            }
            let mut best_rank = usize::MAX;
            let mut best_pair: Option<(String, String)> = None;
            for pair in symbols.windows(2) {
                let key = (pair[0].clone(), pair[1].clone());
                if let Some(&rank) = self.merges.get(&key) {
                    if rank < best_rank {
                        best_rank = rank;
                        best_pair = Some(key);
                    }
                }
            }
            let Some((first, second)) = best_pair else {
                break;
            };
            let mut next = Vec::with_capacity(symbols.len());
            let mut i = 0;
            while i < symbols.len() {
                if i + 1 < symbols.len() && symbols[i] == first && symbols[i + 1] == second {
                    let mut merged = String::with_capacity(first.len() + second.len());
                    merged.push_str(&first);
                    merged.push_str(&second);
                    next.push(merged);
                    i += 2;
                } else {
                    next.push(symbols[i].clone());
                    i += 1;
                }
            }
            symbols = next;
        }

        symbols
            .into_iter()
            .filter_map(|sym| self.vocab.get(&sym).copied())
            .collect()
    }

    /// Encode `text` into Qwen2 BPE token IDs.
    pub fn encode(&self, text: &str) -> Vec<u32> {
        if text.is_empty() {
            return Vec::new();
        }
        let normalized: String = text.nfc().collect();
        let mut ids = Vec::new();
        let mut pos = 0;

        while pos < normalized.len() {
            let slice = &normalized[pos..];
            if let Some((tok, id)) = self
                .special_tokens
                .iter()
                .find(|(tok, _)| slice.starts_with(tok.as_str()))
            {
                ids.push(*id);
                pos += tok.len();
                continue;
            }
            // Find nearest special token boundary to bound ordinary BPE span.
            let next_special = self
                .special_tokens
                .iter()
                .filter_map(|(tok, _)| slice.find(tok.as_str()))
                .min()
                .unwrap_or(slice.len());
            let chunk = &slice[..next_special];
            for m in pretokenize_re().find_iter(chunk) {
                ids.extend(self.bpe_piece(m.as_str()));
            }
            pos += next_special;
        }
        ids
    }

    /// Count BPE tokens in `text`.
    pub fn count_tokens(&self, text: &str) -> usize {
        self.encode(text).len()
    }
}
