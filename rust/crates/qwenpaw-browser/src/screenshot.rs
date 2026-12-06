//! Pure-Rust screenshot encoding, file persistence, and desktop capture abstraction.
//!
//! Zero subprocess spawns (`EscapeScan` clean): headless Linux environments return a
//! structured unavailable error unless a custom [`ScreenCaptureBackend`] is supplied.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::env;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder};
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};

/// Supported screenshot encoding formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScreenshotFormat {
    Png,
    Jpeg,
}

impl ScreenshotFormat {
    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpg",
        }
    }
}

/// Output of one desktop or browser screenshot capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenshotResult {
    pub path: Option<PathBuf>,
    pub format: ScreenshotFormat,
    pub width: u32,
    pub height: u32,
    #[serde(skip)]
    pub bytes: Vec<u8>,
    pub mime_type: String,
}

impl ScreenshotResult {
    /// Encode raw image bytes as standard base64.
    pub fn to_base64(&self) -> String {
        BASE64_STANDARD.encode(&self.bytes)
    }

    /// Encode raw image bytes as a `data:<mime>;base64,...` URI.
    pub fn to_data_url(&self) -> String {
        format!("data:{};base64,{}", self.mime_type, self.to_base64())
    }
}

/// Encode RGBA8 pixels (`width * height * 4` bytes) into a PNG byte buffer.
pub fn encode_rgba_to_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| QwenPawError::ExternalService("screenshot dimensions overflow".into()))?;
    if rgba.len() != expected {
        return Err(QwenPawError::ExternalService(format!(
            "RGBA buffer length mismatch: expected {expected} bytes for {width}x{height}, got {}",
            rgba.len()
        )));
    }
    let mut out = Vec::new();
    let encoder = PngEncoder::new(&mut out);
    encoder
        .write_image(rgba, width, height, ColorType::Rgba8.into())
        .map_err(|e| QwenPawError::ExternalService(format!("PNG encode failed: {e}")))?;
    Ok(out)
}

/// Encode RGBA8 pixels into a JPEG byte buffer (`quality` in `1..=100`).
pub fn encode_rgba_to_jpeg(width: u32, height: u32, rgba: &[u8], quality: u8) -> Result<Vec<u8>> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| QwenPawError::ExternalService("screenshot dimensions overflow".into()))?;
    if rgba.len() != expected {
        return Err(QwenPawError::ExternalService(format!(
            "RGBA buffer length mismatch: expected {expected} bytes for {width}x{height}, got {}",
            rgba.len()
        )));
    }
    let mut rgb = Vec::with_capacity((width as usize) * (height as usize) * 3);
    for px in rgba.as_chunks::<4>().0 {
        rgb.extend_from_slice(&px[..3]);
    }
    let mut out = Cursor::new(Vec::new());
    let mut encoder = JpegEncoder::new_with_quality(&mut out, quality.clamp(1, 100));
    encoder
        .encode(&rgb, width, height, ColorType::Rgb8.into())
        .map_err(|e| QwenPawError::ExternalService(format!("JPEG encode failed: {e}")))?;
    Ok(out.into_inner())
}

/// Decode a base64-encoded PNG/JPEG image into `(width, height, raw_bytes)`.
pub fn decode_base64_image(encoded: &str) -> Result<(u32, u32, Vec<u8>)> {
    let stripped = encoded
        .split_once(";base64,")
        .map_or(encoded, |(_, body)| body)
        .trim();
    let raw = BASE64_STANDARD
        .decode(stripped)
        .map_err(|e| QwenPawError::ExternalService(format!("invalid base64 screenshot: {e}")))?;
    let dyn_img = image::load_from_memory(&raw)
        .map_err(|e| QwenPawError::ExternalService(format!("invalid image payload: {e}")))?;
    Ok((dyn_img.width(), dyn_img.height(), raw))
}

/// Normalize screenshot destination path matching `desktop_screenshot.py`:
/// empty -> `<base_dir>/desktop_screenshot_<unix_secs>.png`; always ends with `.png`.
pub fn normalize_screenshot_path(path: Option<&str>, base_dir: &Path) -> PathBuf {
    let trimmed = path.unwrap_or("").trim();
    let raw_path = if trimmed.is_empty() {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        base_dir.join(format!("desktop_screenshot_{secs}.png"))
    } else {
        let candidate = expand_tilde(trimmed);
        if candidate.is_absolute() {
            candidate
        } else {
            base_dir.join(candidate)
        }
    };
    let text = raw_path.to_string_lossy();
    if text.to_ascii_lowercase().ends_with(".png") {
        raw_path
    } else {
        PathBuf::from(format!("{}.png", text.trim_end_matches(['/', '\\'])))
    }
}

#[cfg(test)]
fn resolve_home_from<F>(lookup: F, windows: bool) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    qwenpaw_types::resolve_home_dir_with(lookup, windows)
}

fn expand_tilde_with(path: &str, home: Option<&Path>) -> PathBuf {
    if path == "~" {
        if let Some(dir) = home {
            return dir.to_path_buf();
        }
    } else if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        if let Some(dir) = home {
            return if rest.is_empty() {
                dir.to_path_buf()
            } else {
                dir.join(rest)
            };
        }
    }
    PathBuf::from(path)
}

fn expand_tilde(path: &str) -> PathBuf {
    let home = qwenpaw_types::current_home_dir();
    expand_tilde_with(path, home.as_deref())
}

/// Persist encoded screenshot bytes to `path` (creating parent directories if needed).
pub async fn save_screenshot_bytes(
    bytes: &[u8],
    path: Option<&str>,
    base_dir: &Path,
) -> Result<PathBuf> {
    let dest = normalize_screenshot_path(path, base_dir);
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }
    tokio::fs::write(&dest, bytes).await?;
    Ok(dest)
}

/// Pluggable backend for capturing a raw desktop frame.
#[async_trait]
pub trait ScreenCaptureBackend: Send + Sync {
    async fn capture_frame(&self, capture_window: bool) -> Result<(u32, u32, Vec<u8>)>;
}

/// Pure-Rust desktop screenshot coordinator with clean headless display handling.
#[derive(Clone, Default)]
pub struct DesktopScreenshotter {
    backend: Option<Arc<dyn ScreenCaptureBackend>>,
}

impl std::fmt::Debug for DesktopScreenshotter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopScreenshotter")
            .field("has_custom_backend", &self.backend.is_some())
            .finish()
    }
}

impl DesktopScreenshotter {
    pub fn new() -> Self {
        Self { backend: None }
    }

    pub fn with_backend(backend: Arc<dyn ScreenCaptureBackend>) -> Self {
        Self {
            backend: Some(backend),
        }
    }

    /// Return whether a GUI display appears reachable in the current environment.
    pub fn is_display_available(&self) -> bool {
        if self.backend.is_some() {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            env::var("DISPLAY")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
                || env::var("WAYLAND_DISPLAY")
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false)
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }

    /// Capture a full-screen (or window) PNG screenshot and persist it under `base_dir`.
    pub async fn capture_to_file(
        &self,
        path: Option<&str>,
        base_dir: &Path,
        capture_window: bool,
    ) -> Result<ScreenshotResult> {
        let Some(backend) = &self.backend else {
            if !self.is_display_available() {
                return Err(QwenPawError::ExternalService(
                    "desktop_screenshot unavailable: no graphical display (DISPLAY/WAYLAND_DISPLAY unset in headless environment)".into(),
                ));
            }
            return Err(QwenPawError::ExternalService(
                "desktop_screenshot unavailable: no native screen capture backend registered for this runtime".into(),
            ));
        };
        let (width, height, rgba) = backend.capture_frame(capture_window).await?;
        let png = encode_rgba_to_png(width, height, &rgba)?;
        let saved_path = save_screenshot_bytes(&png, path, base_dir).await?;
        Ok(ScreenshotResult {
            path: Some(saved_path),
            format: ScreenshotFormat::Png,
            width,
            height,
            bytes: png,
            mime_type: ScreenshotFormat::Png.mime_type().to_string(),
        })
    }

    /// Persist a base64-encoded browser screenshot (e.g. from CDP `Page.captureScreenshot`).
    pub async fn save_base64_screenshot(
        &self,
        encoded: &str,
        path: Option<&str>,
        base_dir: &Path,
        format: ScreenshotFormat,
    ) -> Result<ScreenshotResult> {
        let (width, height, bytes) = decode_base64_image(encoded)?;
        let saved_path = save_screenshot_bytes(&bytes, path, base_dir).await?;
        Ok(ScreenshotResult {
            path: Some(saved_path),
            format,
            width,
            height,
            bytes,
            mime_type: format.mime_type().to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn resolve_home_follows_windows_and_unix_precedence() {
        let make_lookup = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| OsString::from(v))
            }
        };

        // Unix: HOME only (ignores USERPROFILE/HOMEDRIVE+HOMEPATH).
        assert_eq!(
            resolve_home_from(
                make_lookup(&[("HOME", "/home/u"), ("USERPROFILE", r"C:\Users\u")]),
                false
            ),
            Some(PathBuf::from("/home/u"))
        );
        assert_eq!(
            resolve_home_from(
                make_lookup(&[("HOME", ""), ("USERPROFILE", r"C:\Users\u")]),
                false
            ),
            None
        );

        // Windows: USERPROFILE beats MSYS HOME and HOMEDRIVE+HOMEPATH.
        assert_eq!(
            resolve_home_from(
                make_lookup(&[
                    ("HOME", "/c/Users/msys"),
                    ("USERPROFILE", r"C:\Users\u"),
                    ("HOMEDRIVE", "D:"),
                    ("HOMEPATH", r"\Users\drive_u"),
                ]),
                true
            ),
            Some(PathBuf::from(r"C:\Users\u"))
        );

        // Windows: blank USERPROFILE falls back to HOMEDRIVE+HOMEPATH.
        assert_eq!(
            resolve_home_from(
                make_lookup(&[
                    ("HOME", "/c/Users/msys"),
                    ("USERPROFILE", "   "),
                    ("HOMEDRIVE", "C:"),
                    ("HOMEPATH", r"\Users\bob"),
                ]),
                true
            ),
            Some(PathBuf::from(r"C:\Users\bob"))
        );

        // Windows: falls back to HOME when USERPROFILE and HOMEPATH are missing/blank.
        assert_eq!(
            resolve_home_from(make_lookup(&[("HOME", r"C:\Users\synth")]), true),
            Some(PathBuf::from(r"C:\Users\synth"))
        );
        assert_eq!(
            resolve_home_from(make_lookup(&[("USERPROFILE", "")]), true),
            None
        );
    }

    #[test]
    fn expand_tilde_handles_slash_and_backslash() {
        let home = Path::new("/tmp/testhome");
        assert_eq!(expand_tilde_with("~", Some(home)), home);
        assert_eq!(expand_tilde_with("~/", Some(home)), home);
        assert_eq!(expand_tilde_with("~\\", Some(home)), home);
        assert_eq!(
            expand_tilde_with("~/shots/pic.png", Some(home)),
            home.join("shots/pic.png")
        );
        assert_eq!(
            expand_tilde_with("~\\shots\\pic.png", Some(home)),
            home.join("shots\\pic.png")
        );
        assert_eq!(
            expand_tilde_with("~/shots/pic.png", None),
            PathBuf::from("~/shots/pic.png")
        );
        assert_eq!(
            expand_tilde_with("relative/pic.png", Some(home)),
            PathBuf::from("relative/pic.png")
        );
    }
}
