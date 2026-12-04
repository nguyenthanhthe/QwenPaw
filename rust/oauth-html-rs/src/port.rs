//! The Rust port of `src/qwenpaw/utils/oauth_callback.py`.

#![forbid(unsafe_code)]

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// Port of `oauth_success_html` (`src/qwenpaw/utils/oauth_callback.py:22`).
pub fn oauth_success_html(provider_id: String) -> Result<String, String> {
    Ok(format!(
        "<!DOCTYPE html>\n<html><head><title>Authorization Successful</title></head>\n<body style=\"font-family:system-ui;text-align:center;padding:60px\">\n<h2>Connected!</h2>\n<p>You can close this window.</p>\n<script>\nif (window.opener) {{\n  window.opener.postMessage(\n    {{type: \"oauth_complete\", provider: \"{provider_id}\"}},\n    window.location.origin\n  );\n}}\nsetTimeout(function() {{ window.close(); }}, 1500);\n</script>\n</body></html>"
    ))
}

/// Port of `oauth_error_html` (`src/qwenpaw/utils/oauth_callback.py:41`).
pub fn oauth_error_html(message: String) -> Result<String, String> {
    let safe_msg = html_escape(&message);
    Ok(format!(
        "<!DOCTYPE html>\n\
<html><head><title>Authorization Failed</title></head>\n\
<body style=\"font-family:system-ui;text-align:center;padding:60px\">\n\
<h2>Authorization Failed</h2>\n\
<p>{safe_msg}</p>\n\
<p><a href=\"javascript:window.close()\">Close this window</a></p>\n\
</body></html>"
    ))
}
