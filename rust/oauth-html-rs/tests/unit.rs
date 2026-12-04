use oauth_callback_rs::port::{oauth_error_html, oauth_success_html};

#[test]
fn test_oauth_html() {
    let ok = oauth_success_html("openai".into()).unwrap_or_default();
    assert!(ok.contains("\"openai\""));
    let err = oauth_error_html("<script>&\"'</script>".into()).unwrap_or_default();
    assert!(err.contains("&lt;script&gt;&amp;&quot;&#x27;&lt;/script&gt;"));
}
