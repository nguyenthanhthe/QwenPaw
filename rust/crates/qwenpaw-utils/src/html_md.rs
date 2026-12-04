//! Lightweight HTML -> Markdown converter.
//!
//! Mirrors `src/qwenpaw/agents/tools/_html_to_markdown.py`
//! (consistent with `html-md-rs`).

#![forbid(unsafe_code)]

fn is_py_whitespace(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn py_trim(s: &str) -> &str {
    s.trim_matches(is_py_whitespace)
}

fn py_trim_start(s: &str) -> &str {
    s.trim_start_matches(is_py_whitespace)
}

fn py_trim_end(s: &str) -> &str {
    s.trim_end_matches(is_py_whitespace)
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_ws = false;
    for c in s.chars() {
        if is_py_whitespace(c) {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(c);
            in_ws = false;
        }
    }
    out
}

fn is_skip_tag(tag: &str) -> bool {
    matches!(tag, "script" | "style" | "title" | "iframe")
}

fn is_capture_tag(tag: &str) -> bool {
    matches!(
        tag,
        "a" | "pre" | "blockquote" | "strong" | "b" | "em" | "i" | "del" | "s" | "strike" | "code"
    )
}

fn inline_marker(tag: &str) -> Option<&'static str> {
    match tag {
        "strong" | "b" => Some("**"),
        "em" | "i" => Some("*"),
        "del" | "s" | "strike" => Some("~~"),
        "code" => Some("`"),
        _ => None,
    }
}

fn tag_markup(tag: &str) -> Option<(&'static str, &'static str)> {
    match tag {
        "p" | "div" | "section" | "article" | "main" | "header" | "footer" | "nav" | "aside"
        | "form" | "figure" | "figcaption" | "details" | "summary" | "dl" | "dt" | "dd"
        | "table" | "caption" | "pre" | "blockquote" => Some(("\n\n", "\n\n")),
        "h1" => Some(("\n\n# ", "\n\n")),
        "h2" => Some(("\n\n## ", "\n\n")),
        "h3" => Some(("\n\n### ", "\n\n")),
        "h4" => Some(("\n\n#### ", "\n\n")),
        "h5" => Some(("\n\n##### ", "\n\n")),
        "h6" => Some(("\n\n###### ", "\n\n")),
        "hr" => Some(("\n\n---\n\n", "")),
        "tr" => Some(("\n|", "")),
        "td" | "th" => Some((" ", "")),
        "option" => Some(("\n", "")),
        _ => None,
    }
}

fn is_cdata_elem(tag: &str) -> bool {
    matches!(
        tag,
        "script" | "style" | "xmp" | "iframe" | "noembed" | "noframes" | "plaintext"
    )
}

fn is_rcdata_elem(tag: &str) -> bool {
    matches!(tag, "textarea" | "title")
}

fn fence(code: &str, minimum: usize) -> String {
    let mut longest = 0usize;
    let mut cur = 0usize;
    for b in code.bytes() {
        if b == b'`' {
            cur += 1;
            if cur > longest {
                longest = cur;
            }
        } else {
            cur = 0;
        }
    }
    "`".repeat(minimum.max(longest + 1))
}

fn escape_link_href(href: &str) -> String {
    let trimmed = py_trim(href);
    let mut out = String::with_capacity(trimmed.len());
    for c in trimmed.chars() {
        match c {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            ' ' => out.push_str("%20"),
            _ => out.push(c),
        }
    }
    out
}

fn is_fake_link(href: &str) -> bool {
    let lower = py_trim(href).to_lowercase();
    lower.starts_with('#')
        || lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:")
}

fn strip_heading_prefixes(core: &str) -> String {
    let mut out = String::with_capacity(core.len());
    for (idx, line) in core.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let hashes = line.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) && line.as_bytes().get(hashes) == Some(&b' ') {
            out.push_str(&line[hashes + 1..]);
        } else {
            out.push_str(line);
        }
    }
    out
}

fn wrap(tag: &str, href: Option<&str>, text: &str) -> String {
    let core = py_trim(text);
    if core.is_empty() {
        return text.to_string();
    }
    let lead = &text[..text.len() - py_trim_start(text).len()];
    let trail = &text[py_trim_end(text).len()..];

    let wrapped = if tag == "blockquote" {
        core.split('\n')
            .map(|line| {
                let prefixed = format!("> {line}");
                py_trim_end(&prefixed).to_string()
            })
            .collect::<Vec<_>>()
            .join("\n")
    } else if core.contains("```") {
        core.to_string()
    } else if let Some(mut mark) = inline_marker(tag).map(str::to_string) {
        let mut inner = core.to_string();
        if tag == "code" {
            mark = fence(core, 1);
            if mark.len() > 1 {
                inner = format!(" {core} ");
            }
        }
        format!("{mark}{inner}{mark}")
    } else {
        match href {
            Some(h) if !h.is_empty() && !is_fake_link(h) => {
                let label = collapse_whitespace(&strip_heading_prefixes(core));
                format!("[{label}]({})", escape_link_href(h))
            }
            _ => core.to_string(),
        }
    };

    format!("{lead}{wrapped}{trail}")
}

fn ol_counter(attrs: &[(String, Option<String>)]) -> i64 {
    let val = attrs
        .iter()
        .rev()
        .find(|(k, _)| k == "start")
        .and_then(|(_, v)| v.as_deref());
    match val {
        Some(s) if !s.is_empty() => py_trim(s).parse::<i64>().map(|n| n - 1).unwrap_or(0),
        _ => 0,
    }
}

struct Converter {
    out: Vec<String>,
    skip: Option<String>,
    pre: usize,
    tables: Vec<bool>,
    newlines: usize,
    lists: Vec<Option<i64>>,
    item_pending: bool,
    marks: Vec<(String, usize, Option<String>)>,
}

impl Converter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            skip: None,
            pre: 0,
            tables: Vec::new(),
            newlines: 0,
            lists: Vec::new(),
            item_pending: false,
            marks: Vec::new(),
        }
    }

    fn handle_starttag(&mut self, tag: &str, attrs: &[(String, Option<String>)]) {
        if self.skip.is_some() {
            return;
        }
        if is_skip_tag(tag) {
            self.skip = Some(tag.to_string());
            return;
        }
        if matches!(tag, "tr" | "td" | "th") {
            self.end_cell();
        }
        if let Some((open, _)) = tag_markup(tag) {
            self.emit(open);
        }
        if is_capture_tag(tag) {
            if tag == "pre" {
                self.pre += 1;
            }
            let href = attrs
                .iter()
                .rev()
                .find(|(k, _)| k == "href")
                .and_then(|(_, v)| v.clone());
            self.marks.push((tag.to_string(), self.out.len(), href));
        } else if matches!(tag, "ul" | "ol") {
            self.newline(if self.lists.is_empty() { 2 } else { 1 });
            self.lists.push(if tag == "ol" {
                Some(ol_counter(attrs))
            } else {
                None
            });
        } else if tag == "li" {
            self.newline(1);
            self.item_pending = true;
        } else if tag == "br" {
            self.newlines = (self.newlines + 1).min(2);
        } else if tag == "table" {
            self.tables.push(false);
        } else if matches!(tag, "td" | "th") {
            if let Some(cell) = self.tables.last_mut() {
                *cell = true;
            }
        }
    }

    fn handle_endtag(&mut self, tag: &str) {
        if let Some(ref skip) = self.skip {
            if skip == tag {
                self.skip = None;
            }
            return;
        }
        if self.marks.iter().any(|(t, _, _)| t == tag) {
            while self.close_mark().as_deref() != Some(tag) {}
        }
        if matches!(tag, "tr" | "td" | "th" | "table") {
            self.end_cell();
        }
        if tag == "table" {
            self.tables.pop();
        }
        if let Some((_, close)) = tag_markup(tag) {
            self.emit(close);
        } else if matches!(tag, "ul" | "ol") && !self.lists.is_empty() {
            self.lists.pop();
            self.newline(if self.lists.is_empty() { 2 } else { 1 });
            self.item_pending = false;
        } else if tag == "li" {
            self.item_pending = false;
        }
    }

    fn handle_data(&mut self, raw: &str) {
        if self.skip.is_some() {
            return;
        }
        if self.pre == 0 {
            let collapsed = collapse_whitespace(raw);
            let at_line_start = self.newlines > 0
                || self.item_pending
                || self.out.last().is_none_or(|s| s.ends_with([' ', '\n']));
            let text = if at_line_start {
                py_trim_start(&collapsed)
            } else {
                &collapsed
            };
            self.write(text);
        } else {
            self.write(raw);
        }
    }

    fn newline(&mut self, count: usize) {
        self.newlines = self.newlines.max(count);
    }

    fn emit(&mut self, markup: &str) {
        let text = markup.trim_matches('\n');
        let lead = markup.len() - markup.trim_start_matches('\n').len();
        let trail = markup.len() - markup.trim_end_matches('\n').len();
        self.newline(lead);
        self.write(text);
        self.newline(trail);
    }

    fn write(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let mut prefix = String::new();
        if self.newlines > 0 && !self.out.is_empty() {
            if let Some(last) = self.out.last_mut() {
                let trimmed_len = last.trim_end_matches(' ').len();
                last.truncate(trimmed_len);
            }
            if !self.in_cell() {
                prefix.push_str(&"\n".repeat(self.newlines));
            } else if !text.chars().next().is_some_and(is_py_whitespace) {
                prefix.push(' ');
            }
        }
        if self.item_pending {
            prefix.push_str(&self.list_marker());
        }
        self.newlines = 0;
        self.item_pending = false;
        if !prefix.is_empty() {
            let n = self.out.len();
            for (_, start, _) in &mut self.marks {
                if *start == n {
                    *start += 1;
                }
            }
            self.out.push(prefix);
        }
        self.out.push(text.to_string());
    }

    fn in_cell(&self) -> bool {
        self.tables.last().copied().unwrap_or(false)
    }

    fn end_cell(&mut self) {
        if self.in_cell() {
            self.write(" |");
            if let Some(last) = self.tables.last_mut() {
                *last = false;
            }
        }
    }

    fn list_marker(&mut self) -> String {
        let indent = "  ".repeat(self.lists.len().saturating_sub(1));
        if let Some(Some(counter)) = self.lists.last_mut() {
            *counter += 1;
            return format!("{indent}{counter}. ");
        }
        format!("{indent}* ")
    }

    fn close_mark(&mut self) -> Option<String> {
        let (tag, start, href) = self.marks.pop()?;
        let captured: String = self.out[start..].concat();
        self.out.truncate(start);
        let text = if tag == "pre" {
            self.pre = self.pre.saturating_sub(1);
            let code = captured.trim_matches('\n');
            if code.is_empty() {
                String::new()
            } else {
                let f = fence(code, 3);
                format!("{f}\n{code}\n{f}")
            }
        } else if self.pre == 0 {
            wrap(&tag, href.as_deref(), &captured)
        } else {
            captured
        };
        self.out.push(text);
        Some(tag)
    }

    fn result(mut self) -> String {
        while !self.marks.is_empty() {
            self.close_mark();
        }
        py_trim(&self.out.concat()).to_string()
    }
}

fn is_tag_ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | b'\x0c' | b' ')
}

fn is_tag_ws_or_slash(b: u8) -> bool {
    is_tag_ws(b) || b == b'/'
}

fn is_attr_prev(b: u8) -> bool {
    matches!(
        b,
        b'\'' | b'"' | b'\t' | b'\n' | b'\r' | b'\x0c' | b' ' | b'/'
    )
}

fn skip_ws_non_close_slash(bytes: &[u8], mut p: usize) -> usize {
    while p < bytes.len() {
        if is_tag_ws(bytes[p]) || (bytes[p] == b'/' && bytes.get(p + 1) != Some(&b'>')) {
            p += 1;
        } else {
            break;
        }
    }
    p
}

fn locate_tag_end(raw: &str, start: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    if !bytes.get(start).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut p = start + 1;
    while p < bytes.len() && !is_tag_ws_or_slash(bytes[p]) && bytes[p] != b'>' {
        p += 1;
    }
    while p < bytes.len() && is_tag_ws_or_slash(bytes[p]) {
        p += 1;
    }
    loop {
        if p >= bytes.len()
            || bytes[p] == b'>'
            || is_tag_ws_or_slash(bytes[p])
            || p == 0
            || !is_attr_prev(bytes[p - 1])
        {
            break;
        }
        p += 1;
        while p < bytes.len()
            && !is_tag_ws_or_slash(bytes[p])
            && bytes[p] != b'='
            && bytes[p] != b'>'
        {
            p += 1;
        }
        let save = p;
        while p < bytes.len() && is_tag_ws(bytes[p]) {
            p += 1;
        }
        if bytes.get(p) == Some(&b'=') {
            p += 1;
            while p < bytes.len() && is_tag_ws(bytes[p]) {
                p += 1;
            }
            match bytes.get(p) {
                Some(&q @ (b'\'' | b'"')) => {
                    if let Some(rel) = bytes[p + 1..].iter().position(|&b| b == q) {
                        p = p + 1 + rel + 1;
                    } else {
                        p = save;
                    }
                }
                _ => {
                    while p < bytes.len() && !is_tag_ws(bytes[p]) && bytes[p] != b'>' {
                        p += 1;
                    }
                }
            }
        } else {
            p = save;
        }
        while p < bytes.len() && is_tag_ws_or_slash(bytes[p]) {
            p += 1;
        }
    }
    if bytes.get(p) == Some(&b'>') {
        Some(p + 1)
    } else {
        None
    }
}

fn find_cdata_end(raw: &str, start: usize, elem: &str) -> Option<usize> {
    let bytes = raw.as_bytes();
    let elem_bytes = elem.as_bytes();
    let need = 2 + elem_bytes.len();
    let mut i = start;
    while i + need < bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + need].eq_ignore_ascii_case(elem_bytes)
        {
            let next = bytes[i + need];
            if is_tag_ws_or_slash(next) || next == b'>' {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn parse_comment_end(raw: &str, i: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut p = i + 4;
    while p + 2 < bytes.len() {
        if bytes[p] == b'-' && bytes[p + 1] == b'-' {
            if bytes[p + 2] == b'>' {
                return Some(p + 3);
            }
            if bytes[p + 2] == b'!' && bytes.get(p + 3) == Some(&b'>') {
                return Some(p + 4);
            }
        }
        p += 1;
    }
    if bytes.get(i + 4) == Some(&b'>') {
        Some(i + 5)
    } else if bytes.get(i + 4) == Some(&b'-') && bytes.get(i + 5) == Some(&b'>') {
        Some(i + 6)
    } else {
        None
    }
}

fn unescape(s: &str) -> String {
    html_escape::decode_html_entities(s).into_owned()
}

fn parse_html(raw: &str, conv: &mut Converter) {
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut cdata_elem: Option<String> = None;
    let mut escapable = true;

    while i < n {
        let j = if let Some(ref elem) = cdata_elem {
            if elem == "plaintext" {
                break;
            }
            match find_cdata_end(raw, i, elem) {
                Some(pos) => pos,
                None => break,
            }
        } else {
            raw[i..].find('<').map_or(n, |rel| i + rel)
        };

        if i < j {
            if escapable {
                conv.handle_data(&unescape(&raw[i..j]));
            } else {
                conv.handle_data(&raw[i..j]);
            }
        }
        i = j;
        if i == n {
            break;
        }

        let next = bytes.get(i + 1).copied();
        if next.is_some_and(|b| b.is_ascii_alphabetic()) {
            let Some(endpos) = locate_tag_end(raw, i + 1) else {
                i = n;
                break;
            };
            let mut k = i + 2;
            while k < endpos && !is_tag_ws_or_slash(bytes[k]) && bytes[k] != b'>' {
                k += 1;
            }
            let tag = raw[i + 1..k].to_lowercase();
            k = skip_ws_non_close_slash(bytes, k);

            let mut attrs: Vec<(String, Option<String>)> = Vec::new();
            while k < endpos {
                if bytes[k] == b'>'
                    || is_tag_ws_or_slash(bytes[k])
                    || k == 0
                    || !is_attr_prev(bytes[k - 1])
                {
                    break;
                }
                let name_start = k;
                k += 1;
                while k < endpos
                    && !is_tag_ws_or_slash(bytes[k])
                    && bytes[k] != b'='
                    && bytes[k] != b'>'
                {
                    k += 1;
                }
                let attr_name = raw[name_start..k].to_lowercase();

                let save = k;
                while k < endpos && is_tag_ws(bytes[k]) {
                    k += 1;
                }
                let attr_val = if bytes.get(k) == Some(&b'=') {
                    k += 1;
                    while k < endpos && is_tag_ws(bytes[k]) {
                        k += 1;
                    }
                    let raw_val = match bytes.get(k) {
                        Some(&q @ (b'\'' | b'"')) => {
                            if let Some(rel) = bytes[k + 1..endpos].iter().position(|&b| b == q) {
                                let v = &raw[k + 1..k + 1 + rel];
                                k = k + 1 + rel + 1;
                                Some(v)
                            } else {
                                k = save;
                                None
                            }
                        }
                        _ => {
                            let vs = k;
                            while k < endpos && !is_tag_ws(bytes[k]) && bytes[k] != b'>' {
                                k += 1;
                            }
                            Some(&raw[vs..k])
                        }
                    };
                    raw_val.map(|v| {
                        if v.is_empty() {
                            String::new()
                        } else {
                            unescape(v)
                        }
                    })
                } else {
                    k = save;
                    None
                };

                attrs.push((attr_name, attr_val));
                k = skip_ws_non_close_slash(bytes, k);
            }

            let end = py_trim(&raw[k..endpos]);
            if end != ">" && end != "/>" {
                conv.handle_data(&raw[i..endpos]);
            } else if end.ends_with("/>") {
                conv.handle_starttag(&tag, &attrs);
                conv.handle_endtag(&tag);
            } else {
                conv.handle_starttag(&tag, &attrs);
                if is_cdata_elem(&tag) {
                    cdata_elem = Some(tag);
                    escapable = false;
                } else if is_rcdata_elem(&tag) {
                    cdata_elem = Some(tag);
                    escapable = true;
                }
            }
            i = endpos;
        } else if raw[i..].starts_with("</") {
            if !raw[i + 2..].contains('>') {
                if i + 2 == n {
                    conv.handle_data("</");
                }
                i = n;
                break;
            }
            if !bytes.get(i + 2).is_some_and(u8::is_ascii_alphabetic) {
                if bytes.get(i + 2) == Some(&b'>') {
                    i += 3;
                } else if let Some(rel) = raw[i + 2..].find('>') {
                    i = i + 2 + rel + 1;
                } else {
                    i = n;
                }
                continue;
            }
            let Some(endpos) = locate_tag_end(raw, i + 2) else {
                i = n;
                break;
            };
            let mut k = i + 3;
            while k < endpos && !is_tag_ws_or_slash(bytes[k]) && bytes[k] != b'>' {
                k += 1;
            }
            let tag = raw[i + 2..k].to_lowercase();
            conv.handle_endtag(&tag);
            cdata_elem = None;
            escapable = true;
            i = endpos;
        } else if raw[i..].starts_with("<!--") {
            i = parse_comment_end(raw, i).unwrap_or(n);
        } else if raw[i..].starts_with("<?") {
            i = raw[i + 2..].find('>').map_or(n, |rel| i + 2 + rel + 1);
        } else if raw[i..].starts_with("<!") {
            if raw[i..].starts_with("<![CDATA[") {
                i = raw[i + 9..].find("]]>").map_or(n, |rel| i + 9 + rel + 3);
            } else if bytes
                .get(i..i + 9)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"<!doctype"))
            {
                i = raw[i + 9..].find('>').map_or(n, |rel| i + 9 + rel + 1);
            } else if raw[i..].starts_with("<![") {
                i = raw[i + 3..].find('>').map_or(n, |rel| i + 3 + rel + 1);
            } else {
                i = raw[i + 2..].find('>').map_or(n, |rel| i + 2 + rel + 1);
            }
        } else {
            conv.handle_data("<");
            i += 1;
        }
    }

    if i < n {
        if escapable {
            conv.handle_data(&unescape(&raw[i..n]));
        } else {
            conv.handle_data(&raw[i..n]);
        }
    }
}

/// Convert `html_content` into readable Markdown (links kept, images and scripts dropped).
pub fn html_to_markdown(html_content: &str) -> String {
    let mut converter = Converter::new();
    parse_html(html_content, &mut converter);
    converter.result()
}
