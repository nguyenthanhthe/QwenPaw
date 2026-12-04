//! The Rust port of `src/qwenpaw/agents/tools/_html_to_markdown.py`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::OnceLock;

type Attrs = Vec<(String, Option<String>)>;
type TagScan = (usize, usize, String, Attrs);

fn is_py_ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn py_trim(s: &str) -> &str {
    s.trim_matches(is_py_ws)
}

fn collapse_ws(s: &str) -> String {
    let (mut out, mut in_ws) = (String::with_capacity(s.len()), false);
    for c in s.chars() {
        if is_py_ws(c) {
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

fn fence(code: &str, minimum: usize) -> String {
    let (mut longest, mut cur) = (0usize, 0usize);
    for b in code.bytes() {
        cur = if b == b'`' { cur + 1 } else { 0 };
        longest = longest.max(cur);
    }
    "`".repeat(minimum.max(longest + 1))
}

fn wrap(tag: &str, href: Option<&str>, text: &str) -> String {
    let core = py_trim(text);
    if core.is_empty() {
        return text.to_string();
    }
    let lead = &text[..text.len() - text.trim_start_matches(is_py_ws).len()];
    let trail = &text[text.trim_end_matches(is_py_ws).len()..];

    let wrapped = if tag == "blockquote" {
        core.split('\n')
            .map(|l| format!("> {l}").trim_end_matches(is_py_ws).to_string())
            .collect::<Vec<_>>()
            .join("\n")
    } else if core.contains("```") {
        core.to_string()
    } else if let Some(m) = inline_marker(tag) {
        if tag == "code" {
            let mark = fence(core, 1);
            if mark.len() > 1 {
                format!("{mark} {core} {mark}")
            } else {
                format!("{mark}{core}{mark}")
            }
        } else {
            format!("{m}{core}{m}")
        }
    } else if let Some(h) = href
        && !h.is_empty()
        && !["#", "javascript:", "vbscript:", "data:"]
            .iter()
            .any(|p| py_trim(h).to_lowercase().starts_with(p))
    {
        let stripped: Vec<&str> = core
            .split('\n')
            .map(|l| {
                let n = l.bytes().take_while(|&b| b == b'#').count();
                if (1..=6).contains(&n) && l.as_bytes().get(n) == Some(&b' ') {
                    &l[n + 1..]
                } else {
                    l
                }
            })
            .collect();
        let label = collapse_ws(&stripped.join("\n"));
        let esc = py_trim(h)
            .replace('(', "\\(")
            .replace(')', "\\)")
            .replace(' ', "%20");
        format!("[{label}]({esc})")
    } else {
        core.to_string()
    };

    format!("{lead}{wrapped}{trail}")
}

fn ol_counter(attrs: &[(String, Option<String>)]) -> i64 {
    attrs
        .iter()
        .rev()
        .find(|(k, _)| k == "start")
        .and_then(|(_, v)| v.as_deref())
        .filter(|s| !s.is_empty())
        .and_then(|s| py_trim(s).parse::<i64>().ok())
        .map_or(0, |n| n - 1)
}

#[derive(Default)]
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
    fn handle_starttag(&mut self, tag: &str, attrs: &[(String, Option<String>)]) {
        if self.skip.is_some() {
            return;
        }
        if matches!(tag, "script" | "style" | "title" | "iframe") {
            self.skip = Some(tag.to_string());
            return;
        }
        if matches!(tag, "tr" | "td" | "th") {
            self.end_cell();
        }
        if let Some((open, _)) = tag_markup(tag) {
            self.emit(open);
        }
        if matches!(tag, "a" | "pre" | "blockquote") || inline_marker(tag).is_some() {
            self.pre += usize::from(tag == "pre");
            let href = attrs
                .iter()
                .rev()
                .find(|(k, _)| k == "href")
                .and_then(|(_, v)| v.clone());
            self.marks.push((tag.to_string(), self.out.len(), href));
        } else if matches!(tag, "ul" | "ol") {
            self.newlines = self.newlines.max(if self.lists.is_empty() { 2 } else { 1 });
            self.lists.push((tag == "ol").then(|| ol_counter(attrs)));
        } else if tag == "li" {
            self.newlines = self.newlines.max(1);
            self.item_pending = true;
        } else if tag == "br" {
            self.newlines = (self.newlines + 1).min(2);
        } else if tag == "table" {
            self.tables.push(false);
        } else if matches!(tag, "td" | "th")
            && let Some(cell) = self.tables.last_mut()
        {
            *cell = true;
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
            self.newlines = self.newlines.max(if self.lists.is_empty() { 2 } else { 1 });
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
            let collapsed = collapse_ws(raw);
            let at_start = self.newlines > 0
                || self.item_pending
                || self.out.last().is_none_or(|s| s.ends_with([' ', '\n']));
            let text = if at_start {
                collapsed.trim_start_matches(is_py_ws)
            } else {
                &collapsed
            };
            self.write(text);
        } else {
            self.write(raw);
        }
    }

    fn emit(&mut self, markup: &str) {
        self.newlines = self
            .newlines
            .max(markup.len() - markup.trim_start_matches('\n').len());
        self.write(markup.trim_matches('\n'));
        self.newlines = self
            .newlines
            .max(markup.len() - markup.trim_end_matches('\n').len());
    }

    fn write(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let mut prefix = String::new();
        if self.newlines > 0 && !self.out.is_empty() {
            if let Some(last) = self.out.last_mut() {
                last.truncate(last.trim_end_matches(' ').len());
            }
            if !self.tables.last().copied().unwrap_or(false) {
                prefix.push_str(&"\n".repeat(self.newlines));
            } else if !text.chars().next().is_some_and(is_py_ws) {
                prefix.push(' ');
            }
        }
        if self.item_pending {
            let indent = "  ".repeat(self.lists.len().saturating_sub(1));
            if let Some(Some(counter)) = self.lists.last_mut() {
                *counter += 1;
                prefix.push_str(&format!("{indent}{counter}. "));
            } else {
                prefix.push_str(&format!("{indent}* "));
            }
        }
        self.newlines = 0;
        self.item_pending = false;
        if !prefix.is_empty() {
            let n = self.out.len();
            for (_, start, _) in &mut self.marks {
                *start += usize::from(*start == n);
            }
            self.out.push(prefix);
        }
        self.out.push(text.to_string());
    }

    fn end_cell(&mut self) {
        if self.tables.last().copied().unwrap_or(false) {
            self.write(" |");
            if let Some(last) = self.tables.last_mut() {
                *last = false;
            }
        }
    }

    fn close_mark(&mut self) -> Option<String> {
        let (tag, start, href) = self.marks.pop()?;
        let captured = self.out[start..].concat();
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

const WIN1252: [char; 32] = [
    '\u{20ac}', '\u{0081}', '\u{201a}', '\u{0192}', '\u{201e}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02c6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008d}', '\u{017d}', '\u{008f}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02dc}', '\u{2122}', '\u{0161}', '\u{203a}', '\u{0153}', '\u{009d}', '\u{017e}', '\u{0178}',
];

fn entity_map() -> &'static HashMap<&'static str, &'static str> {
    static MAP: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| {
        entities::ENTITIES
            .iter()
            .filter_map(|e| e.entity.strip_prefix('&').map(|k| (k, e.characters)))
            .collect()
    })
}

fn decode_numeric_ref(num: u32) -> Option<char> {
    match num {
        0 | 0xd800..=0xdfff => Some('\u{fffd}'),
        0x80..=0x9f => Some(WIN1252[(num - 0x80) as usize]),
        n if n > 0x10ffff => Some('\u{fffd}'),
        0x01..=0x08 | 0x0b | 0x0e..=0x1f | 0x7f | 0xfdd0..=0xfdef => None,
        n if (n & 0xfffe) == 0xfffe => None,
        n => char::from_u32(n),
    }
}

fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let (map, bytes) = (entity_map(), s.as_bytes());
    let (mut out, mut i) = (String::with_capacity(s.len()), 0);
    while i < bytes.len() {
        if bytes[i] != b'&' {
            let next = s[i..].find('&').map_or(bytes.len(), |r| i + r);
            out.push_str(&s[i..next]);
            i = next;
            continue;
        }
        let rest = &bytes[i + 1..];
        if rest.first() == Some(&b'#') {
            let (hex, start) = match rest.get(1) {
                Some(b'x' | b'X') => (true, 2),
                _ => (false, 1),
            };
            let end = start
                + rest[start..]
                    .iter()
                    .take_while(|b| {
                        if hex {
                            b.is_ascii_hexdigit()
                        } else {
                            b.is_ascii_digit()
                        }
                    })
                    .count();
            if end > start {
                let num =
                    u32::from_str_radix(&s[i + 1 + start..i + 1 + end], if hex { 16 } else { 10 })
                        .unwrap_or(0x110000);
                if let Some(ch) = decode_numeric_ref(num) {
                    out.push(ch);
                }
                i += 1 + end + usize::from(rest.get(end) == Some(&b';'));
                continue;
            }
        }
        let (mut chars_seen, mut end) = (0usize, i + 1);
        for ch in s[i + 1..].chars() {
            if chars_seen == 32 || matches!(ch, '\t' | '\n' | '\x0c' | ' ' | '<' | '&' | '#' | ';')
            {
                break;
            }
            end += ch.len_utf8();
            chars_seen += 1;
        }
        if chars_seen > 0 {
            end += usize::from(bytes.get(end) == Some(&b';'));
            let tok = &s[i + 1..end];
            if let Some(rep) = map.get(tok) {
                out.push_str(rep);
            } else if let Some((idx, rep)) = tok
                .char_indices()
                .rev()
                .filter(|(idx, _)| *idx >= 2)
                .find_map(|(idx, _)| map.get(&tok[..idx]).map(|r| (idx, *r)))
            {
                out.push_str(rep);
                out.push_str(&tok[idx..]);
            } else {
                out.push('&');
                out.push_str(tok);
            }
            i = end;
        } else {
            out.push('&');
            i += 1;
        }
    }
    out
}

fn is_tag_ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | b'\x0c' | b' ')
}

fn is_attr_prev(b: u8) -> bool {
    is_tag_ws(b) || matches!(b, b'\'' | b'"' | b'/')
}

fn scan_tag(raw: &str, start: usize, parse_attrs: bool) -> Option<TagScan> {
    let bytes = raw.as_bytes();
    if !bytes.get(start).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut p = start + 1;
    while p < bytes.len() && !is_tag_ws(bytes[p]) && !matches!(bytes[p], b'/' | b'>') {
        p += 1;
    }
    let tag = raw[start..p].to_lowercase();
    let skip_ws_slash = |mut q: usize, stop_close: bool| -> usize {
        while q < bytes.len()
            && (is_tag_ws(bytes[q])
                || (bytes[q] == b'/' && (!stop_close || bytes.get(q + 1) != Some(&b'>'))))
        {
            q += 1;
        }
        q
    };
    let (mut loc, mut attr_k) = (skip_ws_slash(p, false), skip_ws_slash(p, true));
    let (mut attrs, mut attr_stopped) = (Vec::new(), false);

    while loc < bytes.len()
        && !is_tag_ws(bytes[loc])
        && !matches!(bytes[loc], b'/' | b'>')
        && loc > 0
        && is_attr_prev(bytes[loc - 1])
    {
        let name_start = loc;
        loc += 1;
        while loc < bytes.len()
            && !is_tag_ws(bytes[loc])
            && !matches!(bytes[loc], b'/' | b'=' | b'>')
        {
            loc += 1;
        }
        let (name_end, save) = (loc, loc);
        while loc < bytes.len() && is_tag_ws(bytes[loc]) {
            loc += 1;
        }
        let raw_val = if bytes.get(loc) == Some(&b'=') {
            loc += 1;
            while loc < bytes.len() && is_tag_ws(bytes[loc]) {
                loc += 1;
            }
            match bytes.get(loc) {
                Some(&q @ (b'\'' | b'"')) => {
                    if let Some(rel) = bytes[loc + 1..].iter().position(|&b| b == q) {
                        let v = &raw[loc + 1..loc + 1 + rel];
                        loc += rel + 2;
                        Some(v)
                    } else {
                        loc = save;
                        None
                    }
                }
                _ => {
                    let vs = loc;
                    while loc < bytes.len() && !is_tag_ws(bytes[loc]) && bytes[loc] != b'>' {
                        loc += 1;
                    }
                    Some(&raw[vs..loc])
                }
            }
        } else {
            loc = save;
            None
        };
        if parse_attrs && !attr_stopped {
            if name_start == attr_k {
                attrs.push((
                    raw[name_start..name_end].to_lowercase(),
                    raw_val.map(unescape),
                ));
                attr_k = skip_ws_slash(loc, true);
            } else {
                attr_stopped = true;
            }
        }
        loc = skip_ws_slash(loc, false);
    }
    (bytes.get(loc) == Some(&b'>')).then_some((loc + 1, attr_k, tag, attrs))
}

fn find_cdata_end(raw: &str, start: usize, elem: &str) -> Option<usize> {
    let (bytes, eb, need) = (raw.as_bytes(), elem.as_bytes(), 2 + elem.len());
    (start..bytes.len().saturating_sub(need)).find(|&i| {
        bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + need].eq_ignore_ascii_case(eb)
            && (is_tag_ws(bytes[i + need]) || matches!(bytes[i + need], b'/' | b'>'))
    })
}

fn parse_comment_end(bytes: &[u8], i: usize) -> Option<usize> {
    for p in (i + 4)..bytes.len().saturating_sub(2) {
        if bytes[p] == b'-' && bytes[p + 1] == b'-' {
            if bytes[p + 2] == b'>' {
                return Some(p + 3);
            }
            if bytes[p + 2] == b'!' && bytes.get(p + 3) == Some(&b'>') {
                return Some(p + 4);
            }
        }
    }
    if bytes.get(i + 4) == Some(&b'>') {
        Some(i + 5)
    } else if bytes.get(i + 4) == Some(&b'-') && bytes.get(i + 5) == Some(&b'>') {
        Some(i + 6)
    } else {
        None
    }
}

fn emit_chunk(conv: &mut Converter, chunk: &str, escapable: bool) {
    if escapable {
        conv.handle_data(&unescape(chunk));
    } else {
        conv.handle_data(chunk);
    }
}

fn parse_html(raw: &str, conv: &mut Converter) {
    let (bytes, n) = (raw.as_bytes(), raw.len());
    let (mut i, mut cdata_elem, mut escapable) = (0usize, None::<String>, true);

    while i < n {
        let j = match cdata_elem.as_deref() {
            Some("plaintext") => break,
            Some(elem) => match find_cdata_end(raw, i, elem) {
                Some(pos) => pos,
                None => break,
            },
            None => raw[i..].find('<').map_or(n, |r| i + r),
        };
        if i < j {
            emit_chunk(conv, &raw[i..j], escapable);
        }
        i = j;
        if i == n {
            break;
        }
        if bytes.get(i + 1).is_some_and(u8::is_ascii_alphabetic) {
            let Some((endpos, tail, tag, attrs)) = scan_tag(raw, i + 1, true) else {
                i = n;
                break;
            };
            let end = py_trim(&raw[tail..endpos]);
            if end != ">" && end != "/>" {
                conv.handle_data(&raw[i..endpos]);
            } else if end.ends_with("/>") {
                conv.handle_starttag(&tag, &attrs);
                conv.handle_endtag(&tag);
            } else {
                conv.handle_starttag(&tag, &attrs);
                if matches!(
                    tag.as_str(),
                    "script" | "style" | "xmp" | "iframe" | "noembed" | "noframes" | "plaintext"
                ) {
                    cdata_elem = Some(tag);
                    escapable = false;
                } else if matches!(tag.as_str(), "textarea" | "title") {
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
                i = raw[i + 2..].find('>').map_or(n, |r| i + 3 + r);
                continue;
            }
            let Some((endpos, _, tag, _)) = scan_tag(raw, i + 2, false) else {
                i = n;
                break;
            };
            conv.handle_endtag(&tag);
            (cdata_elem, escapable, i) = (None, true, endpos);
        } else if raw[i..].starts_with("<!--") {
            i = parse_comment_end(bytes, i).unwrap_or(n);
        } else if raw[i..].starts_with("<![CDATA[") {
            i = raw[i + 9..].find("]]>").map_or(n, |r| i + 12 + r);
        } else if raw[i..].starts_with("<?") || raw[i..].starts_with("<!") {
            i = raw[i + 2..].find('>').map_or(n, |r| i + 3 + r);
        } else {
            conv.handle_data("<");
            i += 1;
        }
    }
    if i < n {
        emit_chunk(conv, &raw[i..n], escapable);
    }
}

/// Port of `html_to_markdown` (`src/qwenpaw/agents/tools/_html_to_markdown.py:242`).
pub fn html_to_markdown(html_content: String) -> Result<String, String> {
    let mut converter = Converter::default();
    parse_html(&html_content, &mut converter);
    Ok(converter.result())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_and_entities() {
        assert_eq!(
            html_to_markdown("<h2>Title <em>here</em></h2><p>A <b>bold</b> <a href='https://x.com'>link</a> &amp; &notanentity; &amp</p>".into()),
            Ok("## Title *here*\n\nA **bold** [link](https://x.com) & ¬anentity; &".into())
        );
        assert_eq!(
            html_to_markdown(
                "<table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table>".into()
            ),
            Ok("| A | B |\n| 1 | 2 |".into())
        );
    }
}
