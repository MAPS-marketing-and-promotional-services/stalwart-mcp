//! Deterministic plain-text extraction, quoted-reply stripping, and character
//! truncation for agent context hygiene.

/// Convert HTML email content into readable plain text.
///
/// Strips `<style>`, `<script>`, and `<head>` blocks, turns block/line-break
/// tags into newlines, removes remaining tags, decodes common HTML entities,
/// and collapses excess blank lines.
pub fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i] == b'<' {
            // Find end of tag
            let tag_start = i + 1;
            let Some(rel_end) = html[tag_start..].find('>') else {
                break;
            };
            let tag_end = tag_start + rel_end;
            let raw_tag = html[tag_start..tag_end].trim();

            // HTML comment <!-- ... -->
            if raw_tag.starts_with("!--") {
                if let Some(comment_end) = html[tag_start..].find("-->") {
                    i = tag_start + comment_end + 3;
                } else {
                    break;
                }
                continue;
            }

            let lower_name = raw_tag
                .trim_start_matches('/')
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();

            let is_closing = raw_tag.starts_with('/');

            if !is_closing && matches!(lower_name.as_str(), "style" | "script" | "head") {
                let close_needle = format!("</{lower_name}");
                let rest = &html[tag_end + 1..];
                if let Some(pos) = find_ascii_case_insensitive(rest, &close_needle) {
                    let after_close = &rest[pos + close_needle.len()..];
                    if let Some(gt) = after_close.find('>') {
                        i = tag_end + 1 + pos + close_needle.len() + gt + 1;
                        continue;
                    }
                }
                break;
            }

            if matches!(
                lower_name.as_str(),
                "br" | "p" | "div" | "tr" | "li" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "hr"
            ) {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            } else if matches!(lower_name.as_str(), "td" | "th")
                && !out.ends_with(['\n', '\t', ' '])
            {
                out.push('\t');
            }

            i = tag_end + 1;
        } else {
            let next_lt = html[i..].find('<').map_or(len, |rel| i + rel);
            let segment = &html[i..next_lt];
            decode_entities_into(segment, &mut out);
            i = next_lt;
        }
    }

    normalize_whitespace(&out)
}

fn find_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| {
        h[i..i + n.len()]
            .iter()
            .zip(n.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

fn decode_entities_into(input: &str, out: &mut String) {
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';')
            && semi <= 12
        {
            let entity = &after[..semi];
            if let Some(decoded) = decode_entity(entity) {
                out.push_str(&decoded);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
}

fn decode_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".into()),
        "lt" => Some("<".into()),
        "gt" => Some(">".into()),
        "quot" => Some("\"".into()),
        "apos" | "#39" => Some("'".into()),
        "nbsp" | "#160" => Some(" ".into()),
        "mdash" => Some("--".into()),
        "ndash" => Some("-".into()),
        "hellip" => Some("...".into()),
        "copy" => Some("(c)".into()),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            u32::from_str_radix(&entity[2..], 16)
                .ok()
                .and_then(char::from_u32)
                .map(|c| c.to_string())
        }
        _ if entity.starts_with('#') => entity[1..]
            .parse::<u32>()
            .ok()
            .and_then(char::from_u32)
            .map(|c| c.to_string()),
        _ => None,
    }
}

fn normalize_whitespace(input: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;

    for raw_line in input.lines() {
        let mut collapsed = String::new();
        let mut prev_space = false;
        for ch in raw_line.trim().chars() {
            if ch == '\t' {
                if !collapsed.ends_with('\t') && !collapsed.is_empty() {
                    collapsed.push('\t');
                }
                prev_space = false;
            } else if ch.is_whitespace() {
                if !prev_space {
                    collapsed.push(' ');
                    prev_space = true;
                }
            } else {
                collapsed.push(ch);
                prev_space = false;
            }
        }
        let line = collapsed.trim().to_string();
        if line.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !lines.is_empty() {
                lines.push(String::new());
            }
        } else {
            blank_run = 0;
            lines.push(line);
        }
    }

    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines.join("\n")
}

/// Strip quoted reply history from a plain-text email body so thread hydration
/// keeps only the new message content.
///
/// Falls back to the original text if stripping would leave the body empty.
pub fn strip_quoted_reply(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut cut_at = lines.len();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if is_reply_divider(trimmed, &lines[idx..]) {
            cut_at = idx;
            break;
        }
    }

    let mut kept = lines[..cut_at].to_vec();
    while kept
        .last()
        .is_some_and(|l| l.trim().is_empty() || l.trim().starts_with('>'))
    {
        kept.pop();
    }

    let result = kept.join("\n").trim().to_string();
    if result.is_empty() {
        text.trim().to_string()
    } else {
        result
    }
}

fn is_reply_divider(trimmed: &str, remaining: &[&str]) -> bool {
    // Classic Outlook separator
    if trimmed.starts_with("-----Original Message-----")
        || trimmed.starts_with("________________________________")
    {
        return true;
    }

    // Gmail / Apple Mail "On <date>, <name> wrote:" (can wrap across 2 lines)
    if trimmed.starts_with("On ")
        && (trimmed.ends_with("wrote:")
            || remaining
                .get(1)
                .is_some_and(|next| next.trim().ends_with("wrote:")))
    {
        return true;
    }

    // Outlook header block: "From: ..." followed within 3 lines by "Sent:" or "Date:"
    if trimmed.starts_with("From:") {
        let has_sent_or_date = remaining.iter().skip(1).take(3).any(|l| {
            let t = l.trim();
            t.starts_with("Sent:") || t.starts_with("Date:")
        });
        if has_sent_or_date {
            return true;
        }
    }

    false
}

/// Truncate `text` to at most `max_chars` Unicode scalar values.
/// Returns `(result, was_truncated)`.
pub fn truncate_chars(text: &str, max_chars: usize) -> (String, bool) {
    if max_chars == 0 {
        return (String::new(), !text.is_empty());
    }
    match text.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => (text[..byte_idx].to_string(), true),
        None => (text.to_string(), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_to_text_strips_style_script_and_converts_blocks() {
        let html = r#"<html><head><style>body { color: red; }</style></head>
            <body><div>Hi Alicia &amp; team,</div>
            <p>Please see <b>MAS 6136</b> R2 quote.<br/>Total: RM 1,929.96</p>
            <script>alert("x")</script></body></html>"#;
        let text = html_to_text(html);
        assert!(!text.contains("color: red"), "{text}");
        assert!(!text.contains("alert"), "{text}");
        assert!(text.contains("Hi Alicia & team,"), "{text}");
        assert!(text.contains("MAS 6136"), "{text}");
        assert!(text.contains("RM 1,929.96"), "{text}");
    }

    #[test]
    fn strip_quoted_reply_removes_outlook_and_gmail_history() {
        let outlook = "Approved, please proceed.\n\nFrom: Nat <nat@mapsww-asia.com>\nSent: Monday, Dec 1, 2026 10:00 AM\nTo: Client\nSubject: MAS 6136\n\nOld text here.";
        assert_eq!(strip_quoted_reply(outlook), "Approved, please proceed.");

        let gmail = "Looks good!\n\nOn Tue, Dec 2, 2026 at 3:00 PM Nat <nat@mapsww-asia.com> wrote:\n> Previous message";
        assert_eq!(strip_quoted_reply(gmail), "Looks good!");
    }

    #[test]
    fn strip_quoted_reply_keeps_original_if_only_quote() {
        let only_quote = "From: A\nSent: Today\nBody";
        assert_eq!(strip_quoted_reply(only_quote), only_quote);
    }

    #[test]
    fn truncate_chars_respects_unicode_boundaries() {
        let (s, trunc) = truncate_chars("RM 500 — café", 11);
        assert_eq!(s, "RM 500 — ca");
        assert!(trunc);

        let (s, trunc) = truncate_chars("short", 10);
        assert_eq!(s, "short");
        assert!(!trunc);
    }
}
