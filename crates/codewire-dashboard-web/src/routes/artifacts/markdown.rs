//! Safe server-side Markdown renderer for Codewire Artifacts
//! (`docs/dev/ARTIFACTS.md`, #8074).
//!
//! Renders common Markdown constructs to HTML and passes every output byte
//! through a strict `ammonia` allowlist so untrusted agent/user Markdown can
//! never inject scripts, styles, iframes, event handlers, or `javascript:`
//! links onto the dashboard origin.

use std::collections::HashSet;
use std::fmt::Write as _;

/// Renders UTF-8 Markdown into strictly sanitized HTML safe for inline display
/// on the dashboard origin.
pub(crate) fn render_sanitized_markdown(source: &str) -> String {
    let raw_html = markdown_to_html(source);
    sanitize_html(&raw_html)
}

fn sanitize_html(raw_html: &str) -> String {
    let tags: HashSet<&str> = [
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "p",
        "br",
        "hr",
        "blockquote",
        "pre",
        "code",
        "ul",
        "ol",
        "li",
        "strong",
        "em",
        "del",
        "a",
        "table",
        "thead",
        "tbody",
        "tr",
        "th",
        "td",
    ]
    .into_iter()
    .collect();
    let schemes: HashSet<&str> = ["https", "http", "mailto"].into_iter().collect();

    ammonia::Builder::default()
        .tags(tags)
        .url_schemes(schemes)
        .url_relative(ammonia::UrlRelative::Deny)
        .link_rel(Some("noopener noreferrer nofollow"))
        .clean(raw_html)
        .to_string()
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_inline(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < chars.len() {
        // Inline code: `...`
        if chars[i] == '`'
            && let Some(end) = chars[i + 1..].iter().position(|&c| c == '`')
        {
            let inner: String = chars[i + 1..i + 1 + end].iter().collect();
            let _ = write!(out, "<code>{}</code>", escape_html(&inner));
            i += end + 2;
            continue;
        }
        // Link: [label](url)
        if chars[i] == '['
            && let Some(close_bracket) = chars[i + 1..].iter().position(|&c| c == ']')
        {
            let after = i + 1 + close_bracket + 1;
            if after < chars.len()
                && chars[after] == '('
                && let Some(close_paren) = chars[after + 1..].iter().position(|&c| c == ')')
            {
                let label: String = chars[i + 1..i + 1 + close_bracket].iter().collect();
                let url: String = chars[after + 1..after + 1 + close_paren].iter().collect();
                let _ = write!(
                    out,
                    "<a href=\"{}\">{}</a>",
                    escape_html(url.trim()),
                    escape_html(&label)
                );
                i = after + 1 + close_paren + 1;
                continue;
            }
        }
        // Strong: **...**
        if i + 1 < chars.len()
            && chars[i] == '*'
            && chars[i + 1] == '*'
            && let Some(end) = find_double(&chars[i + 2..], '*')
        {
            let inner: String = chars[i + 2..i + 2 + end].iter().collect();
            let _ = write!(out, "<strong>{}</strong>", escape_html(&inner));
            i += end + 4;
            continue;
        }
        // Emphasis: *...*
        if chars[i] == '*'
            && let Some(end) = chars[i + 1..].iter().position(|&c| c == '*')
            && end > 0
        {
            let inner: String = chars[i + 1..i + 1 + end].iter().collect();
            let _ = write!(out, "<em>{}</em>", escape_html(&inner));
            i += end + 2;
            continue;
        }
        match chars[i] {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
        i += 1;
    }
    out
}

fn find_double(slice: &[char], target: char) -> Option<usize> {
    (0..slice.len().saturating_sub(1)).find(|&idx| slice[idx] == target && slice[idx + 1] == target)
}

fn markdown_to_html(source: &str) -> String {
    let mut out = String::with_capacity(source.len() + 128);
    let mut in_code_block = false;
    let mut in_ul = false;
    let mut in_ol = false;
    let mut paragraph: Vec<&str> = Vec::new();

    let flush_paragraph = |out: &mut String, paragraph: &mut Vec<&str>| {
        if !paragraph.is_empty() {
            out.push_str("<p>");
            for (idx, line) in paragraph.iter().enumerate() {
                if idx > 0 {
                    out.push(' ');
                }
                out.push_str(&render_inline(line));
            }
            out.push_str("</p>\n");
            paragraph.clear();
        }
    };
    let close_lists = |out: &mut String, in_ul: &mut bool, in_ol: &mut bool| {
        if *in_ul {
            out.push_str("</ul>\n");
            *in_ul = false;
        }
        if *in_ol {
            out.push_str("</ol>\n");
            *in_ol = false;
        }
    };

    for raw_line in source.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();

        if trimmed.starts_with("```") {
            flush_paragraph(&mut out, &mut paragraph);
            close_lists(&mut out, &mut in_ul, &mut in_ol);
            if in_code_block {
                out.push_str("</code></pre>\n");
                in_code_block = false;
            } else {
                out.push_str("<pre><code>");
                in_code_block = true;
            }
            continue;
        }
        if in_code_block {
            out.push_str(&escape_html(line));
            out.push('\n');
            continue;
        }

        if trimmed.is_empty() {
            flush_paragraph(&mut out, &mut paragraph);
            close_lists(&mut out, &mut in_ul, &mut in_ol);
            continue;
        }

        // Horizontal rule
        if matches!(trimmed, "---" | "***" | "___") {
            flush_paragraph(&mut out, &mut paragraph);
            close_lists(&mut out, &mut in_ul, &mut in_ol);
            out.push_str("<hr>\n");
            continue;
        }

        // ATX headings (# .. ######)
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
            flush_paragraph(&mut out, &mut paragraph);
            close_lists(&mut out, &mut in_ul, &mut in_ol);
            let text = trimmed[hashes + 1..].trim();
            let _ = writeln!(out, "<h{hashes}>{}</h{hashes}>", render_inline(text));
            continue;
        }

        // Blockquote
        if let Some(quoted) = trimmed.strip_prefix("> ") {
            flush_paragraph(&mut out, &mut paragraph);
            close_lists(&mut out, &mut in_ul, &mut in_ol);
            let _ = writeln!(
                out,
                "<blockquote><p>{}</p></blockquote>",
                render_inline(quoted)
            );
            continue;
        }

        // Unordered list item
        if let Some(item) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            flush_paragraph(&mut out, &mut paragraph);
            if in_ol {
                out.push_str("</ol>\n");
                in_ol = false;
            }
            if !in_ul {
                out.push_str("<ul>\n");
                in_ul = true;
            }
            let _ = writeln!(out, "<li>{}</li>", render_inline(item.trim()));
            continue;
        }

        // Ordered list item (`1. ...`)
        if let Some((num, rest)) = trimmed.split_once(". ")
            && !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit())
        {
            flush_paragraph(&mut out, &mut paragraph);
            if in_ul {
                out.push_str("</ul>\n");
                in_ul = false;
            }
            if !in_ol {
                out.push_str("<ol>\n");
                in_ol = true;
            }
            let _ = writeln!(out, "<li>{}</li>", render_inline(rest.trim()));
            continue;
        }

        close_lists(&mut out, &mut in_ul, &mut in_ol);
        paragraph.push(trimmed);
    }

    flush_paragraph(&mut out, &mut paragraph);
    close_lists(&mut out, &mut in_ul, &mut in_ol);
    if in_code_block {
        out.push_str("</code></pre>\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_headings_lists_code_and_safe_links() {
        let html = render_sanitized_markdown(
            "# Report\n\nAll **checks** passed on `dev`.\n\n- First item\n- [Docs](https://codewire.sh/docs)\n",
        );
        assert!(html.contains("<h1>Report</h1>"));
        assert!(html.contains("<strong>checks</strong>"));
        assert!(html.contains("<code>dev</code>"));
        assert!(html.contains("<ul>"));
        assert!(html.contains("<li>First item</li>"));
        assert!(html.contains("https://codewire.sh/docs"));
        assert!(html.contains("noopener noreferrer nofollow"));
    }

    #[test]
    fn strips_scripts_iframes_and_javascript_urls() {
        let html = render_sanitized_markdown(
            "<script>alert(1)</script>\n\n[click](javascript:alert(1))\n\n<iframe src=\"https://evil.test\"></iframe>",
        );
        assert!(!html.contains("<script"));
        assert!(!html.contains("<iframe"));
        assert!(!html.contains("javascript:"));
    }
}
