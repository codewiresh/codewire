//! Translate Rex `client.key` / `block.event` key payloads into terminal bytes.
use serde_json::Value;

pub(crate) fn encode_key_event(key: &Value) -> Option<Vec<u8>> {
    if key.get("action").and_then(Value::as_str) == Some("release") {
        return None;
    }

    let mods = key.get("mods").and_then(Value::as_str).unwrap_or("");
    let ctrl = mods.contains("ctrl") || mods.contains("control");
    let alt = mods.contains("alt") || mods.contains("meta");
    let code = key.get("key").and_then(Value::as_str).unwrap_or("");
    let text = key.get("text").and_then(Value::as_str).unwrap_or("");

    if ctrl {
        let ch = if let Some(c) = code.strip_prefix("key_") {
            c.chars().next()
        } else {
            match code {
                "bracket_left" => Some('['),
                "bracket_right" => Some(']'),
                "backslash" => Some('\\'),
                "space" => Some(' '),
                _ => text.chars().next(),
            }
        };
        if let Some(c) = ch {
            let b = match c.to_ascii_lowercase() {
                'a'..='z' => (c.to_ascii_lowercase() as u8) - b'a' + 1,
                '[' => 0x1b,
                '\\' => 0x1c,
                ']' => 0x1d,
                ' ' => 0x00,
                _ => return None,
            };
            return Some(if alt { vec![0x1b, b] } else { vec![b] });
        }
    }

    let special: Option<&[u8]> = match code {
        "enter" | "numpad_enter" => Some(b"\r"),
        "backspace" => Some(b"\x7f"),
        "tab" => {
            if mods.contains("shift") {
                Some(b"\x1b[Z")
            } else {
                Some(b"\t")
            }
        }
        "escape" => Some(b"\x1b"),
        "delete" => Some(b"\x1b[3~"),
        "arrow_up" => Some(b"\x1b[A"),
        "arrow_down" => Some(b"\x1b[B"),
        "arrow_right" => Some(b"\x1b[C"),
        "arrow_left" => Some(b"\x1b[D"),
        "home" => Some(b"\x1b[H"),
        "end" => Some(b"\x1b[F"),
        "page_up" => Some(b"\x1b[5~"),
        "page_down" => Some(b"\x1b[6~"),
        "insert" => Some(b"\x1b[2~"),
        "f1" => Some(b"\x1bOP"),
        "f2" => Some(b"\x1bOQ"),
        "f3" => Some(b"\x1bOR"),
        "f4" => Some(b"\x1bOS"),
        "f5" => Some(b"\x1b[15~"),
        "f6" => Some(b"\x1b[17~"),
        "f7" => Some(b"\x1b[18~"),
        "f8" => Some(b"\x1b[19~"),
        "f9" => Some(b"\x1b[20~"),
        "f10" => Some(b"\x1b[21~"),
        "f11" => Some(b"\x1b[23~"),
        "f12" => Some(b"\x1b[24~"),
        _ => None,
    };

    if let Some(seq) = special {
        let mut out = Vec::with_capacity(seq.len() + 1);
        if alt {
            out.push(0x1b);
        }
        out.extend_from_slice(seq);
        return Some(out);
    }

    if !text.is_empty() {
        let mut out = Vec::with_capacity(text.len() + 1);
        if alt {
            out.push(0x1b);
        }
        out.extend_from_slice(text.as_bytes());
        return Some(out);
    }

    None
}
