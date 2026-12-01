//! Encoded forms of the same text: `john%40example.com`, `john&#64;example.com`,
//! a typed `john\u0040example.com`, full-width `＋９９８`, numbers spaced with
//! NBSP. `view` builds a decoded copy with a map back to the original bytes, so
//! a match found in the copy replaces exactly the encoded text it came from.
//!
//! Speed: the caller decodes line by line, only lines with a trigger byte, and
//! rescans a line only if a decoded character could be part of something a
//! rule finds: `&amp;`, `&gt;` or a `%20` between words never cause a rescan;
//! `%40`, a full-width digit, or a space or dash next to a digit do.

/// A decoded copy of a string. `src[i]` is the offset in the original of the
/// encoded sequence that produced view byte `i`; `src[view.len()]` is the
/// original's length.
pub struct View {
    pub text: String,
    src: Vec<usize>,
}

impl View {
    /// The original byte range behind view range `a..b`.
    pub fn original(&self, a: usize, b: usize) -> (usize, usize) {
        (self.src[a], self.src[b])
    }
}

/// Bytes that can start something we decode: `%xx`, `&...;`, `\uXXXX`, and the
/// UTF-8 lead bytes of NBSP (C2), the U+2000 block of spaces and dashes (E2),
/// the ideographic space (E3) and full-width forms (EF).
pub fn may_decode(b: &[u8]) -> bool {
    Triggers::new(b).next_from(0).is_some()
}

/// Finds trigger bytes with SIMD (memchr), remembering the next hit of each
/// group so a long string is searched once, not once per hit.
pub struct Triggers<'a> {
    b: &'a [u8],
    ascii: Option<usize>,
    lead: Option<usize>,
    ef: Option<usize>,
    at: [usize; 3],
}

impl<'a> Triggers<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Triggers { b, ascii: None, lead: None, ef: None, at: [0; 3] }
    }

    /// The first trigger byte at or after `from`.
    pub fn next_from(&mut self, from: usize) -> Option<usize> {
        let b = self.b;
        let find = |slot: &mut Option<usize>, at: &mut usize, f: &dyn Fn(&[u8]) -> Option<usize>| {
            // `at` = where the cached answer was searched from; usize::MAX = none left
            if *at == usize::MAX {
                return None;
            }
            if slot.map_or(true, |p| p < from) || *at > from {
                *at = from;
                *slot = f(&b[from..]).map(|p| from + p);
                if slot.is_none() {
                    *at = usize::MAX;
                }
            }
            *slot
        };
        if from >= b.len() {
            return None;
        }
        let a = find(&mut self.ascii, &mut self.at[0], &|x| memchr::memchr3(b'%', b'&', b'\\', x));
        let l = find(&mut self.lead, &mut self.at[1], &|x| memchr::memchr3(0xC2, 0xE2, 0xE3, x));
        let e = find(&mut self.ef, &mut self.at[2], &|x| memchr::memchr(0xEF, x));
        [a, l, e].into_iter().flatten().min()
    }
}

/// Whether the trigger byte at `i` starts something that really decodes, by
/// looking only at the bytes right after it. `&self`, `100%` or `C:\\dev` (very
/// common in code) don't, and their line is never looked at.
pub fn starts_encoded(s: &str, i: usize) -> bool {
    let b = s.as_bytes();
    let (decoded, _) = match b[i] {
        b'%' => percent(b, i),
        b'&' => entity(b, i),
        b'\\' => unicode_escape(b, i),
        _ => (s[i..].chars().next().and_then(fold).map(String::from), 0),
    };
    decoded.is_some()
}

/// None when nothing in `s` decodes into something a rule could use.
/// A first pass only looks; the copy is built only if it will be used.
pub fn view(s: &str) -> Option<View> {
    if !may_decode(s.as_bytes()) || !decode(s, None) {
        return None;
    }
    let mut v = View { text: String::with_capacity(s.len()), src: Vec::with_capacity(s.len() + 1) };
    decode(s, Some(&mut v));
    Some(v)
}

/// Walk `s`, decoding. With `out`, build the copy; without, only report
/// whether anything relevant decodes.
fn decode(s: &str, mut out: Option<&mut View>) -> bool {
    let b = s.as_bytes();
    let mut triggers = Triggers::new(b);
    let mut changed = false;
    let mut prev_digit = false;
    let mut i = 0;
    while i < b.len() {
        // Plain stretch up to the next trigger byte: copied in one piece.
        let plain = triggers.next_from(i).map_or(b.len(), |t| t) - i;
        if plain > 0 {
            prev_digit = b[i + plain - 1].is_ascii_digit();
            if let Some(v) = out.as_deref_mut() {
                v.src.extend(i..i + plain);
                v.text.push_str(&s[i..i + plain]);
            }
            i += plain;
            continue;
        }
        let (decoded, used) = match b[i] {
            b'%' => percent(b, i),
            b'&' => entity(b, i),
            b'\\' => unicode_escape(b, i),
            _ => {
                // a lead byte (C2, E2, E3, EF): one non-ASCII character
                let c = s[i..].chars().next().unwrap();
                (fold(c).map(|f| f.to_string()), c.len_utf8())
            }
        };
        match decoded {
            Some(d) => {
                // Spaces and dashes matter only inside numbers (phones, cards, IDs);
                // `&`, `<`, `>` and quotes are in no pattern at all.
                let next_digit = b.get(i + used).is_some_and(|&c| c.is_ascii_digit() || c == b'%' || c == b'&' || c == 0xEF);
                changed |= d.chars().any(|c| match c {
                    ' ' | '-' => prev_digit || next_digit,
                    '&' | '<' | '>' | '"' | '\'' => false,
                    _ => true,
                });
                prev_digit = d.ends_with(|c: char| c.is_ascii_digit());
                if let Some(v) = out.as_deref_mut() {
                    v.src.extend(std::iter::repeat(i).take(d.len()));
                    v.text.push_str(&d);
                }
                i += used;
            }
            None => {
                // one whole character, as is
                let n = s[i..].chars().next().map_or(1, char::len_utf8);
                prev_digit = b[i].is_ascii_digit();
                if let Some(v) = out.as_deref_mut() {
                    v.src.extend(i..i + n);
                    v.text.push_str(&s[i..i + n]);
                }
                i += n;
            }
        }
    }
    if let Some(v) = out {
        v.src.push(s.len());
    }
    changed
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// One or more `%xx` in a row, decoded as UTF-8 (so `%C3%A9` is one `é`).
/// Bytes that don't form valid UTF-8, or decode to a control character, are
/// left as they are.
fn percent(b: &[u8], start: usize) -> (Option<String>, usize) {
    let mut bytes = Vec::new();
    let mut i = start;
    while i + 2 < b.len() && b[i] == b'%' {
        match (hex(b[i + 1]), hex(b[i + 2])) {
            (Some(x), Some(y)) => bytes.push(x * 16 + y),
            _ => break,
        }
        i += 3;
    }
    match String::from_utf8(bytes) {
        Ok(s) if !s.is_empty() && !s.chars().any(char::is_control) => (Some(s), i - start),
        _ => (None, 1),
    }
}

/// `&#64;`, `&#x40;` and the named entities that can hide parts of an email,
/// a phone number or a `key=value`.
fn entity(b: &[u8], start: usize) -> (Option<String>, usize) {
    let end = match b[start..].iter().take(12).position(|&c| c == b';') {
        Some(p) => start + p,
        None => return (None, 1),
    };
    let name = &b[start + 1..end];
    let c = if let Some(num) = name.strip_prefix(b"#") {
        let (digits, radix) = match num.first() {
            Some(b'x' | b'X') => (&num[1..], 16),
            _ => (num, 10),
        };
        std::str::from_utf8(digits).ok().and_then(|d| u32::from_str_radix(d, radix).ok()).and_then(char::from_u32)
    } else {
        match name {
            b"amp" => Some('&'),
            b"lt" => Some('<'),
            b"gt" => Some('>'),
            b"quot" => Some('"'),
            b"apos" => Some('\''),
            b"nbsp" => Some(' '),
            b"commat" => Some('@'),
            b"plus" => Some('+'),
            b"period" => Some('.'),
            b"colon" => Some(':'),
            b"equals" => Some('='),
            b"lpar" => Some('('),
            b"rpar" => Some(')'),
            b"hyphen" | b"dash" => Some('-'),
            _ => None,
        }
    };
    match c.filter(|c| !c.is_control()) {
        Some(c) => (Some(fold(c).unwrap_or(c).to_string()), end + 1 - start),
        None => (None, 1),
    }
}

/// A typed `\u0040` (JSON bodies are already unescaped by the parser; this is
/// the escape written as text inside a prompt).
fn unicode_escape(b: &[u8], start: usize) -> (Option<String>, usize) {
    if b.get(start + 1) != Some(&b'u') || start + 6 > b.len() {
        return (None, 1);
    }
    let c = std::str::from_utf8(&b[start + 2..start + 6])
        .ok()
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .and_then(char::from_u32)
        .filter(|c| !c.is_control());
    match c {
        Some(c) => (Some(fold(c).unwrap_or(c).to_string()), 6),
        None => (None, 1),
    }
}

/// Characters that look like ASCII to a reader: full-width forms, unusual
/// spaces, typographic dashes.
fn fold(c: char) -> Option<char> {
    match c {
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0),
        '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => Some(' '),
        // Hyphens used inside numbers. Not the en dash, em dash or minus sign:
        // ranges like 2020–2026 are everywhere in prose and would cost a rescan.
        '\u{2010}'..='\u{2012}' => Some('-'),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(s: &str) -> Option<String> {
        view(s).map(|v| v.text)
    }

    #[test]
    fn decodes_each_form() {
        assert_eq!(dec("john%40example.com").unwrap(), "john@example.com");
        assert_eq!(dec("john&#64;example.com").unwrap(), "john@example.com");
        assert_eq!(dec("john&#x40;example&period;com").unwrap(), "john@example.com");
        assert_eq!(dec(r"john\u0040example.com").unwrap(), "john@example.com");
        assert_eq!(dec("+９９８ ９０").unwrap(), "+998 90");
        assert_eq!(dec("+998\u{a0}90\u{2011}123").unwrap(), "+998 90-123");
        assert_eq!(dec("caf%C3%A9").unwrap(), "café");
        assert_eq!(dec("8600%201234").unwrap(), "8600 1234");
        assert_eq!(dec("+998\u{2011}90").unwrap(), "+998-90");
        assert!(dec("2020\u{2013}2026").is_none(), "en dash ranges stay as they are");
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for s in [
            "a && b", "100% sure", "https://x.com/a?b=1&c=2", "Привет, мир", "it’s fine — really", r"C:\users", "%zz", "50%",
            // decodes, but to nothing a rule could use
            "hello%20world", "&lt;div&gt; &amp; &quot;x&quot;", "bonjour\u{a0}!",
        ] {
            assert!(dec(s).is_none(), "{s}");
        }
        // decoding to a control character is not decoding
        assert!(dec("a%0Ab").is_none());
    }

    #[test]
    fn maps_back_to_the_original() {
        let s = "mail: john%40example.com!";
        let v = view(s).unwrap();
        let a = v.text.find("john").unwrap();
        let b = a + "john@example.com".len();
        let (x, y) = v.original(a, b);
        assert_eq!(&s[x..y], "john%40example.com");
        let s = "tel ＋９９８";
        let v = view(s).unwrap();
        let (x, y) = v.original(4, v.text.len());
        assert_eq!(&s[x..y], "＋９９８");
    }
}
