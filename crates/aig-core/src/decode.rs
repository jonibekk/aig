pub struct View {
    pub text: String,
    src: Vec<usize>,
}

impl View {
    // Original byte range behind a copied range
    pub fn original(&self, a: usize, b: usize) -> (usize, usize) {
        (self.src[a], self.src[b])
    }
}

// Whether any byte could start an encoded sequence
pub fn may_decode(b: &[u8]) -> bool {
    Triggers::new(b).next_from(0).is_some()
}

pub struct Triggers<'a> {
    b: &'a [u8],
    ascii: Option<usize>,
    lead: Option<usize>,
    ef: Option<usize>,
    at: [usize; 3],
}

impl<'a> Triggers<'a> {
    // Start a trigger search over these bytes
    pub fn new(b: &'a [u8]) -> Self {
        Triggers { b, ascii: None, lead: None, ef: None, at: [0; 3] }
    }

    // First trigger byte at or after a position
    pub fn next_from(&mut self, from: usize) -> Option<usize> {
        let b = self.b;
        let find = |slot: &mut Option<usize>, at: &mut usize, f: &dyn Fn(&[u8]) -> Option<usize>| {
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

// Whether a trigger byte starts real encoding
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

// Decoded copy of a line, if useful
pub fn view(s: &str) -> Option<View> {
    if !may_decode(s.as_bytes()) || !decode(s, None) {
        return None;
    }
    let mut v = View { text: String::with_capacity(s.len()), src: Vec::with_capacity(s.len() + 1) };
    decode(s, Some(&mut v));
    Some(v)
}

// Decode a line, optionally building the copy
fn decode(s: &str, mut out: Option<&mut View>) -> bool {
    let b = s.as_bytes();
    let mut triggers = Triggers::new(b);
    let mut changed = false;
    let mut prev_digit = false;
    let mut i = 0;
    while i < b.len() {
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
                let c = s[i..].chars().next().unwrap();
                (fold(c).map(|f| f.to_string()), c.len_utf8())
            }
        };
        match decoded {
            Some(d) => {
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

// Value of one hex digit, if valid
fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

// Decode a run of percent-escapes as UTF-8 text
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

// Decode an HTML entity like &#64; or &commat;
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

// Decode a typed \u0040 escape into its character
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

// Map full-width chars, odd spaces, hyphens to ASCII
fn fold(c: char) -> Option<char> {
    match c {
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0),
        '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => Some(' '),
        '\u{2010}'..='\u{2012}' => Some('-'),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Decoded text of a string, for tests
    fn dec(s: &str) -> Option<String> {
        view(s).map(|v| v.text)
    }

    // Test: each encoding decodes to the plain value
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

    // Test: ordinary text and code produce no copy
    #[test]
    fn leaves_ordinary_text_alone() {
        for s in [
            "a && b", "100% sure", "https://x.com/a?b=1&c=2", "Привет, мир", "it’s fine — really", r"C:\users", "%zz", "50%",
            "hello%20world", "&lt;div&gt; &amp; &quot;x&quot;", "bonjour\u{a0}!",
        ] {
            assert!(dec(s).is_none(), "{s}");
        }
        assert!(dec("a%0Ab").is_none());
    }

    // Test: matches map back to the encoded original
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
