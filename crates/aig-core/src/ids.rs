//! National IDs and bank numbers, by country.
//!
//! A pattern finds candidates; a validator (checksum, date, ranges) keeps only
//! real ones, so random numbers in code and logs are left alone. IDs without a
//! checksum, or too short to tell apart from other numbers, are only matched
//! next to their label ("SSN:", "ИНН", "マイナンバーは"), in any letter case.
//! A named group `v` marks the part to mask: the label stays readable.

pub type Check = fn(&str) -> bool;

/// Up to 12 non-digit characters between a label and its number: ": ", " is ", "は".
macro_rules! gap {
    () => {
        r"[^\d\n]{0,12}?"
    };
}

/// (tag label, pattern, validator). Order matters only for overlapping shapes.
pub const IDS: &[(&str, &str, Option<Check>)] = &[
    // Uzbekistan: bare PINFL is caught earlier; this adds labeled ones written with spaces or dashes.
    ("PINFL", concat!(r"(?i)(?:\bpinfl\b|\bjshshir\b|пинфл|жшшир)", gap!(), r"(?P<v>[1-6](?:[ -]?\d){13})"), None),
    // USA
    ("SSN", concat!(r"(?i)(?:\bssn\b|\bsocial security\b)", gap!(), r"(?P<v>\d{3}[- ]?\d{2}[- ]?\d{4})\b"), Some(ssn)),
    ("SSN", r"\b(?P<v>\d{3}-\d{2}-\d{4})\b", Some(ssn)),
    // UK National Insurance number
    ("NINO", r"\b(?P<v>[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D])\b", Some(nino)),
    // India
    ("PAN", r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b", None),
    ("AADHAAR", concat!(r"(?i)\baadhaa?r\b", gap!(), r"(?P<v>[2-9]\d{3}[ -]?\d{4}[ -]?\d{4})\b"), Some(verhoeff)),
    ("AADHAAR", r"\b(?P<v>[2-9]\d{3} \d{4} \d{4})\b", Some(verhoeff)),
    // Japan
    ("MYNUMBER", concat!(r"(?i)(?:\bmy ?number\b|マイナンバー|個人番号)", gap!(), r"(?P<v>\d{4}[ -]?\d{4}[ -]?\d{4})\b"), Some(my_number)),
    ("MYNUMBER", r"\b(?P<v>\d{4}[ -]\d{4}[ -]\d{4})\b", Some(my_number)),
    // Kazakhstan (birth date + checksum: rare enough to match bare)
    ("IIN", r"\b(?P<v>\d{12})\b", Some(iin)),
    // Russia: 10-digit INN collides with Unix timestamps, so it needs its label.
    ("INN", concat!(r"(?i)(?:\binn\b|инн)", gap!(), r"(?P<v>\d{12}|\d{10})\b"), Some(inn)),
    ("INN", r"\b(?P<v>\d{12})\b", Some(inn)),
    ("SNILS", r"\b(?P<v>\d{3}[- ]?\d{3}[- ]?\d{3}[- ]?\d{2})\b", Some(snils)),
    // Brazil, Turkey (two check digits each)
    ("CPF", r"\b(?P<v>\d{3}\.?\d{3}\.?\d{3}-?\d{2})\b", Some(cpf)),
    ("TCKN", r"\b(?P<v>[1-9]\d{10})\b", Some(tckn)),
    // China resident ID, Korea RRN (no checksum since 2020: date + dash shape)
    ("CN_ID", r"\b(?P<v>\d{17}[\dXx])\b", Some(cn_id)),
    ("RRN", r"\b(?P<v>\d{6}-[1-8]\d{6})\b", Some(rrn)),
    // Any country's IBAN
    ("IBAN", r"\b(?P<v>[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)\b", Some(iban)),
];

fn digits(s: &str) -> Vec<u32> {
    s.chars().filter_map(|c| c.to_digit(10)).collect()
}

fn num(d: &[u32]) -> u32 {
    d.iter().fold(0, |a, x| a * 10 + x)
}

fn date_ok(month: u32, day: u32) -> bool {
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn weighted(d: &[u32], w: &[u32]) -> u32 {
    d.iter().zip(w).map(|(a, b)| a * b).sum()
}

fn ssn(s: &str) -> bool {
    let d = digits(s);
    let (area, group, serial) = (num(&d[0..3]), num(&d[3..5]), num(&d[5..9]));
    d.len() == 9 && area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

fn nino(s: &str) -> bool {
    !["BG", "GB", "NK", "KN", "TN", "NT", "ZZ"].contains(&&s[..2])
}

fn verhoeff(s: &str) -> bool {
    const D: [[u8; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const P: [[u8; 10]; 8] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ];
    let c = digits(s).iter().rev().enumerate().fold(0u8, |c, (i, &x)| D[c as usize][P[i % 8][x as usize] as usize]);
    c == 0
}

fn my_number(s: &str) -> bool {
    let d = digits(s);
    let sum: u32 = (1..=11).map(|n| d[11 - n] * if n <= 6 { n as u32 + 1 } else { n as u32 - 5 }).sum();
    let r = sum % 11;
    d.len() == 12 && d[11] == if r <= 1 { 0 } else { 11 - r }
}

fn iin(s: &str) -> bool {
    let d = digits(s);
    if !date_ok(num(&d[2..4]), num(&d[4..6])) || !(1..=6).contains(&d[6]) {
        return false;
    }
    let mut c = weighted(&d, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]) % 11;
    if c == 10 {
        c = weighted(&d, &[3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2]) % 11;
    }
    c < 10 && c == d[11]
}

fn inn(s: &str) -> bool {
    let d = digits(s);
    let ck = |w: &[u32]| weighted(&d, w) % 11 % 10;
    match d.len() {
        10 => ck(&[2, 4, 10, 3, 5, 9, 4, 6, 8]) == d[9],
        12 => ck(&[7, 2, 4, 10, 3, 5, 9, 4, 6, 8]) == d[10] && ck(&[3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]) == d[11],
        _ => false,
    }
}

fn snils(s: &str) -> bool {
    let d = digits(s);
    if num(&d[0..9]) <= 1_001_998 {
        return false; // the checksum only applies above this range
    }
    let sum = weighted(&d, &[9, 8, 7, 6, 5, 4, 3, 2, 1]);
    let c = match sum {
        0..=99 => sum,
        100 | 101 => 0,
        _ => sum % 101 % 100,
    };
    c == num(&d[9..11])
}

fn cpf(s: &str) -> bool {
    let d = digits(s);
    let ck = |n: usize| weighted(&d[..n], &(2..=n as u32 + 1).rev().collect::<Vec<_>>()) * 10 % 11 % 10;
    d.iter().any(|&x| x != d[0]) && ck(9) == d[9] && ck(10) == d[10]
}

fn tckn(s: &str) -> bool {
    let d: Vec<i32> = digits(s).into_iter().map(|x| x as i32).collect();
    let odd = d[0] + d[2] + d[4] + d[6] + d[8];
    let even = d[1] + d[3] + d[5] + d[7];
    (odd * 7 - even).rem_euclid(10) == d[9] && d[..10].iter().sum::<i32>() % 10 == d[10]
}

fn cn_id(s: &str) -> bool {
    let d = digits(&s[..17]);
    let year = num(&d[6..10]);
    let r = weighted(&d, &[7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]) % 11;
    (1900..2100).contains(&year)
        && date_ok(num(&d[10..12]), num(&d[12..14]))
        && b"10X98765432"[r as usize] == s.as_bytes()[17].to_ascii_uppercase()
}

fn rrn(s: &str) -> bool {
    let d = digits(s);
    date_ok(num(&d[2..4]), num(&d[4..6]))
}

fn iban(s: &str) -> bool {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&s.len()) {
        return false;
    }
    let rearranged = s[4..].chars().chain(s[..4].chars());
    rearranged.fold(Some(0u32), |acc, c| {
        let v = c.to_digit(36)?;
        Some(if v < 10 { (acc? * 10 + v) % 97 } else { (acc? * 100 + v) % 97 })
    }) == Some(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_accept_real_and_reject_one_digit_off() {
        let cases: &[(Check, &str, &str)] = &[
            (ssn, "123-45-6789", "666-45-6789"),
            (verhoeff, "234123412346", "234123412345"),
            (my_number, "123456789018", "123456789017"),
            (iin, "900101300017", "900101300018"),
            (inn, "500100732259", "500100732258"),
            (inn, "7707083893", "7707083894"),
            (snils, "112-233-445 95", "112-233-445 96"),
            (cpf, "529.982.247-25", "529.982.247-26"),
            (tckn, "10000000146", "10000000147"),
            (cn_id, "11010519491231002X", "110105194912310021"),
            (rrn, "900101-1234567", "901301-1234567"),
            (iban, "GB82 WEST 1234 5698 7654 32", "GB82 WEST 1234 5698 7654 31"),
            (nino, "AB123456C", "GB123456A"),
        ];
        for (f, good, bad) in cases {
            assert!(f(good), "should accept {good}");
            assert!(!f(bad), "should reject {bad}");
        }
        assert!(!cpf("111.111.111-11"), "all-same CPF is a known fake");
    }

    fn mask(s: &str) -> String {
        let mut st = crate::guard::Stats::new();
        crate::guard::Guard::new(b"test".to_vec()).redact_str(s, &mut st).unwrap_or_else(|| s.to_string())
    }

    #[test]
    fn masks_ids_in_text() {
        let cases = [
            ("SSN: 123-45-6789", "[SSN_"),
            ("my ssn is 123456789", "[SSN_"),
            ("マイナンバーは123456789018です", "[MYNUMBER_"),
            ("My Number 1234 5678 9018", "[MYNUMBER_"),
            ("ИНН 7707083893", "[INN_"),
            ("client IIN 900101300017", "[IIN_"),
            ("СНИЛС 112-233-445 95", "[SNILS_"),
            ("CPF 529.982.247-25", "[CPF_"),
            ("TC kimlik 10000000146", "[TCKN_"),
            ("id 11010519491231002X", "[CN_ID_"),
            ("RRN 900101-1234567", "[RRN_"),
            ("IBAN GB82 WEST 1234 5698 7654 32", "[IBAN_"),
            ("Aadhaar: 2341 2341 2346", "[AADHAAR_"),
            ("NI number AB 12 34 56 C", "[NINO_"),
            ("PAN ABCPE1234F", "[PAN_"),
            ("ПИНФЛ: 3120-4951-2345-67", "[PINFL_"),
            ("RESEND_KEY=re_AbC123xYz789QweRty456", "[REDACTED:"),
            ("key re_AbC123xYz789QweRty456 here", "[REDACTED:RESEND_KEY]"),
            ("stripe sk_live_51HxYzAbCdEfGhIjKlMnOp", "[REDACTED:STRIPE_KEY]"),
            ("maps AIzaSyA1234567890abcdefghijklmnopqrstuv", "[REDACTED:GOOGLE_KEY]"),
        ];
        for (input, want) in cases {
            assert!(mask(input).contains(want), "{input} -> {} (wanted {want})", mask(input));
        }
        assert!(mask("SSN: 123-45-6789").starts_with("SSN: "), "the label stays readable");
    }

    #[test]
    fn same_id_any_format_same_tag() {
        assert_eq!(mask("ssn 123-45-6789"), mask("ssn 123456789"));
        let a = mask("ПИНФЛ 3120-4951-2345-67");
        let b = mask("ПИНФЛ 31204951234567");
        assert_eq!(a, b);
    }

    #[test]
    fn addresses_and_bare_tokens() {
        let token = ["DC85dzpiFP5Pvk", "lIqW6ZVhrsbjigxDtR4eqkXfaG"].concat();
        for (input, want) in [
            ("Адрес: г. Ташкент, ул. Навои, д. 7, кв. 12".to_string(), "[ADDRESS_"),
            ("Самарканд, ул. Ленина, д. 15, кв. 8".to_string(), "[ADDRESS_"),
            ("Samarqand, Registon ko'chasi 5".to_string(), "[ADDRESS_"),
            ("Chilonzor tumani, 12-kvartal, 45-uy".to_string(), "[ADDRESS_"),
            ("Deliver to 221B Baker Street, London".to_string(), "[ADDRESS_"),
            (format!("here: {token}"), "[REDACTED:TOKEN]"),
        ] {
            assert!(mask(&input).contains(want), "{input} -> {}", mask(&input));
        }
        for s in [
            "commit b553c2337218469d0451ba0c9cc63ca40a1aea1e",
            "getUser2FAStatusForAccount1",
            "ThisIsAVeryLongClassNameForTesting",
            "request 550e8400e29b41d4a716446655440000",
            "chapter 3 Getting Started with the API",
        ] {
            assert_eq!(mask(s), s, "should not mask: {s}");
        }
    }

    #[test]
    fn leaves_ordinary_numbers_and_code_alone() {
        for s in [
            "created_at 1732611234",
            "ts_ms 1732611234567",
            "release 2024-11-26",
            "order 123456789012",
            "let re_compile_pattern_matcher = 1;",
            "KEY_LENGTH=32",
            "sortKey: createdAt",
            "port 8788, pid 34574",
            "version 0.4.0 build 20261126",
        ] {
            assert_eq!(mask(s), s, "should not mask: {s}");
        }
    }
}
