//! Value checks shared by profile fields and space properties. Lengths count UTF-16 code units.

use super::boards::utf16_len;

const MAX_EMAIL_LENGTH: usize = 254;
const MAX_LANGUAGE_LENGTH: usize = 35;

/// Control and bidirectional formatting characters, which could make text read as something else.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// One line of visible text.
pub(crate) fn text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && utf16_len(value) <= max && !value.chars().any(is_hidden)
}

/// Visible text that may hold line breaks and tabs.
pub(crate) fn multiline_text(value: &str, max: usize) -> bool {
    !value.trim().is_empty()
        && utf16_len(value) <= max
        && !value
            .chars()
            .any(|c| c != '\n' && c != '\t' && is_hidden(c))
}

/// An email address.
pub(crate) fn email_address(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    let Some((host, top)) = domain.rsplit_once('.') else {
        return false;
    };
    value.len() <= MAX_EMAIL_LENGTH
        && !local.is_empty()
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._%+-".contains(&b))
        && !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        && top.len() >= 2
        && top.bytes().all(|b| b.is_ascii_alphabetic())
}

/// A telephone number: `+` and a country code of 1 to 3 digits, then 3, 3 and 4 digits, each group after an optional `-`.
pub(crate) fn telephone_number(value: &str) -> bool {
    let value = value.strip_prefix('+').unwrap_or(value).as_bytes();
    // read from the end, where the groups have fixed lengths
    let mut rest = value;
    for group in [4, 3, 3] {
        let Some((head, digits)) = rest.len().checked_sub(group).map(|at| rest.split_at(at)) else {
            return false;
        };
        if !digits.iter().all(u8::is_ascii_digit) {
            return false;
        }
        rest = head.strip_suffix(b"-").unwrap_or(head);
    }
    (1..=3).contains(&rest.len()) && rest.iter().all(u8::is_ascii_digit)
}

/// A web address.
pub(crate) fn http_url(value: &str) -> bool {
    let refused = |c: char| c.is_whitespace() || c.is_control() || "\"<>\\^`{|}".contains(c);
    value.contains("://")
        && !value.contains(refused)
        && reqwest::Url::parse(value)
            .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
}

/// A day that has passed, `YYYY-MM-DD` (UTC).
pub(crate) fn past_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
    {
        return false;
    }
    let part = |range: std::ops::Range<usize>| value[range].parse::<i64>().unwrap_or(0);
    let (year, month, day) = (part(0..4), part(5..7), part(8..10));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => 28 + leap as i64,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return false,
    };
    if !(1..=days).contains(&day) {
        return false;
    }
    // days since 1970-01-01 (Howard Hinnant's civil calendar algorithm)
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let of_era = y - era * 400;
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let since_epoch = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    since_epoch <= crate::protocol::now_ms().div_euclid(86_400_000)
}

/// A language tag (BCP 47) in its canonical case, such as `pt-BR` or `zh-Hant`.
///
/// # Limitations
///
/// Only shape and case are checked, not whether subtags are registered or extensions sorted.
pub(crate) fn language_tag(value: &str) -> bool {
    let lower = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    let mut parts = value.split('-').peekable();
    let language = parts.next().unwrap_or("");
    if value.len() > MAX_LANGUAGE_LENGTH
        || !(2..=8).contains(&language.len())
        || !language.bytes().all(|b| b.is_ascii_lowercase())
    {
        return false;
    }
    let script = |s: &&str| {
        s.len() == 4
            && s.as_bytes()[0].is_ascii_uppercase()
            && s.bytes().skip(1).all(|b| b.is_ascii_lowercase())
    };
    parts.next_if(script);
    let region = |s: &&str| {
        (s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
            || (s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
    };
    parts.next_if(region);
    let variant = |s: &&str| {
        (5..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
            || s.len() == 4 && s.as_bytes()[0].is_ascii_digit() && lower(s)
    };
    while parts.next_if(variant).is_some() {}
    // extensions: a single character, then its subtags
    while let Some(singleton) = parts.next() {
        if singleton.len() != 1 || !lower(singleton) {
            return false;
        }
        let shortest = if singleton == "x" { 1 } else { 2 };
        let subtag = |s: &&str| (shortest..=8).contains(&s.len()) && lower(s);
        if parts.next_if(subtag).is_none() {
            return false;
        }
        while parts.next_if(subtag).is_some() {}
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(valid: impl Fn(&str) -> bool, good: &[&str], bad: &[&str]) {
        for value in good {
            assert!(valid(value), "{value:?} is valid");
        }
        for value in bad {
            assert!(!valid(value), "{value:?} is invalid");
        }
    }

    #[test]
    fn values_are_checked() {
        check(
            |v| text(v, 5),
            &["a", "ab cd", "héllo"],
            &["", "  ", "abcdef", "a\nb", "a\u{202E}b", "😀😀😀"],
        );
        check(
            |v| multiline_text(v, 9),
            &["a\nb\tc"],
            &["\n", "a\u{0}b", "a\u{200F}"],
        );
        check(
            email_address,
            &["a.b+c@mail.coffee.com"],
            &["", "a@b", "a@b.c", "a b@c.de", "@b.de", "a@b@c.de", "a@.x1"],
        );
        check(
            telephone_number,
            &["+15551234567", "1-555-123-4567", "+491234567890"],
            &[
                "",
                "555-1234",
                "+1 555 123 4567",
                "+12345678901234",
                "1--5551234567",
            ],
        );
        check(
            http_url,
            &["https://coffee.com", "http://coffee.com:8080/a?b=c#d"],
            &[
                "",
                "coffee.com",
                "ftp://coffee.com",
                "https://",
                "https://a b.com",
                "javascript://x",
            ],
        );
        check(
            past_date,
            &["1970-01-01", "2000-02-29", "1815-12-10"],
            &[
                "",
                "2001-02-29",
                "2000-13-01",
                "2000-00-10",
                "9999-01-01",
                "2000-1-01",
                "2000-04-31",
            ],
        );
        check(
            language_tag,
            &[
                "en",
                "pt-BR",
                "zh-Hant",
                "zh-Hant-TW",
                "es-419",
                "de-1996",
                "en-u-ca-buddhist",
                "en-x-a",
            ],
            &[
                "", "e", "EN", "pt-br", "zh-hant", "en-", "en_US", "en-u", "en-US-GB",
            ],
        );
    }
}
