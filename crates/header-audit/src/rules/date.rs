//! The cookie-date algorithm of draft-ietf-httpbis-rfc6265bis-22, section 5.1.1.
//!
//! It also reads the HTTP dates of Expires and Date. It accepts the three forms
//! of RFC 9110 section 5.6.7 and more, as browsers do. Certificate dates in the
//! report use one fixed form, read by `parse_utc`.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch in UTC, now.
pub(super) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Seconds since the Unix epoch in UTC, or None when the text is not a cookie date.
pub(super) fn parse(text: &[u8]) -> Option<i64> {
    let mut time = None;
    let mut day = None;
    let mut month = None;
    let mut year = None;
    for token in text.split(|b| is_delimiter(*b)).filter(|t| !t.is_empty()) {
        if time.is_none()
            && let Some(found) = hms(token)
        {
            time = Some(found);
        } else if day.is_none()
            && let Some(found) = leading_digits(token, 1, 2)
        {
            day = Some(found);
        } else if month.is_none()
            && let Some(found) = month_number(token)
        {
            month = Some(found);
        } else if year.is_none()
            && let Some(found) = leading_digits(token, 2, 4)
        {
            year = Some(found);
        }
    }
    let ((hour, minute, second), day, month, mut year) = (time?, day?, month?, year?);
    if (70..=99).contains(&year) {
        year += 1900;
    } else if (0..=69).contains(&year) {
        year += 2000;
    }
    if !(1..=31).contains(&day)
        || year < 1601
        || hour > 23
        || minute > 59
        || second > 59
        || day > days_in_month(year, month)
    {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Seconds since the Unix epoch for `YYYY-MM-DDTHH:MM:SSZ`, the form the report
/// uses for certificate dates, or None for any other text or an impossible date.
pub(crate) fn parse_utc(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let shaped = bytes.len() == 20
        && bytes
            .iter()
            .zip(b"0000-00-00T00:00:00Z")
            .all(|(byte, pattern)| {
                if *pattern == b'0' {
                    byte.is_ascii_digit()
                } else {
                    byte == pattern
                }
            });
    if !shaped {
        return None;
    }
    let field = |start: usize, end: usize| number(&bytes[start..end]);
    let (year, month, day) = (field(0, 4), field(5, 7), field(8, 10));
    let (hour, minute, second) = (field(11, 13), field(14, 16), field(17, 19));
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

const fn is_delimiter(byte: u8) -> bool {
    matches!(byte, 0x09 | 0x20..=0x2F | 0x3B..=0x40 | 0x5B..=0x60 | 0x7B..=0x7E)
}

/// `min` to `max` digits, optionally followed by a non-digit and anything else.
fn leading_digits(token: &[u8], min: usize, max: usize) -> Option<i64> {
    let count = token.iter().take_while(|b| b.is_ascii_digit()).count();
    (min..=max)
        .contains(&count)
        .then(|| number(&token[..count]))
}

fn number(digits: &[u8]) -> i64 {
    digits
        .iter()
        .fold(0, |value, digit| value * 10 + i64::from(digit - b'0'))
}

fn hms(token: &[u8]) -> Option<(i64, i64, i64)> {
    let mut rest = token;
    let mut fields = [0; 3];
    for (index, field) in fields.iter_mut().enumerate() {
        let count = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if !(1..=2).contains(&count) {
            return None;
        }
        *field = number(&rest[..count]);
        rest = &rest[count..];
        if index < 2 {
            rest = rest.strip_prefix(b":")?;
        }
    }
    Some((fields[0], fields[1], fields[2]))
}

fn month_number(token: &[u8]) -> Option<i64> {
    let prefix = token.get(..3)?;
    [
        b"jan", b"feb", b"mar", b"apr", b"may", b"jun", b"jul", b"aug", b"sep", b"oct", b"nov",
        b"dec",
    ]
    .iter()
    .position(|name| prefix.eq_ignore_ascii_case(*name))
    .map(|index| index as i64 + 1)
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 in the proleptic Gregorian calendar.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::{parse, parse_utc};

    #[test]
    fn certificate_dates_read_only_the_fixed_form_of_a_real_date() {
        assert_eq!(parse_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc("1994-11-06T08:49:37Z"), Some(784_111_777));
        assert_eq!(parse_utc("2024-02-29T23:59:59Z"), Some(1_709_251_199));
        assert_eq!(parse_utc("4096-01-01T00:00:00Z"), Some(67_090_118_400));
        for text in [
            "",
            "2024-02-30T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2024-00-01T00:00:00Z",
            "2024-01-00T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01 00:00:00Z",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00+00:00",
            "2024-1-01T00:00:00Z",
            "+024-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_utc(text), None, "{text}");
        }
    }

    #[test]
    fn the_three_classic_http_date_forms_and_lenient_tokens_parse() {
        for text in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "06 november 1994 08:49:37x",
            "1994 Nov 06 08:49:37",
        ] {
            assert_eq!(parse(text.as_bytes()), Some(784_111_777), "{text}");
        }
        assert_eq!(parse(b"Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(parse(b"29 Feb 2024 23:59:59"), Some(1_709_251_199));
        assert_eq!(parse(b"01 Jan 69 00:00:00"), Some(3_124_224_000));
        assert_eq!(parse(b"01 Jan 1601 00:00:00"), Some(-11_644_473_600));
        assert_eq!(parse(b"31 Dec 9999 23:59:59"), Some(253_402_300_799));
    }

    #[test]
    fn missing_parts_impossible_dates_and_out_of_range_fields_fail() {
        for text in [
            "",
            "Sun, 06 Nov 1994",
            "06 Nov 1994 24:00:00",
            "06 Nov 1994 23:60:00",
            "06 Nov 1994 23:00:60",
            "32 Nov 1994 08:00:00",
            "00 Nov 1994 08:00:00",
            "30 Feb 2024 08:00:00",
            "29 Feb 2023 08:00:00",
            "01 Jan 1600 00:00:00",
            "01 Xyz 1994 00:00:00",
            "001 Nov 1994 08:00:00",
            "06 Nov 19945 08:00:00",
            "06 Nov 1994 8:000:00",
        ] {
            assert_eq!(parse(text.as_bytes()), None, "{text}");
        }
    }
}
