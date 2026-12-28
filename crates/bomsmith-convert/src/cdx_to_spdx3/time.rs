//! RFC 3339 times as `created` of SPDX 3.0.1 has them: UTC, whole seconds, and `Z`.

fn days_since_march_of_year_0(year: u64, month: u64, day: u64) -> u64 {
    let (year, month) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 + (day - 1)
}

fn date_of(days: u64) -> (u64, u64, u64) {
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (month, next) = if month < 10 {
        (month + 3, 0)
    } else {
        (month - 9, 1)
    };
    (year + 400 * era + next, month, day)
}

fn number(digits: &[u8]) -> Option<u64> {
    let is_number = !digits.is_empty() && digits.iter().all(u8::is_ascii_digit);
    let add = |number, digit: &u8| number * 10 + u64::from(digit - b'0');
    is_number.then(|| digits.iter().fold(0, add))
}

fn offset_minutes(offset: &[u8]) -> Option<i64> {
    match offset {
        [b'Z' | b'z'] => Some(0),
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let (hours, minutes) = (number(&[*h1, *h2])?, number(&[*m1, *m2])?);
            let offset = i64::try_from(hours * 60 + minutes).ok()?;
            (hours < 24 && minutes < 60).then_some(if *sign == b'-' { -offset } else { offset })
        }
        _ => None,
    }
}

fn without_fraction(rest: &[u8]) -> Option<&[u8]> {
    let Some(fraction) = rest.strip_prefix(b".") else {
        return Some(rest);
    };
    let digits = fraction.iter().take_while(|c| c.is_ascii_digit()).count();
    (digits > 0).then(|| &fraction[digits..])
}

pub fn of_unix_seconds(seconds: u64) -> Option<String> {
    let days = days_since_march_of_year_0(1970, 1, 1).checked_add(seconds / 86400)?;
    let (year, month, day) = date_of(days);
    let (hour, minute, second) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    (year <= 9999)
        .then(|| format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"))
}

pub(crate) fn to_utc(text: &str) -> Option<String> {
    let (time, rest) = text.as_bytes().split_at_checked(19)?;
    let has_marks = [(4, b'-'), (7, b'-'), (13, b':'), (16, b':')]
        .iter()
        .all(|(at, mark)| time[*at] == *mark)
        && matches!(time[10], b'T' | b't');
    let part = |from: usize, to: usize| number(&time[from..to]);
    let (year, month, day) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
    let (hour, minute, second) = (part(11, 13)?, part(14, 16)?, part(17, 19)?);
    let is_in_range = year >= 1
        && (1..=12).contains(&month)
        && day >= 1
        && hour < 24
        && minute < 60
        && second <= 60;
    if !has_marks || !is_in_range {
        return None;
    }
    let days = days_since_march_of_year_0(year, month, day);
    if date_of(days) != (year, month, day) {
        return None;
    }
    let minutes = days * 1440 + hour * 60 + minute;
    let offset = offset_minutes(without_fraction(rest)?)?;
    let minutes = minutes.saturating_add_signed(-offset);
    let (year, month, day) = date_of(minutes / 1440);
    let (hour, minute) = (minutes % 1440 / 60, minutes % 60);
    let second = second.min(59);
    (1..=9999)
        .contains(&year)
        .then(|| format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"))
}
