use windows_sys::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{CB_ADDSTRING, CB_GETCURSEL, CB_SETCURSEL, SendMessageW},
};

const DURATION_ERR: &str = "Укажите положительное целое число.";

const SECS_MINUTE: u64 = 60;
const SECS_HOUR: u64 = 3_600;
const SECS_DAY: u64 = 86_400;
const SECS_WEEK: u64 = 604_800;
const SECS_MONTH: u64 = 2_592_000;
const SECS_YEAR: u64 = 31_536_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurationUnit {
    Seconds,
    Minutes,
    Hours,
    Days,
    Months,
    Years,
}

pub const BAN_UNITS: [DurationUnit; 6] = [
    DurationUnit::Seconds,
    DurationUnit::Minutes,
    DurationUnit::Hours,
    DurationUnit::Days,
    DurationUnit::Months,
    DurationUnit::Years,
];

pub const SHORT_UNITS: [DurationUnit; 3] = [
    DurationUnit::Seconds,
    DurationUnit::Minutes,
    DurationUnit::Hours,
];

impl DurationUnit {
    pub fn label(self) -> &'static str {
        match self {
            Self::Seconds => "сек",
            Self::Minutes => "мин",
            Self::Hours => "час",
            Self::Days => "дн",
            Self::Months => "мес",
            Self::Years => "год",
        }
    }

    pub fn multiplier(self) -> u64 {
        match self {
            Self::Seconds => 1,
            Self::Minutes => SECS_MINUTE,
            Self::Hours => SECS_HOUR,
            Self::Days => SECS_DAY,
            Self::Months => SECS_MONTH,
            Self::Years => SECS_YEAR,
        }
    }
}

/// Splits a duration in seconds into `(value, unit)` choosing from `units` (ordered ascending).
pub fn split_duration_in(secs: u64, units: &[DurationUnit]) -> (u64, DurationUnit) {
    let fallback = units.first().copied().unwrap_or(DurationUnit::Hours);
    if secs == 0 {
        return (1, fallback);
    }
    for &unit in units.iter().rev() {
        let m = unit.multiplier();
        if secs.is_multiple_of(m) {
            return (secs / m, unit);
        }
    }
    let m = fallback.multiplier();
    (secs.div_ceil(m).max(1), fallback)
}

/// Combines a numeric text input and a selected `DurationUnit` into seconds.
pub fn combine_duration(raw_number: &str, unit: DurationUnit) -> Result<u64, String> {
    let trimmed = raw_number.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DURATION_ERR.to_owned());
    }
    let count = trimmed
        .parse::<u64>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| DURATION_ERR.to_owned())?;
    count
        .checked_mul(unit.multiplier())
        .ok_or_else(|| "Слишком большой интервал.".to_owned())
}

/// Populates a Win32 ComboBox with `units` and selects `selected`.
pub unsafe fn populate_unit_combo(combo: HWND, units: &[DurationUnit], selected: DurationUnit) {
    let mut sel_idx = 0usize;
    for (idx, &unit) in units.iter().enumerate() {
        let label_w: Vec<u16> = unit.label().encode_utf16().chain([0]).collect();
        unsafe {
            SendMessageW(combo, CB_ADDSTRING, 0, label_w.as_ptr() as isize);
        }
        if unit == selected {
            sel_idx = idx;
        }
    }
    unsafe {
        SendMessageW(combo, CB_SETCURSEL, sel_idx, 0);
    }
}

/// Reads the selected `DurationUnit` from a Win32 ComboBox populated with `units`.
pub unsafe fn selected_unit_from_combo(
    combo: HWND,
    units: &[DurationUnit],
    default: DurationUnit,
) -> DurationUnit {
    let sel = unsafe { SendMessageW(combo, CB_GETCURSEL, 0, 0) };
    if sel >= 0 {
        units.get(sel as usize).copied().unwrap_or(default)
    } else {
        default
    }
}

#[allow(dead_code)]
fn unit_multiplier(unit: &str) -> Option<u64> {
    match unit.to_lowercase().as_str() {
        "с" | "сек" | "сек." | "секунд" | "секунда" | "секунды" | "s" | "sec" | "sec." | "secs"
        | "second" | "seconds" => Some(1),
        "м" | "мин" | "мин." | "минут" | "минута" | "минуты" | "m" | "min" | "mins"
        | "minute" | "minutes" => Some(SECS_MINUTE),
        "ч" | "ч." | "час" | "часа" | "часов" | "h" | "hr" | "hrs" | "hour" | "hours" => {
            Some(SECS_HOUR)
        }
        "д" | "д." | "дн" | "дн." | "день" | "дня" | "дней" | "d" | "day" | "days" => {
            Some(SECS_DAY)
        }
        "н" | "нед" | "нед." | "неделя" | "недели" | "недель" | "w" | "wk" | "week" | "weeks" => {
            Some(SECS_WEEK)
        }
        "мес" | "мес." | "месяц" | "месяца" | "месяцев" | "mo" | "mon" | "month" | "months" => {
            Some(SECS_MONTH)
        }
        "г" | "г." | "год" | "года" | "лет" | "y" | "yr" | "yrs" | "year" | "years" => {
            Some(SECS_YEAR)
        }
        _ => None,
    }
}

/// Parses a human-readable duration (e.g. `"3600"`, `"5м"`, `"2ч 30м"`, `"7д"`, `"1мес"`, `"1г"`,
/// `"1d 12h"`) into a positive number of seconds.
#[allow(dead_code)]
pub fn parse_human_duration(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DURATION_ERR.to_owned());
    }

    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| DURATION_ERR.to_owned());
    }

    let mut rest = trimmed;
    let mut total: u64 = 0;
    let mut pairs = 0usize;

    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }

        let num_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if num_end == 0 {
            return Err(DURATION_ERR.to_owned());
        }
        let num = rest[..num_end]
            .parse::<u64>()
            .map_err(|_| DURATION_ERR.to_owned())?;
        rest = rest[num_end..].trim_start();

        let unit_end = rest
            .find(|c: char| c.is_whitespace() || c.is_ascii_digit())
            .unwrap_or(rest.len());
        if unit_end == 0 {
            return Err(DURATION_ERR.to_owned());
        }
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];

        let mult = unit_multiplier(unit).ok_or_else(|| DURATION_ERR.to_owned())?;
        let part = num
            .checked_mul(mult)
            .ok_or_else(|| DURATION_ERR.to_owned())?;
        total = total
            .checked_add(part)
            .ok_or_else(|| DURATION_ERR.to_owned())?;
        pairs += 1;
    }

    if pairs == 0 || total == 0 {
        return Err(DURATION_ERR.to_owned());
    }

    Ok(total)
}

/// Formats seconds into a concise Russian human-readable duration using exact multiples.
pub fn format_human_duration(secs: u64) -> String {
    if secs == 0 {
        return "0с".to_owned();
    }
    if secs.is_multiple_of(SECS_YEAR) {
        format!("{}г", secs / SECS_YEAR)
    } else if secs.is_multiple_of(SECS_MONTH) {
        format!("{}мес", secs / SECS_MONTH)
    } else if secs.is_multiple_of(SECS_DAY) {
        format!("{}д", secs / SECS_DAY)
    } else if secs.is_multiple_of(SECS_HOUR) {
        format!("{}ч", secs / SECS_HOUR)
    } else if secs.is_multiple_of(SECS_MINUTE) {
        format!("{}м", secs / SECS_MINUTE)
    } else {
        format!("{secs}с")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_and_combines_duration_with_units() {
        assert_eq!(
            split_duration_in(31_536_000, &BAN_UNITS),
            (1, DurationUnit::Years)
        );
        assert_eq!(
            split_duration_in(2_592_000, &BAN_UNITS),
            (1, DurationUnit::Months)
        );
        assert_eq!(
            split_duration_in(604_800, &BAN_UNITS),
            (7, DurationUnit::Days)
        );
        assert_eq!(
            split_duration_in(86_400, &BAN_UNITS),
            (1, DurationUnit::Days)
        );
        assert_eq!(
            split_duration_in(3_600, &BAN_UNITS),
            (1, DurationUnit::Hours)
        );
        assert_eq!(
            split_duration_in(570, &BAN_UNITS),
            (570, DurationUnit::Seconds)
        );

        assert_eq!(split_duration_in(3_600, &SHORT_UNITS), (1, DurationUnit::Hours));
        assert_eq!(split_duration_in(300, &SHORT_UNITS), (5, DurationUnit::Minutes));
        assert_eq!(split_duration_in(45, &SHORT_UNITS), (45, DurationUnit::Seconds));

        assert_eq!(combine_duration("15", DurationUnit::Minutes), Ok(900));
        assert_eq!(combine_duration("2", DurationUnit::Hours), Ok(7_200));
        assert_eq!(combine_duration("7", DurationUnit::Days), Ok(604_800));
        assert_eq!(combine_duration("1", DurationUnit::Months), Ok(2_592_000));
        assert_eq!(combine_duration("1", DurationUnit::Years), Ok(31_536_000));
        assert_eq!(combine_duration("30", DurationUnit::Seconds), Ok(30));

        for bad in ["", "  ", "0", "-5", "1ч", "abc"] {
            assert!(combine_duration(bad, DurationUnit::Hours).is_err());
        }
        assert!(combine_duration("99999999999999999999", DurationUnit::Years).is_err());
    }

    #[test]
    fn parses_plain_seconds_and_russian_english_units() {
        assert_eq!(parse_human_duration("300"), Ok(300));
        assert_eq!(parse_human_duration("  3600  "), Ok(3_600));
        assert_eq!(parse_human_duration("5м"), Ok(300));
        assert_eq!(parse_human_duration("1ч"), Ok(3_600));
        assert_eq!(parse_human_duration("2ч 30м"), Ok(9_000));
        assert_eq!(parse_human_duration("2ч30м"), Ok(9_000));
        assert_eq!(parse_human_duration("7д"), Ok(604_800));
        assert_eq!(parse_human_duration("1нед"), Ok(604_800));
        assert_eq!(parse_human_duration("1мес"), Ok(2_592_000));
        assert_eq!(parse_human_duration("1год"), Ok(31_536_000));
        assert_eq!(parse_human_duration("2г"), Ok(63_072_000));
        assert_eq!(parse_human_duration("1d 12h"), Ok(129_600));
        assert_eq!(parse_human_duration("15 MIN 30 sec."), Ok(930));
        assert_eq!(
            parse_human_duration("2 мес. 1 дн."),
            Ok(2 * 2_592_000 + 86_400)
        );
        assert_eq!(parse_human_duration("3 года"), Ok(3 * 31_536_000));
        assert_eq!(parse_human_duration("5 лет"), Ok(5 * 31_536_000));
        assert_eq!(parse_human_duration("1yr"), Ok(31_536_000));
        assert_eq!(parse_human_duration("2mo"), Ok(2 * 2_592_000));
        assert_eq!(parse_human_duration("1w"), Ok(604_800));
    }

    #[test]
    fn rejects_invalid_or_zero_or_overflowing_durations() {
        for bad in ["", "   ", "0", "0ч", "0д 0м", "abc", "10xyz", "-5м", "1ч 5", "ч"] {
            let err = parse_human_duration(bad).expect_err(&format!("should reject {bad:?}"));
            assert_eq!(err, DURATION_ERR);
        }
        assert!(parse_human_duration("99999999999999999999г").is_err());
    }

    #[test]
    fn formats_exact_human_durations() {
        assert_eq!(format_human_duration(31_536_000), "1г");
        assert_eq!(format_human_duration(63_072_000), "2г");
        assert_eq!(format_human_duration(2_592_000), "1мес");
        assert_eq!(format_human_duration(604_800), "7д");
        assert_eq!(format_human_duration(86_400), "1д");
        assert_eq!(format_human_duration(3_600), "1ч");
        assert_eq!(format_human_duration(300), "5м");
        assert_eq!(format_human_duration(47), "47с");
        assert_eq!(format_human_duration(570), "570с");
    }
}
