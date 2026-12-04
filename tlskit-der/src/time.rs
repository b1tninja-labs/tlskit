//! Calendar arithmetic for display: a UTC date and time, and its Unix timestamp.
//!
//! The accepted text forms are the RFC 5280 profile (§4.1.2.5.1 `YYMMDDHHMMSSZ` with 50 as the pivot,
//! §4.1.2.5.2 `YYYYMMDDHHMMSSZ` without fractions), parsed by berkit; this module adds what berkit leaves
//! to the caller (its `Fields::is_calendar_date` note): the day of the month must exist, and seconds are
//! 00 to 59. The day count is the proleptic Gregorian one. DISPLAY ONLY: the crate never compares a
//! certificate's dates with a clock.

use crate::error::{Error, Result};
use berkit::time::{Fields, Zone, parse_rfc5280_generalized_time, parse_rfc5280_utc_time};
use core::fmt;
use x509read::{Time, TimeKind};

/// A UTC date and time with one-second precision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime {
    /// The full year (1950 to 2049 for a `UTCTime`).
    pub year: u16,
    /// 1 to 12.
    pub month: u8,
    /// 1 to the length of the month.
    pub day: u8,
    /// 0 to 23.
    pub hour: u8,
    /// 0 to 59.
    pub minute: u8,
    /// 0 to 59.
    pub second: u8,
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// Days from 1970-01-01 to the given proleptic Gregorian date (negative before it).
#[must_use]
pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12; // March = 0
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

impl DateTime {
    /// Seconds since 1970-01-01T00:00:00Z.
    #[must_use]
    pub fn unix_seconds(&self) -> i64 {
        days_from_civil(
            i64::from(self.year),
            i64::from(self.month),
            i64::from(self.day),
        ) * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second)
    }

    fn from_fields(f: &Fields<'_>) -> Result<Self> {
        let (Some(minute), Some(second)) = (f.minute, f.second) else {
            return Err(Error::Invalid("time without minutes and seconds"));
        };
        if f.zone != Zone::Utc || !f.is_calendar_date() || second > 59 || minute > 59 {
            return Err(Error::Invalid("time is not a UTC calendar time"));
        }
        Ok(Self {
            year: f.year,
            month: f.month,
            day: f.day,
            hour: f.hour,
            minute,
            second,
        })
    }

    /// Parse the contents of an X.509 `Time` as x509read returns it.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] for text berkit refuses, [`Error::Invalid`] for a date that does not exist.
    pub fn from_time(t: &Time<'_>) -> Result<Self> {
        let fields = match t.kind {
            TimeKind::Utc => parse_rfc5280_utc_time(t.content)?,
            TimeKind::Generalized => parse_rfc5280_generalized_time(t.content)?,
        };
        Self::from_fields(&fields)
    }
}
