//! UTC instants for timestamp and revocation checks.

use core::fmt;
use core::ops::{Add, Sub};

use jiff::{civil, tz::Offset, SignedDuration, Timestamp};

/// A UTC date and time to the nanosecond, for any year from -9999 to 9999.
///
/// A civil time read as UTC, not a [`Timestamp`]: a timestamp's range ends before
/// 9999-12-31T23:59:59Z, the RFC 5280 "no well-defined expiration" value. Its
/// `Display` (`2026-06-01 12:00:00 UTC`) and `Debug` (`2026-06-01T12:00:00Z`)
/// text is the text chrono's `DateTime<Utc>` gave, which earlier releases used.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcDateTime(civil::DateTime);

impl UtcDateTime {
    /// The current time from the system clock.
    pub fn now() -> Self {
        Self::from_timestamp(Timestamp::now())
    }

    /// The UTC date and time of a timestamp.
    pub fn from_timestamp(timestamp: Timestamp) -> Self {
        Self(Offset::UTC.to_datetime(timestamp))
    }

    /// A civil date and time taken as UTC.
    pub fn from_civil(datetime: civil::DateTime) -> Self {
        Self(datetime)
    }

    /// The civil date and time in UTC.
    pub fn civil(self) -> civil::DateTime {
        self.0
    }

    /// The timestamp of this instant; fails within a day of either end of the
    /// year range, which a [`Timestamp`] cannot hold.
    pub fn to_timestamp(self) -> Result<Timestamp, jiff::Error> {
        Offset::UTC.to_timestamp(self.0)
    }

    /// The signed time from `earlier` to `self`. Exact for every pair of values.
    pub fn duration_since(self, earlier: Self) -> SignedDuration {
        self.0.duration_since(earlier.0)
    }

    /// `self + duration`, or `None` outside the year range.
    pub fn checked_add(self, duration: SignedDuration) -> Option<Self> {
        self.0.checked_add(duration).ok().map(Self)
    }

    /// `self - duration`, or `None` outside the year range.
    pub fn checked_sub(self, duration: SignedDuration) -> Option<Self> {
        self.0.checked_sub(duration).ok().map(Self)
    }

    /// Writes the date, `separator` and the time, as chrono's `NaiveDateTime` did.
    fn write_naive(&self, f: &mut fmt::Formatter<'_>, separator: char) -> fmt::Result {
        let dt = self.0;
        write_year(f, i32::from(dt.year()))?;
        write!(f, "-{:02}-{:02}{separator}", dt.month(), dt.day())?;
        write!(f, "{:02}:{:02}:{:02}", dt.hour(), dt.minute(), dt.second())?;
        let nano = dt.subsec_nanosecond();
        if nano == 0 {
            Ok(())
        } else if nano % 1_000_000 == 0 {
            write!(f, ".{:03}", nano / 1_000_000)
        } else if nano % 1_000 == 0 {
            write!(f, ".{:06}", nano / 1_000)
        } else {
            write!(f, ".{nano:09}")
        }
    }
}

#[cfg(test)]
impl UtcDateTime {
    /// GeneralizedTime contents (`YYYYMMDDHHMMSSZ`), as chrono's `%Y%m%d%H%M%SZ` gave.
    pub(crate) fn to_generalized_time(self) -> String {
        let dt = self.0;
        let mut s = String::new();
        write_year(&mut s, i32::from(dt.year())).expect("writing to a String");
        let (mo, d, h, mi, sec) = (dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second());
        s.push_str(&format!("{mo:02}{d:02}{h:02}{mi:02}{sec:02}Z"));
        s
    }
}

/// Writes a year as four digits, or signed outside 0..=9999 (chrono's form).
fn write_year(f: &mut impl fmt::Write, year: i32) -> fmt::Result {
    if (0..=9999).contains(&year) {
        write!(f, "{year:04}")
    } else {
        write!(f, "{year:+05}")
    }
}

impl fmt::Display for UtcDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_naive(f, ' ')?;
        f.write_str(" UTC")
    }
}

impl fmt::Debug for UtcDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_naive(f, 'T')?;
        f.write_str("Z")
    }
}

/// Panics on overflow, as chrono's `DateTime + TimeDelta` did.
impl Add<SignedDuration> for UtcDateTime {
    type Output = Self;

    fn add(self, rhs: SignedDuration) -> Self {
        self.checked_add(rhs)
            .expect("`UtcDateTime + SignedDuration` overflowed")
    }
}

/// Panics on overflow, as chrono's `DateTime - TimeDelta` did.
impl Sub<SignedDuration> for UtcDateTime {
    type Output = Self;

    fn sub(self, rhs: SignedDuration) -> Self {
        self.checked_sub(rhs)
            .expect("`UtcDateTime - SignedDuration` overflowed")
    }
}

/// A duration in chrono's `TimeDelta` text, ISO 8601 seconds (`PT86400S`).
/// Only the freshness errors of the `ltv` feature print one.
#[cfg(feature = "ltv")]
pub(crate) struct IsoSeconds(pub SignedDuration);

#[cfg(feature = "ltv")]
impl fmt::Display for IsoSeconds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0.is_negative() { "-" } else { "" };
        let abs = self.0.unsigned_abs();
        write!(f, "{sign}P")?;
        if abs.is_zero() {
            return f.write_str("0D");
        }
        write!(f, "T{}", abs.as_secs())?;
        let mut nanos = abs.subsec_nanos();
        if nanos > 0 {
            let mut figures = 9usize;
            while nanos.is_multiple_of(10) {
                nanos /= 10;
                figures -= 1;
            }
            write!(f, ".{nanos:0figures$}")?;
        }
        f.write_str("S")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(y: i16, mo: i8, d: i8, h: i8, mi: i8, s: i8, ns: i32) -> UtcDateTime {
        UtcDateTime::from_civil(civil::DateTime::new(y, mo, d, h, mi, s, ns).unwrap())
    }

    #[test]
    fn text_matches_chrono() {
        let t = at(2026, 6, 1, 12, 3, 4, 0);
        assert_eq!(t.to_string(), "2026-06-01 12:03:04 UTC");
        assert_eq!(format!("{t:?}"), "2026-06-01T12:03:04Z");
        assert_eq!(
            at(2026, 6, 1, 0, 0, 0, 120_000_000).to_string(),
            "2026-06-01 00:00:00.120 UTC"
        );
        assert_eq!(
            format!("{:?}", at(2026, 6, 1, 0, 0, 0, 1_000)),
            "2026-06-01T00:00:00.000001Z"
        );
        assert_eq!(
            at(2026, 6, 1, 0, 0, 0, 5).to_string(),
            "2026-06-01 00:00:00.000000005 UTC"
        );
        assert_eq!(
            at(-999, 1, 1, 0, 0, 0, 0).to_string(),
            "-0999-01-01 00:00:00 UTC"
        );
        assert_eq!(
            at(9, 1, 1, 0, 0, 0, 0).to_string(),
            "0009-01-01 00:00:00 UTC"
        );
    }

    #[test]
    fn the_end_of_9999_is_held_and_compared_exactly() {
        let end = at(9999, 12, 31, 23, 59, 59, 0);
        assert!(end.to_timestamp().is_err());
        assert_eq!(end.checked_add(SignedDuration::from_mins(5)), None);
        let start = at(1950, 1, 1, 0, 0, 0, 0);
        assert!(end.duration_since(start) > SignedDuration::from_hours(24));
        assert!(start.duration_since(end).is_negative());
    }

    #[cfg(feature = "ltv")]
    #[test]
    fn durations_read_as_chrono_did() {
        assert_eq!(
            IsoSeconds(SignedDuration::from_hours(24)).to_string(),
            "PT86400S"
        );
        assert_eq!(IsoSeconds(SignedDuration::ZERO).to_string(), "P0D");
        assert_eq!(
            IsoSeconds(SignedDuration::from_millis(-1500)).to_string(),
            "-PT1.5S"
        );
        assert_eq!(
            IsoSeconds(SignedDuration::new(0, 1)).to_string(),
            "PT0.000000001S"
        );
    }
}
