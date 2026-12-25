//! Times for people.
use std::fmt;
use std::time::SystemTime;

use time::OffsetDateTime;

/// The clock of this computer in Unix seconds.
pub fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |time| time.as_secs())
}

/// A time in Unix seconds. It prints the number and the same time in UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixTime(pub i128);

impl fmt::Display for UnixTime {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)?;
        // a stranger can give a time after the last date
        let time = i64::try_from(self.0).ok().and_then(|time| OffsetDateTime::from_unix_timestamp(time).ok());
        time.map_or(Ok(()), |time| {
            let (hour, minute, second) = time.to_hms();
            write!(f, " ({} {hour:02}:{minute:02}:{second:02} UTC)", time.date())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_has_its_date() {
        let text = |time| UnixTime(time).to_string();
        assert_eq!([-1, 0].map(text), ["-1 (1969-12-31 23:59:59 UTC)", "0 (1970-01-01 00:00:00 UTC)"]);
        assert_eq!(text(951_827_696), "951827696 (2000-02-29 12:34:56 UTC)");
        assert_eq!(text(u64::MAX.into()), u64::MAX.to_string());
    }
}
