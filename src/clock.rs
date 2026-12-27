//! UTC wall-clock time for `+CCLK` and SMS timestamps.

use jiff::civil::DateTime;
use jiff::{Timestamp, tz::TimeZone};

use crate::identity::bcd_swapped;

/// Current time as a UTC civil date-time.
pub fn now_utc() -> DateTime {
    Timestamp::now().to_zoned_datetime(TimeZone::UTC).datetime()
}

/// `+CCLK` format: `yy/MM/dd,hh:mm:ss±zz`, zone in quarter hours (UTC).
pub fn cclk(dt: &DateTime) -> String {
    dt.strftime("%y/%m/%d,%H:%M:%S+00").to_string()
}

/// TP-SCTS: 7 semi-octets (yy MM dd hh mm ss zone), nibbles swapped.
pub fn scts_hex(dt: &DateTime) -> String {
    bcd_swapped(&dt.strftime("%y%m%d%H%M%S00").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;

    #[test]
    fn formats_timestamps() {
        let dt = date(2024, 2, 29).at(13, 45, 7, 0);
        assert_eq!(cclk(&dt), "24/02/29,13:45:07+00");
        assert_eq!(scts_hex(&dt), "42209231547000");
    }
}
