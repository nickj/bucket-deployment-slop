use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};

pub struct SigV4Timestamps {
    pub amz_date: String,
    pub date_stamp: String,
}

pub fn sigv4_timestamps_now() -> Result<SigV4Timestamps> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("system clock is before UNIX epoch"))?;
    Ok(sigv4_timestamps_from_unix(now.as_secs()))
}

fn sigv4_timestamps_from_unix(unix_secs: u64) -> SigV4Timestamps {
    let days_since_epoch = (unix_secs / 86_400) as i64;
    let seconds_of_day = (unix_secs % 86_400) as u32;
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;

    let (year, month, day) = civil_from_days(days_since_epoch);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");

    SigV4Timestamps {
        amz_date,
        date_stamp,
    }
}

fn civil_from_days(days_since_epoch: i64) -> (i32, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::sigv4_timestamps_from_unix;

    #[test]
    fn unix_epoch_formats_correctly() {
        let ts = sigv4_timestamps_from_unix(0);
        assert_eq!(ts.date_stamp, "19700101");
        assert_eq!(ts.amz_date, "19700101T000000Z");
    }

    #[test]
    fn known_date_formats_correctly() {
        // 2024-01-02T03:04:05Z
        let ts = sigv4_timestamps_from_unix(1_704_164_645);
        assert_eq!(ts.date_stamp, "20240102");
        assert_eq!(ts.amz_date, "20240102T030405Z");
    }
}
