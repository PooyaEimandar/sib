use once_cell::sync::Lazy;
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

fn unix_now() -> std::time::Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// Current UNIX time in seconds, updated once per second.
static NOW_SEC: Lazy<AtomicU64> = Lazy::new(|| AtomicU64::new(unix_now().as_secs()));

static TICKER: std::sync::Once = std::sync::Once::new();

/// Start the background ticker that updates NOW_SEC. Only the first call
/// starts it; `init_global_poller` and the HTTP/1.1 servers all call it.
pub(crate) fn start_date_ticker() {
    TICKER.call_once(|| {
        let ticker = may::coroutine::Builder::new().name("Sib_Date_Ticker".to_owned());
        let spawned = may::go!(ticker, || {
            loop {
                // Read the clock on every tick: counting sleeps would fall
                // behind whenever a sleep overran.
                let now = unix_now();
                NOW_SEC.store(now.as_secs(), Ordering::Relaxed);
                // Wake just after the next second starts.
                let left = 1_000_000_000 - u64::from(now.subsec_nanos());
                may::coroutine::sleep(std::time::Duration::from_nanos(left));
            }
        });
        if let Err(e) = spawned {
            tracing::error!("could not start the Date header ticker: {e}");
        }
    });
}

struct TlDate {
    // last formatted second
    sec: Cell<u64>,

    // cached date parts (recomputed only when day changes)
    day: Cell<i64>, // days since epoch
    year: Cell<i32>,
    month: Cell<i32>, // 1..=12
    mday: Cell<i32>,  // 1..=31

    // 29-byte ASCII RFC7231 date buffer
    buf: Cell<[u8; 29]>,
}

impl TlDate {
    const fn new() -> Self {
        Self {
            sec: Cell::new(0),
            day: Cell::new(i64::MIN),
            year: Cell::new(1970),
            month: Cell::new(1),
            mday: Cell::new(1),
            buf: Cell::new(*b"Thu, 01 Jan 1970 00:00:00 GMT"),
        }
    }

    #[inline(always)]
    fn write(&self, unix_sec: u64) {
        let days = (unix_sec / 86_400) as i64;

        // Cache civil date, recompute only when day changes.
        if self.day.get() != days {
            self.day.set(days);
            let (y, m, d) = civil_from_days(days);
            self.year.set(y);
            self.month.set(m);
            self.mday.set(d);
        }

        let year = self.year.get();
        let month = self.month.get();
        let day = self.mday.get();

        let (hh, mm, ss) = hms_from_sec(unix_sec);

        // 1970-01-01 was a Thursday. weekday: 0=Sun..6=Sat
        let weekday = ((days + 4).rem_euclid(7)) as usize;

        let mut bytes = self.buf.get();
        let buf = &mut bytes;

        // "Sun, 06 Nov 1994 08:49:37 GMT"
        buf[0..3].copy_from_slice(&WEEKDAY[weekday]);
        buf[3] = b',';
        buf[4] = b' ';

        write_2(buf, 5, day as u32);
        buf[7] = b' ';

        buf[8..11].copy_from_slice(&MONTH[(month - 1) as usize]);
        buf[11] = b' ';

        write_4(buf, 12, year as u32);
        buf[16] = b' ';

        write_2(buf, 17, hh as u32);
        buf[19] = b':';
        write_2(buf, 20, mm as u32);
        buf[22] = b':';
        write_2(buf, 23, ss as u32);

        buf[25] = b' ';
        buf[26] = b'G';
        buf[27] = b'M';
        buf[28] = b'T';
        self.buf.set(bytes);
    }
}

thread_local! {
    static TL_DATE: TlDate = const { TlDate::new() };
}

const WEEKDAY: [[u8; 3]; 7] = [
    *b"Sun", *b"Mon", *b"Tue", *b"Wed", *b"Thu", *b"Fri", *b"Sat",
];

const MONTH: [[u8; 3]; 12] = [
    *b"Jan", *b"Feb", *b"Mar", *b"Apr", *b"May", *b"Jun", *b"Jul", *b"Aug", *b"Sep", *b"Oct",
    *b"Nov", *b"Dec",
];

#[inline(always)]
fn write_2(buf: &mut [u8; 29], idx: usize, v: u32) {
    let tens = (v / 10) as u8;
    let ones = (v % 10) as u8;
    buf[idx] = b'0' + tens;
    buf[idx + 1] = b'0' + ones;
}

#[inline(always)]
fn write_4(buf: &mut [u8; 29], idx: usize, v: u32) {
    buf[idx] = b'0' + ((v / 1000) % 10) as u8;
    buf[idx + 1] = b'0' + ((v / 100) % 10) as u8;
    buf[idx + 2] = b'0' + ((v / 10) % 10) as u8;
    buf[idx + 3] = b'0' + (v % 10) as u8;
}

#[inline(always)]
fn hms_from_sec(unix_sec: u64) -> (u8, u8, u8) {
    // Seconds of day
    let sod = (unix_sec % 86_400) as u32;

    // Slightly fewer ops than repeated div/mod chains.
    let mins = sod / 60;
    let ss = (sod - mins * 60) as u8;
    let hh = (mins / 60) as u8;
    let mm = (mins - (hh as u32) * 60) as u8;

    (hh, mm, ss)
}

/// Convert days since Unix epoch (1970-01-01) to (year, month, day) in UTC.
/// month is 1..=12
#[inline(always)]
fn civil_from_days(days_since_epoch: i64) -> (i32, i32, i32) {
    // Howard Hinnant's civil_from_days, adjusted for Unix epoch.
    // We work in days since 1970-01-01; algorithm expects days since 0000-03-01-ish,
    // so we shift by 719468 (days from 0000-03-01 to 1970-01-01).
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = mp + if mp < 10 { 3 } else { -9 }; // [1, 12]
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;

    (year, m as i32, d as i32)
}

/// Return an owned copy of the cached RFC 7231 date without allocating.
#[inline]
pub fn current_date_bytes() -> [u8; 29] {
    TL_DATE.with(|tl| {
        let now = NOW_SEC.load(Ordering::Relaxed);
        if tl.sec.get() != now {
            tl.write(now);
            tl.sec.set(now);
        }
        tl.buf.get()
    })
}

/// Return a date string that remains valid across cache updates and thread exit.
#[inline]
pub fn current_date_str() -> String {
    // The date is always ASCII, so this never replaces anything.
    String::from_utf8_lossy(&current_date_bytes()).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returned_date_survives_cache_updates_and_thread_exit() {
        let date = std::thread::spawn(|| {
            let date = current_date_str();
            let original = date.clone();
            TL_DATE.with(|tl| tl.write(NOW_SEC.load(Ordering::Relaxed) + 86_400));
            assert_eq!(date, original);
            date
        })
        .join()
        .unwrap();
        assert_eq!(date.len(), 29);
        assert!(date.ends_with(" GMT"));
    }

    #[test]
    fn ticker_starts_once_and_follows_the_clock() {
        let before = NOW_SEC.load(Ordering::Relaxed);
        start_date_ticker();
        start_date_ticker();
        std::thread::sleep(std::time::Duration::from_millis(2_100));
        let ticked = NOW_SEC.load(Ordering::Relaxed);
        let now = unix_now().as_secs();
        assert!(ticked > before, "the ticker did not run");
        assert!(
            now.abs_diff(ticked) <= 1,
            "ticker at {ticked}, clock at {now}"
        );
    }
}
