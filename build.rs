//! Stamps the build with its UTC time, `vYYYY.MM.DD.HHMMSS`, as `SIB_BUILD_VERSION`.
//! The standard library gives seconds since the Unix epoch; the calendar date is
//! worked out here, so the build needs no date crate.
//!
//! A reproducible build sets `SOURCE_DATE_EPOCH` (seconds since the Unix epoch,
//! see <https://reproducible-builds.org/specs/source-date-epoch/>); the stamp
//! then uses that time instead of the clock.

use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    // Listing any rerun trigger replaces Cargo's default of rerunning on every
    // package change, so name the sources too: the stamp still follows edits.
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=src");

    let seconds = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(value) => match value.trim().parse::<u64>() {
            Ok(seconds) => seconds,
            Err(_) => {
                println!(
                    "cargo:warning=SOURCE_DATE_EPOCH={value:?} is not a whole number of seconds; using the current time"
                );
                now()
            }
        },
        Err(_) => now(),
    };
    let version = version(seconds);
    println!("cargo:rustc-env=SIB_BUILD_VERSION={version}");

    macos_rpaths();
}

/// On macOS, libfdb_c installs to /usr/local/lib and GStreamer ships as a
/// framework; neither is on the default dyld search path, so tests and
/// examples need rpaths to load them. Native libraries other than
/// GStreamer can resolve there too: with the framework's pkg-config first on
/// PATH, rdkafka's OpenSSL links against the framework's libssl. So every macOS
/// build gets both (an rpath to a missing directory is ignored). Other targets
/// never did need them, and an MSVC linker rejects the flag.
fn macos_rpaths() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/local/lib");
    println!(
        "cargo:rustc-link-arg=-Wl,-rpath,/Library/Frameworks/GStreamer.framework/Versions/1.0/lib"
    );
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn version(unix_seconds: u64) -> String {
    let (year, month, day) = civil_from_days(unix_seconds / 86_400);
    let second_of_day = unix_seconds % 86_400;
    format!(
        "v{year:04}.{month:02}.{day:02}.{:02}{:02}{:02}",
        second_of_day / 3_600,
        second_of_day / 60 % 60,
        second_of_day % 60
    )
}

/// The proleptic Gregorian date of a day counted from 1970-01-01, by eras of
/// 400 years (146,097 days) that start on 1 March, so the leap day comes last.
fn civil_from_days(days_since_epoch: u64) -> (u64, u64, u64) {
    // Days from 0000-03-01 to 1970-01-01.
    let days = days_since_epoch + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Months counted from March: 0 is March, 11 is February.
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}
