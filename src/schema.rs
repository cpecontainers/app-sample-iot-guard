//! The app's object in the gateway's data model, and the checks a
//! Controller's change has to pass before it is kept.

use crate::block::Policy;
use crate::detect::Limits;
use usp::tree::{obj, p, Access, Obj, Refusal, Tree, ERR_INVALID_VALUE, P};
use usp::{BOOLEAN, DATE_TIME, STRING, UNSIGNED_INT, UNSIGNED_LONG};

const RO: Access = Access::ReadOnly;
const RW: Access = Access::ReadWrite;

pub const ROOT: &str = "Device.X_CPECONTAINERS-IO_IoTGuard.";
pub const DEVICES: &str = "Device.X_CPECONTAINERS-IO_IoTGuard.Device.";
pub const ANOMALIES: &str = "Device.X_CPECONTAINERS-IO_IoTGuard.Anomaly.";
pub const BLOCKS: &str = "Device.X_CPECONTAINERS-IO_IoTGuard.Block.";

const fn with_default(p: P, default: &'static str) -> P {
    P { default, ..p }
}

/// What both events carry. An argument that does not apply is empty: a
/// FanOut has no port, only a Flood has an address.
const EVENT: &[&str] = &[
    "Type",
    "MACAddress",
    "IPAddress",
    "HostName",
    "Protocol",
    "Port",
    "Address",
    "Destinations",
    "Connections",
    "Examples",
    "Devices",
    "StartTime",
];

/// What the events about a block carry. Outcome is `Blocked` or why not,
/// and for a release `Expired`, `NeverBlock` or `Policy`.
const BLOCK_EVENT: &[&str] = &["MACAddress", "IPAddress", "HostName", "Type", "Outcome"];

pub static SCHEMA: &[Obj] = &[
    Obj {
        events: &[
            ("Anomaly!", EVENT),
            ("AnomalyEnded!", EVENT),
            ("DeviceBlocked!", BLOCK_EVENT),
            ("DeviceReleased!", BLOCK_EVENT),
        ],
        ..obj(
            ROOT,
            false,
            &[
                with_default(p("Enable", BOOLEAN, RW), "true"),
                // Seconds counted together.
                with_default(p("Window", UNSIGNED_INT, RW), "60"),
                // Addresses on one port, addresses on any port, and
                // connections to one address, in a window.
                with_default(p("ScanThreshold", UNSIGNED_INT, RW), "100"),
                with_default(p("FanOutThreshold", UNSIGNED_INT, RW), "300"),
                with_default(p("FloodThreshold", UNSIGNED_INT, RW), "1000"),
                // Whether the app may block a device by itself, for which
                // anomalies, for how long (0: until the ISP ends it), and
                // the MAC addresses it never may. Turning it off, or
                // listing a blocked device in NeverBlock, releases it.
                with_default(p("AutoBlock", BOOLEAN, RW), "false"),
                with_default(p("AutoBlockTypes", STRING, RW), "Scan,Flood"),
                with_default(p("AutoBlockSeconds", UNSIGNED_INT, RW), "3600"),
                p("NeverBlock", STRING, RW),
                // Where connections are seen, and whether that works.
                p("Source", STRING, RO),
                with_default(p("SourceStatus", STRING, RO), "Starting"),
                with_default(p("Connections", UNSIGNED_LONG, RO), "0"),
                with_default(p("Anomalies", UNSIGNED_LONG, RO), "0"),
            ],
        )
    },
    Obj {
        keys: &["MACAddress"],
        ..obj(
            "Device.X_CPECONTAINERS-IO_IoTGuard.Device.{i}.",
            false,
            &[
                p("MACAddress", STRING, RO),
                p("IPAddress", STRING, RO),
                p("HostName", STRING, RO),
                // In the last whole window.
                with_default(p("Destinations", UNSIGNED_INT, RO), "0"),
                with_default(p("Connections", UNSIGNED_INT, RO), "0"),
                // The most in a window without an anomaly.
                with_default(p("PeakDestinations", UNSIGNED_INT, RO), "0"),
                with_default(p("Anomalous", BOOLEAN, RO), "false"),
            ],
        )
    },
    // The last ones, oldest first.
    obj(
        "Device.X_CPECONTAINERS-IO_IoTGuard.Anomaly.{i}.",
        false,
        &[
            p("Type", STRING, RO),
            p("MACAddress", STRING, RO),
            p("IPAddress", STRING, RO),
            p("HostName", STRING, RO),
            p("Protocol", STRING, RO),
            p("Port", STRING, RO),
            p("Address", STRING, RO),
            with_default(p("Destinations", UNSIGNED_INT, RO), "0"),
            with_default(p("Connections", UNSIGNED_INT, RO), "0"),
            p("Examples", STRING, RO),
            with_default(p("Devices", UNSIGNED_INT, RO), "1"),
            p("StartTime", DATE_TIME, RO),
            with_default(p("Active", BOOLEAN, RO), "true"),
        ],
    ),
    // The devices the app has blocked now.
    Obj {
        keys: &["MACAddress"],
        ..obj(
            "Device.X_CPECONTAINERS-IO_IoTGuard.Block.{i}.",
            false,
            &[
                p("MACAddress", STRING, RO),
                p("IPAddress", STRING, RO),
                p("HostName", STRING, RO),
                p("Type", STRING, RO),
                with_default(p("Status", STRING, RO), "Starting"),
                p("StartTime", DATE_TIME, RO),
                // Empty when only the ISP ends it.
                p("EndTime", STRING, RO),
            ],
        )
    },
];

const RANGES: &[(&str, u64, u64)] = &[
    ("Window", 10, 600),
    ("ScanThreshold", 10, 2000),
    ("FanOutThreshold", 10, 2000),
    ("FloodThreshold", 10, 1_000_000),
];

/// The shortest block, other than 0 for one without an end, and the
/// longest. Connections can be seen half a minute late, and a block that
/// ended sooner would start again for an attack already over.
const BLOCK_SECONDS: std::ops::RangeInclusive<u64> = 60..=604_800;

const KINDS: [&str; 3] = ["Scan", "FanOut", "Flood"];

fn number(t: &Tree, name: &str) -> u64 {
    t.value(ROOT, name).parse().unwrap_or(0)
}

/// The checks on a Controller's change, run on the whole tree. The limit
/// on addresses stays under what the detector counts, or it would never
/// be reached.
pub fn rules(t: &Tree) -> Result<(), Refusal> {
    for (name, min, max) in RANGES {
        if !(*min..=*max).contains(&number(t, name)) {
            return Err(Refusal::new(
                format!("{ROOT}{name}"),
                ERR_INVALID_VALUE,
                format!("from {min} to {max}"),
            ));
        }
    }
    let refuse = |name: &str, message: &str| {
        let path = format!("{ROOT}{name}");
        Err(Refusal::new(path, ERR_INVALID_VALUE, message))
    };
    let policy = policy(t);
    let seconds = number(t, "AutoBlockSeconds");
    let is_number = !t.value(ROOT, "AutoBlockSeconds").is_empty();
    if !is_number || (seconds != 0 && !BLOCK_SECONDS.contains(&seconds)) {
        return refuse("AutoBlockSeconds", "0, or from 60 to 604800");
    }
    if policy.kinds.iter().any(|k| !KINDS.contains(&k.as_str())) {
        return refuse("AutoBlockTypes", "a list of Scan, FanOut and Flood");
    }
    // A mistyped address would leave a device unprotected without a word.
    if !policy.never.iter().all(|m| valid_mac(m)) {
        return refuse("NeverBlock", "a list of MAC addresses, with colons");
    }
    Ok(())
}

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    let hex = |p: &&str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit());
    parts.len() == 6 && parts.iter().all(hex)
}

fn list(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|v| !v.is_empty())
}

pub fn policy(t: &Tree) -> Policy {
    Policy {
        on: matches!(t.value(ROOT, "AutoBlock"), "true" | "1"),
        kinds: list(t.value(ROOT, "AutoBlockTypes"))
            .map(str::to_string)
            .collect(),
        seconds: number(t, "AutoBlockSeconds"),
        never: list(t.value(ROOT, "NeverBlock"))
            .map(str::to_ascii_lowercase)
            .collect(),
    }
}

pub fn limits(t: &Tree) -> Limits {
    Limits {
        window: number(t, "Window"),
        scan: number(t, "ScanThreshold") as u32,
        fan_out: number(t, "FanOutThreshold") as u32,
        flood: number(t, "FloodThreshold") as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_pass_their_own_rules() {
        let t = Tree::new(SCHEMA).rules(rules);
        assert!(rules(&t).is_ok());
        assert_eq!(limits(&t).scan, 100);
    }

    #[test]
    fn a_threshold_the_detector_cannot_reach_is_refused() {
        let mut t = Tree::new(SCHEMA).rules(rules);
        t.set(ROOT, "ScanThreshold", "2001");
        assert!(rules(&t).is_err());
        t.set(ROOT, "ScanThreshold", "2000");
        assert!(rules(&t).is_ok());
        const { assert!(2000 < crate::detect::MAX_COUNTED) };
    }

    #[test]
    fn a_policy_with_a_typing_mistake_is_refused() {
        let mut t = Tree::new(SCHEMA).rules(rules);
        t.set(ROOT, "NeverBlock", "02:00:00:00:00:1A, 02:00:00:00:00:20");
        t.set(ROOT, "AutoBlockTypes", "Scan");
        assert!(rules(&t).is_ok());
        assert_eq!(policy(&t).never[0], "02:00:00:00:00:1a");
        t.set(ROOT, "NeverBlock", "02-00-00-00-00-1A");
        assert!(rules(&t).is_err());
        t.set(ROOT, "NeverBlock", "");
        t.set(ROOT, "AutoBlockTypes", "Scans");
        assert!(rules(&t).is_err());
        t.set(ROOT, "AutoBlockTypes", "");
        for (seconds, fits) in [("0", true), ("59", false), ("60", true), ("604801", false)] {
            t.set(ROOT, "AutoBlockSeconds", seconds);
            assert_eq!(rules(&t).is_ok(), fits, "{seconds}");
        }
    }
}
