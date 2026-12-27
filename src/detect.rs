//! What counts as odd, from new connections alone.
//!
//! Each device has a window of counts, a minute by default. Three things
//! are looked for in it:
//!
//! - **Scan**: many addresses on one port, as malware looking for its
//!   next host does. Web ports are left out, because a page can load from
//!   dozens of addresses on them.
//! - **FanOut**: many addresses on any port, and several times more than
//!   this device has been seen to contact in a window.
//! - **Flood**: many connections to one address.
//!
//! An anomaly starts the moment its limit is passed, not at the end of
//! the window, and ends after two windows without it. Nothing here does
//! I/O or reads the clock.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

/// The most devices kept, and the most addresses, ports and targets
/// counted for one of them in a window. A gateway's memory is the budget:
/// past these a count means "at least".
pub const MAX_DEVICES: usize = 64;
pub const MAX_COUNTED: usize = 2048;
/// How far above its own peak a device has to go to be a FanOut.
const PEAK_FACTOR: u32 = 4;
/// Seconds after its last connection that an anomaly is still under way.
/// Longer than a source takes between two readings.
const UNDER_WAY: u64 = 5;
/// Windows without the anomaly before it is over.
const QUIET_WINDOWS: u32 = 2;
const EXAMPLES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    pub window: u64,
    pub scan: u32,
    pub fan_out: u32,
    pub flood: u32,
}

/// One new connection by a device in the home.
#[derive(Debug, Clone, PartialEq)]
pub struct Flow {
    pub protocol: u8,
    pub destination: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Scan,
    FanOut,
    Flood,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Scan => "Scan",
            Kind::FanOut => "FanOut",
            Kind::Flood => "Flood",
        }
    }
}

/// What an anomaly is aimed at: the port of a Scan, the address and port
/// of a Flood, nothing for a FanOut. Two devices with the same aim are
/// doing the same thing.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Aim {
    pub protocol: Option<u8>,
    pub port: Option<u16>,
    pub address: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Anomaly {
    pub device: String,
    pub kind: Kind,
    pub aim: Aim,
    /// Addresses and connections in the busiest window so far.
    pub destinations: u32,
    pub connections: u32,
    pub examples: Vec<IpAddr>,
    /// Devices in this home doing the same, this one included.
    pub devices: u32,
    pub started: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Started(Anomaly),
    Ended(Anomaly),
}

struct Active {
    anomaly: Anomaly,
    /// Seen over its limit in the window being counted.
    over: bool,
    /// When it last was.
    last: u64,
    quiet: u32,
}

#[derive(Default)]
struct Window {
    connections: u32,
    destinations: HashSet<u64>,
    on_port: HashSet<u64>,
    ports: HashMap<(u8, u16), u32>,
    targets: HashMap<(u8, IpAddr, u16), u32>,
    examples: VecDeque<IpAddr>,
}

struct Device {
    window: Window,
    /// Addresses contacted in the last whole window, and the most in one
    /// without an anomaly, fading over days.
    last: u32,
    last_connections: u32,
    peak: u32,
    active: Vec<Active>,
    seen: u64,
}

/// A device's counts, for the data model.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    pub device: String,
    pub destinations: u32,
    pub connections: u32,
    pub peak: u32,
    pub anomalous: bool,
}

pub struct Detector {
    limits: Limits,
    devices: HashMap<String, Device>,
    window_start: u64,
}

fn hash(v: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

/// Inserts while there is room. Whether the value was new.
fn count(set: &mut HashSet<u64>, value: u64) -> bool {
    set.len() < MAX_COUNTED && set.insert(value)
}

fn is_web(protocol: u8, port: u16) -> bool {
    matches!((protocol, port), (6, 80) | (6, 443) | (17, 443))
}

impl Detector {
    pub fn new(limits: Limits, now: u64) -> Detector {
        Detector {
            limits,
            devices: HashMap::new(),
            window_start: now,
        }
    }

    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// Counts one connection. An anomaly it starts is returned at once.
    pub fn flow(&mut self, device: &str, flow: &Flow, now: u64) -> Option<Change> {
        if !self.devices.contains_key(device) {
            self.make_room();
            self.devices.insert(
                device.to_string(),
                Device {
                    window: Window::default(),
                    last: 0,
                    last_connections: 0,
                    peak: 0,
                    active: Vec::new(),
                    seen: now,
                },
            );
        }
        let limits = self.limits;
        let d = self.devices.get_mut(device)?;
        d.seen = now;
        let w = &mut d.window;
        w.connections = w.connections.saturating_add(1);
        if count(&mut w.destinations, hash(flow.destination)) {
            if w.examples.len() == EXAMPLES {
                w.examples.pop_front();
            }
            w.examples.push_back(flow.destination);
        }
        let port = (flow.protocol, flow.port);
        if count(&mut w.on_port, hash((port, flow.destination))) {
            *w.ports.entry(port).or_default() += 1;
        }
        let target = (flow.protocol, flow.destination, flow.port);
        if w.targets.len() < MAX_COUNTED || w.targets.contains_key(&target) {
            *w.targets.entry(target).or_default() += 1;
        }

        let destinations = w.destinations.len() as u32;
        let on_port = w.ports.get(&port).copied().unwrap_or(0);
        let to_target = w.targets.get(&target).copied().unwrap_or(0);
        let fan_out = limits.fan_out.max(d.peak.saturating_mul(PEAK_FACTOR));
        let found = if on_port >= limits.scan && !is_web(flow.protocol, flow.port) {
            let aim = Aim {
                protocol: Some(flow.protocol),
                port: Some(flow.port),
                address: None,
            };
            Some((Kind::Scan, aim, on_port, w.connections))
        // A gateway sees one connection for each DNS query, so a busy
        // device is many connections to one resolver.
        } else if to_target >= limits.flood && flow.port != 53 {
            let aim = Aim {
                protocol: Some(flow.protocol),
                port: Some(flow.port),
                address: Some(flow.destination),
            };
            Some((Kind::Flood, aim, 1, to_target))
        } else if destinations >= fan_out {
            Some((Kind::FanOut, Aim::default(), destinations, w.connections))
        } else {
            None
        };
        let (kind, aim, destinations, connections) = found?;
        // A scan is also a fan-out, and saying so twice helps nobody.
        if kind == Kind::FanOut && d.active.iter().any(|a| a.anomaly.kind == Kind::Scan) {
            return None;
        }
        if let Some(a) = d.active.iter_mut().find(|a| a.anomaly.kind == kind) {
            a.over = true;
            a.last = now;
            a.anomaly.destinations = a.anomaly.destinations.max(destinations);
            a.anomaly.connections = a.anomaly.connections.max(connections);
            return None;
        }
        let anomaly = Anomaly {
            device: device.to_string(),
            kind,
            aim,
            destinations,
            connections,
            examples: match kind {
                Kind::Flood => vec![flow.destination],
                _ => w.examples.iter().copied().collect(),
            },
            devices: 1,
            started: now,
        };
        d.active.push(Active {
            anomaly: anomaly.clone(),
            over: true,
            last: now,
            quiet: 0,
        });
        let devices = self.doing_the_same(&anomaly);
        Some(Change::Started(Anomaly { devices, ..anomaly }))
    }

    /// Closes the window when its time is up and returns what ended with
    /// it. `None` when the window is still open.
    pub fn tick(&mut self, now: u64) -> Option<Vec<Change>> {
        if now.saturating_sub(self.window_start) < self.limits.window {
            return None;
        }
        self.window_start = now;
        let mut ended = Vec::new();
        for d in self.devices.values_mut() {
            let w = std::mem::take(&mut d.window);
            d.last = w.destinations.len() as u32;
            d.last_connections = w.connections;
            if d.active.is_empty() {
                // Halves in about six hours of one-minute windows.
                d.peak = d.last.max(d.peak - d.peak.div_ceil(512));
            }
            d.active.retain_mut(|a| {
                a.quiet = if a.over { 0 } else { a.quiet + 1 };
                a.over = false;
                let over = a.quiet >= QUIET_WINDOWS;
                if over {
                    ended.push(Change::Ended(a.anomaly.clone()));
                }
                !over
            });
        }
        Some(ended)
    }

    /// The device and kind of every anomaly going on at this moment. One
    /// that has stopped is not here, though it has not ended yet.
    pub fn under_way(&self, now: u64) -> Vec<(String, Kind)> {
        let active = self.devices.values().flat_map(|d| &d.active);
        active
            .filter(|a| now.saturating_sub(a.last) <= UNDER_WAY)
            .map(|a| (a.anomaly.device.clone(), a.anomaly.kind))
            .collect()
    }

    pub fn summaries(&self) -> Vec<Summary> {
        self.devices
            .iter()
            .map(|(device, d)| Summary {
                device: device.clone(),
                destinations: d.last,
                connections: d.last_connections,
                peak: d.peak,
                anomalous: !d.active.is_empty(),
            })
            .collect()
    }

    fn doing_the_same(&self, anomaly: &Anomaly) -> u32 {
        let same = |a: &Active| a.anomaly.kind == anomaly.kind && a.anomaly.aim == anomaly.aim;
        self.devices
            .values()
            .filter(|d| d.active.iter().any(same))
            .count() as u32
    }

    /// Forgets the device not heard from for longest when the table is
    /// full, and one with an anomaly only when they all have one.
    fn make_room(&mut self) {
        if self.devices.len() < MAX_DEVICES {
            return;
        }
        let oldest = self
            .devices
            .iter()
            .min_by_key(|(_, d)| (!d.active.is_empty(), d.seen))
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            self.devices.remove(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const LIMITS: Limits = Limits {
        window: 60,
        scan: 100,
        fan_out: 300,
        flood: 1000,
    };
    const CAMERA: &str = "02:00:00:00:00:10";

    fn to(n: u32, protocol: u8, port: u16) -> Flow {
        Flow {
            protocol,
            destination: Ipv4Addr::from(0xc612_0000 + n).into(),
            port,
        }
    }

    /// Sends `n` flows made by `f` and returns what changed.
    fn send(d: &mut Detector, dev: &str, now: u64, n: u32, f: impl Fn(u32) -> Flow) -> Vec<Change> {
        (0..n).filter_map(|i| d.flow(dev, &f(i), now)).collect()
    }

    fn started(c: &[Change]) -> Vec<&Anomaly> {
        c.iter()
            .map(|c| match c {
                Change::Started(a) => a,
                Change::Ended(_) => panic!("ended"),
            })
            .collect()
    }

    #[test]
    fn a_scan_is_one_anomaly_raised_at_the_limit() {
        let mut d = Detector::new(LIMITS, 0);
        assert!(send(&mut d, CAMERA, 1, 99, |i| to(i, 6, 23)).is_empty());
        let c = send(&mut d, CAMERA, 1, 5000, |i| to(i, 6, 23));
        let a = started(&c);
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].kind, a[0].destinations), (Kind::Scan, 100));
        assert_eq!((a[0].aim.protocol, a[0].aim.port), (Some(6), Some(23)));
        assert_eq!(a[0].examples.len(), 3);
    }

    #[test]
    fn a_udp_scan_is_found_like_a_tcp_one() {
        let mut d = Detector::new(LIMITS, 0);
        let c = send(&mut d, CAMERA, 1, 100, |i| to(i, 17, 40000));
        assert_eq!(started(&c)[0].aim.protocol, Some(17));
    }

    #[test]
    fn the_same_addresses_again_are_not_a_scan() {
        let mut d = Detector::new(LIMITS, 0);
        assert!(send(&mut d, CAMERA, 1, 900, |i| to(i % 50, 6, 23)).is_empty());
    }

    #[test]
    fn a_heavy_web_page_is_not_an_anomaly() {
        let mut d = Detector::new(LIMITS, 0);
        assert!(send(&mut d, "phone", 1, 250, |i| to(i, 6, 443)).is_empty());
    }

    #[test]
    fn fan_out_is_measured_against_the_devices_own_peak() {
        let mut d = Detector::new(LIMITS, 0);
        // A device that shares files, busy in every window.
        for w in 0..5 {
            let port = |i: u32| 10000 + (i % 200) as u16;
            assert!(send(&mut d, "pc", w * 60, 250, |i| to(i, 17, port(i))).is_empty());
            assert_eq!(d.tick((w + 1) * 60), Some(vec![]));
        }
        // Past the limit but not four times its peak.
        let port = |i: u32| 10000 + (i % 200) as u16;
        assert!(send(&mut d, "pc", 301, 900, |i| to(i, 17, port(i))).is_empty());
        // The same from a device that never did it.
        let c = send(&mut d, CAMERA, 301, 900, |i| to(i, 17, port(i)));
        assert_eq!(started(&c)[0].kind, Kind::FanOut);
        assert_eq!(started(&c)[0].destinations, 300);
    }

    #[test]
    fn a_flood_names_its_target_and_dns_is_not_one() {
        let mut d = Detector::new(LIMITS, 0);
        assert!(send(&mut d, CAMERA, 1, 3000, |_| to(1, 17, 53)).is_empty());
        let c = send(&mut d, CAMERA, 1, 3000, |_| to(7, 6, 443));
        let a = started(&c);
        assert_eq!(
            (a.len(), a[0].kind, a[0].connections),
            (1, Kind::Flood, 1000)
        );
        assert_eq!(a[0].aim.address, Some(to(7, 6, 443).destination));
    }

    #[test]
    fn devices_doing_the_same_are_counted() {
        let mut d = Detector::new(LIMITS, 0);
        for (n, dev) in ["a", "b", "c"].iter().enumerate() {
            let c = send(&mut d, dev, 1, 100, |i| to(i, 6, 23));
            assert_eq!(started(&c)[0].devices, n as u32 + 1);
        }
        let c = send(&mut d, "d", 1, 100, |i| to(i, 6, 2323));
        assert_eq!(started(&c)[0].devices, 1);
    }

    #[test]
    fn an_anomaly_ends_after_two_quiet_windows_and_keeps_its_worst() {
        let mut d = Detector::new(LIMITS, 0);
        send(&mut d, CAMERA, 1, 400, |i| to(i, 6, 23));
        assert_eq!(d.tick(59), None);
        assert_eq!(d.tick(60), Some(vec![]));
        assert_eq!(d.tick(120), Some(vec![]));
        assert!(d.summaries()[0].anomalous);
        let ended = d.tick(180).unwrap();
        assert!(matches!(&ended[..], [Change::Ended(a)] if a.destinations == 400));
        assert!(!d.summaries()[0].anomalous);
    }

    #[test]
    fn an_anomaly_is_under_way_only_while_connections_come() {
        let mut d = Detector::new(LIMITS, 0);
        send(&mut d, CAMERA, 1, 150, |i| to(i, 6, 23));
        assert_eq!(d.under_way(6), [(CAMERA.to_string(), Kind::Scan)]);
        assert!(d.under_way(7).is_empty());
        assert!(d.summaries()[0].anomalous);
        send(&mut d, CAMERA, 30, 1, |_| to(500, 6, 23));
        assert_eq!(d.under_way(30).len(), 1);
    }

    #[test]
    fn a_scan_that_goes_on_does_not_become_the_devices_normal() {
        let mut d = Detector::new(LIMITS, 0);
        for w in 0..5 {
            let c = send(&mut d, CAMERA, w * 60, 400, |i| to(i, 6, 23));
            assert_eq!(c.len(), usize::from(w == 0));
            d.tick((w + 1) * 60);
        }
        assert_eq!(d.summaries()[0].peak, 0);
    }

    #[test]
    fn memory_is_bounded() {
        let mut d = Detector::new(LIMITS, 0);
        send(&mut d, CAMERA, 1, 50_000, |i| to(i, 6, i as u16));
        let w = &d.devices[CAMERA].window;
        assert_eq!(w.destinations.len(), MAX_COUNTED);
        assert!(w.ports.len() <= MAX_COUNTED && w.targets.len() <= MAX_COUNTED);
        for i in 0..500 {
            d.flow(&format!("dev{i}"), &to(1, 6, 443), 2 + i);
        }
        assert_eq!(d.devices.len(), MAX_DEVICES);
        // The one with an anomaly is kept.
        assert!(d.devices.contains_key(CAMERA));
    }
}
