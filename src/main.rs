//! Spots a device in the home that starts to behave as an infected one
//! does, and tells the ISP.
//!
//! The app is shown each new connection the gateway forwards (`source`),
//! counts them per device (`detect`), and raises `Anomaly!` on its own
//! object, `Device.X_CPECONTAINERS-IO_IoTGuard.`, when a device scans,
//! floods, or contacts far more addresses than it is known to. A
//! Controller subscribed to the event decides what to do about it. Only
//! when the ISP's policy says so does the app block the device itself
//! (`block`), through the gateway's own access control.

mod block;
mod detect;
mod gateway;
mod schema;
mod source;

use block::Request;
use detect::{Anomaly, Change, Detector, Kind};
use gateway::Host;
use schema::{ANOMALIES, DEVICES, ROOT};
use source::{Seen, Status};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc::{channel, sync_channel, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use usp::client::Client;
use usp::tree::Tree;

/// The Broker takes one connection for an endpoint ID at a time, so each
/// of the app's has its own.
const HOSTS_ENDPOINT: &str = "os::iot-guard-hosts";
const FLOWS_ENDPOINT: &str = "os::iot-guard-flows";
const GATEWAY_TIMEOUT: Duration = Duration::from_secs(30);
const HOSTS_REFRESH: Duration = Duration::from_secs(30);
/// Connections waiting to be counted. A source waits when it is full.
const QUEUE: usize = 1024;
/// Anomalies kept in the data model.
const HISTORY: usize = 20;

/// Sends an event from an object: its path, the event's name, arguments.
pub type Emit = Arc<dyn Fn(&str, &str, &[(&str, String)]) + Send + Sync>;

type Hosts = Arc<Mutex<HashMap<IpAddr, Host>>>;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// `2026-12-27T15:04:05Z` for seconds since 1970 (Howard Hinnant's
/// civil_from_days).
pub fn date_time(secs: u64) -> String {
    let (days, s) = ((secs / 86400) as i64, secs % 86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

pub fn wall_clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn protocol_name(protocol: u8) -> String {
    match protocol {
        1 | 58 => "ICMP".to_string(),
        6 => "TCP".to_string(),
        17 => "UDP".to_string(),
        n => n.to_string(),
    }
}

/// Keeps the home's devices in step with the gateway's host table, and
/// with its ARP table for what that does not have.
fn follow_hosts(hosts: Hosts, socket: Option<String>) {
    let mut said = String::new();
    loop {
        let mut found = gateway::neighbours();
        let table = connect(socket.as_deref(), HOSTS_ENDPOINT)
            .and_then(|mut g| gateway::hosts(&mut g))
            .map_err(|e| e.to_string());
        let answered = match table {
            Ok(h) => {
                said.clear();
                let any = !h.is_empty();
                found.extend(h);
                any
            }
            Err(e) => {
                if e != said {
                    eprintln!("iot-guard: Device.Hosts: {e}");
                    said = e;
                }
                false
            }
        };
        // A gateway that does not answer, or answers with nothing while
        // its data model starts, has not lost its devices.
        let mut known = hosts.lock().unwrap();
        if answered {
            *known = found;
        } else {
            known.extend(found);
        }
        drop(known);
        std::thread::sleep(HOSTS_REFRESH);
    }
}

pub fn connect(socket: Option<&str>, endpoint: &str) -> Result<Client, usp::client::Error> {
    Client::connect(socket, endpoint, GATEWAY_TIMEOUT)
}

/// Starts whichever way to the connection table the gateway offers, and
/// returns its name.
///
/// Neither may be there yet: at boot the app can be up before the parts
/// of the gateway that answer. So it looks again until one is, rather
/// than settle for the wrong one until the next restart.
fn start_source(
    named: Option<&str>,
    socket: Option<String>,
    to: SyncSender<Seen>,
    status: Status,
) -> &'static str {
    loop {
        let query = match named {
            Some("table") => None,
            _ => connect(socket.as_deref(), FLOWS_ENDPOINT)
                .ok()
                .and_then(|mut g| gateway::flow_query(&mut g)),
        };
        if let Some(command) = query {
            std::thread::spawn(move || {
                source::follow_query(
                    command,
                    || connect(socket.as_deref(), FLOWS_ENDPOINT),
                    to,
                    status,
                )
            });
            return "RetrieveFlows";
        }
        if named == Some("table") || (named.is_none() && source::table_in_use()) {
            std::thread::spawn(move || source::follow_table(to, status));
            return "ConnectionTable";
        }
        let none = "Error: the gateway has no RetrieveFlows, and the app is not on its network";
        if *status.lock().unwrap() != none {
            eprintln!("iot-guard: {none}");
            *status.lock().unwrap() = none.to_string();
        }
        std::thread::sleep(Duration::from_secs(10));
    }
}

/// The arguments of an event about an anomaly.
fn describe(a: &Anomaly, host: &Host, address: &str, start: &str) -> Vec<(&'static str, String)> {
    let text = |v: Option<String>| v.unwrap_or_default();
    let examples: Vec<String> = a.examples.iter().map(|e| e.to_string()).collect();
    vec![
        ("Type", a.kind.name().to_string()),
        ("MACAddress", host.mac.clone()),
        ("IPAddress", address.to_string()),
        ("HostName", host.name.clone()),
        ("Protocol", text(a.aim.protocol.map(protocol_name))),
        ("Port", text(a.aim.port.map(|p| p.to_string()))),
        ("Address", text(a.aim.address.map(|p| p.to_string()))),
        ("Destinations", a.destinations.to_string()),
        ("Connections", a.connections.to_string()),
        ("Examples", examples.join(",")),
        ("Devices", a.devices.to_string()),
        ("StartTime", start.to_string()),
    ]
}

struct App {
    tree: Arc<Mutex<Tree>>,
    detector: Detector,
    hosts: Hosts,
    /// The address each device was last seen with, and its name.
    names: HashMap<String, (String, Host)>,
    /// The Anomaly row and start of each anomaly under way.
    open: HashMap<(String, Kind), (String, String)>,
    began: Instant,
    connections: u64,
    anomalies: u64,
}

impl App {
    fn new(tree: Arc<Mutex<Tree>>, hosts: Hosts) -> App {
        let limits = schema::limits(&tree.lock().unwrap());
        App {
            tree,
            detector: Detector::new(limits, 0),
            hosts,
            names: HashMap::new(),
            open: HashMap::new(),
            began: Instant::now(),
            connections: 0,
            anomalies: 0,
        }
    }

    /// Counts a connection, if a device in the home opened it. One from
    /// the internet, or from the gateway itself, has no entry in the host
    /// table and is left out.
    fn seen(&mut self, s: Seen, now: u64) -> Option<Vec<(&'static str, String)>> {
        let d = s.flow.destination;
        let to_many = match d {
            IpAddr::V4(a) => a.is_multicast() || a.is_broadcast(),
            IpAddr::V6(a) => a.is_multicast(),
        };
        if to_many || d.is_loopback() {
            return None;
        }
        let host = self.hosts.lock().unwrap().get(&s.address).cloned()?;
        self.connections += 1;
        let change = self.detector.flow(&host.mac, &s.flow, now);
        self.names
            .insert(host.mac.clone(), (s.address.to_string(), host));
        change.map(|c| self.record(c).1)
    }

    /// Writes a change to the data model. Returns the event for it.
    fn record(&mut self, change: Change) -> (&'static str, Vec<(&'static str, String)>) {
        let (event, a) = match change {
            Change::Started(a) => ("Anomaly!", a),
            Change::Ended(a) => ("AnomalyEnded!", a),
        };
        let (address, host) = self.names.get(&a.device).cloned().unwrap_or_else(|| {
            let mac = a.device.clone();
            let name = String::new();
            (String::new(), Host { mac, name })
        });
        let key = (a.device.clone(), a.kind);
        let mut t = self.tree.lock().unwrap();
        let args;
        if event == "Anomaly!" {
            self.anomalies += 1;
            let start = date_time(wall_clock());
            args = describe(&a, &host, &address, &start);
            let values: Vec<(&str, &str)> = args.iter().map(|(k, v)| (*k, v.as_str())).collect();
            for old in t.rows(ANOMALIES).iter().rev().skip(HISTORY - 1) {
                t.delete(old);
            }
            if let Some(row) = t.add(ANOMALIES, &values) {
                self.open.insert(key, (row, start));
            }
        } else {
            let (row, start) = self.open.remove(&key).unwrap_or_default();
            args = describe(&a, &host, &address, &start);
            t.set(&row, "Destinations", a.destinations.to_string());
            t.set(&row, "Connections", a.connections.to_string());
            t.set(&row, "Active", "false");
        }
        eprintln!(
            "iot-guard: {event} {} by {}: {} addresses, {} connections",
            a.kind.name(),
            a.device,
            a.destinations,
            a.connections
        );
        (event, args)
    }

    /// The devices with an anomaly going on, for the ISP's policy to
    /// judge. All of them each time, so that a policy turned on in the
    /// middle of an attack applies to it.
    fn requests(&self, now: u64) -> Vec<Request> {
        let under_way = self.detector.under_way(now).into_iter();
        under_way
            .filter_map(|(mac, kind)| {
                let (address, host) = self.names.get(&mac)?.clone();
                let kind = kind.name();
                Some(Request {
                    mac,
                    address,
                    name: host.name,
                    kind,
                })
            })
            .collect()
    }

    /// Brings the Device rows up to date.
    fn publish(&mut self) {
        let summaries = self.detector.summaries();
        self.names
            .retain(|mac, _| summaries.iter().any(|s| s.device == *mac));
        let mut t = self.tree.lock().unwrap();
        let mut rows: HashMap<String, String> = t
            .rows(DEVICES)
            .into_iter()
            .map(|r| (t.value(&r, "MACAddress").to_string(), r))
            .collect();
        for s in summaries {
            let row = rows
                .remove(&s.device)
                .or_else(|| t.add(DEVICES, &[("MACAddress", &s.device)]));
            let (Some(row), Some((address, host))) = (row, self.names.get(&s.device)) else {
                continue;
            };
            t.set(&row, "IPAddress", address.clone());
            t.set(&row, "HostName", host.name.clone());
            t.set(&row, "Destinations", s.destinations.to_string());
            t.set(&row, "Connections", s.connections.to_string());
            t.set(&row, "PeakDestinations", s.peak.to_string());
            t.set(&row, "Anomalous", s.anomalous.to_string());
        }
        for forgotten in rows.values() {
            t.delete(forgotten);
        }
    }

    fn run(mut self, from: Receiver<Seen>, status: Status, block: Sender<Request>, emit: Emit) {
        let mut beat = Instant::now();
        loop {
            let next = from.recv_timeout(Duration::from_secs(1));
            let now = self.began.elapsed().as_secs();
            if let Ok(seen) = next {
                let on = self.tree.lock().unwrap().value(ROOT, "Enable") != "false";
                if on {
                    if let Some(args) = self.seen(seen, now) {
                        self.publish();
                        emit(ROOT, "Anomaly!", &args);
                    }
                }
            } else if next == Err(RecvTimeoutError::Disconnected) {
                // Not every source is started yet, or its thread is gone.
                std::thread::sleep(Duration::from_secs(1));
            }
            if beat.elapsed() < Duration::from_secs(1) {
                continue;
            }
            beat = Instant::now();
            for request in self.requests(now) {
                let _ = block.send(request);
            }
            {
                let mut t = self.tree.lock().unwrap();
                self.detector.set_limits(schema::limits(&t));
                // A connection counts only when it is known whose it is.
                let mut now = status.lock().unwrap().clone();
                if now == "Enabled" && self.hosts.lock().unwrap().is_empty() {
                    now = "Error: the gateway lists no devices in the home".to_string();
                }
                t.set(ROOT, "SourceStatus", now);
                t.set(ROOT, "Connections", self.connections.to_string());
                t.set(ROOT, "Anomalies", self.anomalies.to_string());
            }
            if let Some(ended) = self.detector.tick(now) {
                for change in ended {
                    let (event, args) = self.record(change);
                    emit(ROOT, event, &args);
                }
                self.publish();
            }
        }
    }
}

fn main() {
    let named = env("IOT_GUARD_SOURCE").filter(|s| s != "auto");
    if !matches!(named.as_deref(), None | Some("table" | "query")) {
        eprintln!("iot-guard: IOT_GUARD_SOURCE is auto, table or query");
        std::process::exit(2);
    }
    // What the Controller set, kept across restarts. On a platform that
    // replaces the container on an update, the installer points this at
    // storage that outlives it.
    let state = env("IOT_GUARD_STATE").unwrap_or_else(|| "/var/lib/iot-guard/settings".into());
    if let Some(dir) = std::path::Path::new(&state).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tree = Arc::new(Mutex::new(
        Tree::new(schema::SCHEMA)
            .rules(schema::rules)
            .persist(&state),
    ));
    let service = usp::service::start_tree(
        "os::iot-guard",
        ROOT,
        "urn:cpecontainers-io:iot-guard-1-0-0",
        tree.clone(),
        env("IOT_GUARD_SERVICE_SOCKET"),
    );
    let socket = env("IOT_GUARD_CLIENT_SOCKET");
    let block_socket = socket.clone();
    let hosts = Hosts::default();
    let (h, s) = (hosts.clone(), socket.clone());
    std::thread::spawn(move || follow_hosts(h, s));

    let status = Status::new(Mutex::new("Starting".to_string()));
    let (to, from) = sync_channel(QUEUE);
    let (t, st) = (tree.clone(), status.clone());
    std::thread::spawn(move || {
        let source = start_source(named.as_deref(), socket, to, st);
        eprintln!("iot-guard: watching through {source}");
        t.lock().unwrap().set(ROOT, "Source", source);
    });
    let emit: Emit = Arc::new(move |object, event, args| service.event_at(object, event, args));
    let (block, requests) = channel();
    let held = block::Held::default();
    let (h, s) = (held.clone(), block_socket.clone());
    std::thread::spawn(move || block::release_on_stop(h, s));
    let (t, e) = (tree.clone(), emit.clone());
    std::thread::spawn(move || block::run(requests, t, held, block_socket, e));
    App::new(tree, hosts).run(from, status, block, emit);
}

#[cfg(test)]
mod tests {
    use super::*;
    use detect::Flow;

    fn app() -> App {
        let tree = Arc::new(Mutex::new(Tree::new(schema::SCHEMA).rules(schema::rules)));
        let hosts = Hosts::default();
        hosts.lock().unwrap().insert(
            "192.168.1.20".parse().unwrap(),
            Host {
                mac: "02:00:00:00:00:10".to_string(),
                name: "doorbell".to_string(),
            },
        );
        App::new(tree, hosts)
    }

    fn seen(from: &str, n: u32) -> Seen {
        Seen {
            address: from.parse().unwrap(),
            flow: Flow {
                protocol: 6,
                destination: std::net::Ipv4Addr::from(0xc612_0000 + n).into(),
                port: 23,
            },
        }
    }

    fn arg<'a>(args: &'a [(&'static str, String)], name: &str) -> &'a str {
        &args.iter().find(|(k, _)| *k == name).unwrap().1
    }

    #[test]
    fn a_scan_is_an_event_a_row_and_a_marked_device() {
        let mut a = app();
        let events: Vec<_> = (0..150)
            .filter_map(|n| a.seen(seen("192.168.1.20", n), 1))
            .collect();
        assert_eq!(events.len(), 1);
        let e = &events[0];
        assert_eq!(arg(e, "Type"), "Scan");
        assert_eq!(arg(e, "HostName"), "doorbell");
        assert_eq!(arg(e, "IPAddress"), "192.168.1.20");
        assert_eq!((arg(e, "Protocol"), arg(e, "Port")), ("TCP", "23"));
        assert_eq!(arg(e, "Address"), "");
        let asked = a.requests(1);
        assert_eq!((asked.len(), asked[0].kind), (1, "Scan"));
        assert_eq!(asked[0].name, "doorbell");
        a.detector.tick(60);
        a.publish();
        let t = a.tree.lock().unwrap();
        assert_eq!((a.anomalies, a.connections), (1, 150));
        assert_eq!(t.value(&t.rows(DEVICES)[0], "Anomalous"), "true");
        assert_eq!(t.value(&t.rows(DEVICES)[0], "Destinations"), "150");
        assert_eq!(t.value(&t.rows(ANOMALIES)[0], "Active"), "true");
    }

    #[test]
    fn the_end_closes_the_row_that_the_start_made() {
        let mut a = app();
        for n in 0..150 {
            a.seen(seen("192.168.1.20", n), 1);
        }
        for now in [60, 120] {
            assert_eq!(a.detector.tick(now), Some(vec![]));
        }
        for change in a.detector.tick(180).unwrap() {
            let (event, args) = a.record(change);
            assert_eq!(event, "AnomalyEnded!");
            assert_eq!(arg(&args, "Destinations"), "150");
            assert!(!arg(&args, "StartTime").is_empty());
        }
        let t = a.tree.lock().unwrap();
        assert_eq!(t.value(&t.rows(ANOMALIES)[0], "Active"), "false");
    }

    #[test]
    fn only_devices_in_the_home_are_counted() {
        let mut a = app();
        for n in 0..500 {
            // From the internet, and from the gateway itself.
            assert!(a.seen(seen("203.0.113.5", n), 1).is_none());
            assert!(a.seen(seen("192.168.1.1", n), 1).is_none());
        }
        assert_eq!(a.connections, 0);
    }

    #[test]
    fn the_history_is_kept_short() {
        let mut a = app();
        for d in 0..30u8 {
            let address = IpAddr::from([192, 168, 1, 100 + d]);
            let host = Host {
                mac: format!("02:00:00:00:01:{d:02x}"),
                name: String::new(),
            };
            a.hosts.lock().unwrap().insert(address, host);
            for n in 0..100 {
                a.seen(seen(&address.to_string(), n), 1);
            }
        }
        let t = a.tree.lock().unwrap();
        let rows = t.rows(ANOMALIES);
        assert_eq!(rows.len(), HISTORY);
        let last = t.value(rows.last().unwrap(), "MACAddress");
        assert_eq!(last, "02:00:00:00:01:1d");
    }

    #[test]
    fn times_are_written_as_tr_181_has_them() {
        assert_eq!(date_time(0), "1970-01-01T00:00:00Z");
        assert_eq!(date_time(1_798_383_845), "2026-12-27T15:04:05Z");
        assert_eq!(date_time(1_709_164_800), "2024-02-29T00:00:00Z");
    }
}
