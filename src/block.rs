//! Blocking a device, when the ISP's policy says the app may.
//!
//! The gateway does the blocking, in a table it already has: TR-181's
//! `Device.Hosts.AccessControl.`, or on RDK-B its parental control. The
//! app adds a row for the device's MAC address and takes it out again. It
//! never touches a row it did not make.

use crate::schema::{self, BLOCKS, ROOT};
use crate::{connect, date_time, wall_clock, Emit};
use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use usp::client::Client;
use usp::tree::Tree;

const ENDPOINT: &str = "os::iot-guard-block";
const STOP_ENDPOINT: &str = "os::iot-guard-stop";
const ACCESS_CONTROL: &str = "Device.Hosts.AccessControl.";
const PARENTAL_CONTROL: &str = "Device.X_Comcast_com_ParentalControl.ManagedDevices.";
/// What the alias or description of every row the app makes starts with.
const OWN: &str = "cpec-ig-";
/// How long before a gateway that refused, or did not answer, is asked
/// again.
const RETRY: Duration = Duration::from_secs(30);

type Params<'a> = &'a [(&'a str, &'a str)];

/// The gateway's data model, as much of it as blocking uses. The USP
/// client is one; the tests have another.
pub trait Gateway {
    /// Parameters found. A path the gateway does not have finds nothing.
    fn get(&mut self, paths: &[&str]) -> Result<Vec<(String, String)>, String>;
    /// Adds a row and returns its path.
    fn add(&mut self, table: &str, params: Params) -> Result<String, String>;
    fn set(&mut self, object: &str, params: Params) -> Result<(), String>;
    fn delete(&mut self, rows: &[&str]) -> Result<(), String>;
}

impl Gateway for Client {
    fn get(&mut self, paths: &[&str]) -> Result<Vec<(String, String)>, String> {
        let found = Client::get(self, paths).map_err(|e| e.to_string())?;
        Ok(found.into_iter().flat_map(|f| f.params).collect())
    }
    fn add(&mut self, table: &str, params: Params) -> Result<String, String> {
        Client::add(self, table, params).map_err(|e| e.to_string())
    }
    fn set(&mut self, object: &str, params: Params) -> Result<(), String> {
        Client::set(self, object, params).map_err(|e| e.to_string())
    }
    fn delete(&mut self, rows: &[&str]) -> Result<(), String> {
        let deleted = Client::delete(self, rows);
        deleted.map(|_| ()).map_err(|e| e.to_string())
    }
}

/// One parameter's value, if the gateway has it.
fn one(g: &mut impl Gateway, path: &str) -> Result<Option<String>, String> {
    Ok(g.get(&[path])?.into_iter().next().map(|(_, value)| value))
}

/// Makes the app's rows on the gateway be the ones for `macs`, and returns
/// them.
pub fn reconcile(g: &mut impl Gateway, macs: &[&str]) -> Result<Vec<String>, String> {
    let standard = one(g, "Device.Hosts.AccessControlNumberOfEntries")?.is_some();
    let parental = match standard {
        true => None,
        false => one(g, &format!("{PARENTAL_CONTROL}Enable"))?,
    };
    let (table, name) = match (standard, &parental) {
        (true, _) => (ACCESS_CONTROL.to_string(), "Alias"),
        (false, Some(_)) => (format!("{PARENTAL_CONTROL}Device."), "Description"),
        (false, None) if macs.is_empty() => return Ok(Vec::new()),
        (false, None) => return Err("the gateway has no table to block a device in".to_string()),
    };
    let own = |mac: &str| format!("{OWN}{}", mac.replace(':', "").to_ascii_lowercase());
    let wanted: Vec<(&str, String)> = macs.iter().map(|m| (*m, own(m))).collect();
    let present: Vec<(String, String)> = g
        .get(&[&format!("{table}*.{name}")])?
        .into_iter()
        .filter(|(_, v)| v.starts_with(OWN))
        .filter_map(|(p, v)| Some((p.strip_suffix(name)?.to_string(), v)))
        .collect();
    let stale: Vec<&str> = present
        .iter()
        .filter(|(_, v)| !wanted.iter().any(|(_, w)| w == v))
        .map(|(row, _)| row.as_str())
        .collect();
    if !stale.is_empty() {
        g.delete(&stale)?;
    }
    let mut rows: Vec<String> = present
        .iter()
        .map(|(row, _)| row.clone())
        .filter(|row| !stale.contains(&row.as_str()))
        .collect();
    let missing = wanted
        .iter()
        .filter(|(_, w)| !present.iter().any(|(_, v)| v == w));
    for (mac, own) in missing {
        if standard {
            rows.push(g.add(
                &table,
                &[
                    ("Alias", own),
                    ("PhysAddress", mac),
                    ("AccessPolicy", "Deny"),
                    ("Enable", "true"),
                ],
            )?);
            continue;
        }
        // Its rows count only while the table is on. AllowAll keeps every
        // other device online. A table the ISP already uses is left as
        // the ISP set it.
        let on = ["true", "1"].map(Some);
        if !on.contains(&parental.as_deref().map(str::to_ascii_lowercase).as_deref()) {
            g.set(
                PARENTAL_CONTROL,
                &[("Enable", "true"), ("AllowAll", "true")],
            )?;
        }
        rows.push(g.add(
            &table,
            &[
                ("Description", own),
                ("Type", "Block"),
                ("MACAddress", mac),
                ("AlwaysBlock", "true"),
            ],
        )?);
    }
    Ok(rows)
}

/// A device to block, and why.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub mac: String,
    pub address: String,
    pub name: String,
    pub kind: &'static str,
}

/// What the ISP allows.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Policy {
    pub on: bool,
    pub kinds: Vec<String>,
    /// How long a block lasts. Zero is until the ISP ends it.
    pub seconds: u64,
    pub never: Vec<String>,
}

impl Policy {
    fn allows(&self, r: &Request) -> bool {
        self.on && self.kinds.iter().any(|k| k == r.kind) && !self.never.contains(&r.mac)
    }

    /// Why a block that is in force should end now.
    fn ends(&self, b: &Block, now: Instant) -> Option<&'static str> {
        if !self.on {
            Some("Policy")
        } else if self.never.contains(&b.request.mac) {
            Some("NeverBlock")
        } else if b.until.is_some_and(|t| now >= t) {
            Some("Expired")
        } else {
            None
        }
    }
}

struct Block {
    request: Request,
    until: Option<Instant>,
    /// On the gateway, or still to be put there.
    done: bool,
    /// The refusal the ISP was last told of.
    error: String,
    row: String,
}

type Event = (&'static str, Vec<(&'static str, String)>);

/// The devices blocked now.
#[derive(Default)]
struct Blocks {
    by_mac: BTreeMap<String, Block>,
    /// The gateway may not match: something changed, or a write failed.
    dirty: bool,
    /// The app's rows on the gateway.
    rows: Vec<String>,
}

impl Blocks {
    fn request(&mut self, r: Request, policy: &Policy, tree: &Mutex<Tree>, now: Instant) {
        if !policy.allows(&r) || self.by_mac.contains_key(&r.mac) {
            return;
        }
        let lasts = (policy.seconds > 0).then_some(policy.seconds);
        let start = wall_clock();
        let end = lasts.map(|s| date_time(start + s)).unwrap_or_default();
        let row = tree.lock().unwrap().add(
            BLOCKS,
            &[
                ("MACAddress", &r.mac),
                ("IPAddress", &r.address),
                ("HostName", &r.name),
                ("Type", r.kind),
                ("StartTime", &date_time(start)),
                ("EndTime", &end),
            ],
        );
        self.by_mac.insert(
            r.mac.clone(),
            Block {
                request: r,
                until: lasts.map(|s| now + Duration::from_secs(s)),
                done: false,
                error: String::new(),
                row: row.unwrap_or_default(),
            },
        );
        self.dirty = true;
    }

    /// Ends the blocks whose time, or permission, is up.
    fn expire(&mut self, policy: &Policy, tree: &Mutex<Tree>, now: Instant) -> Vec<Event> {
        let mut events = Vec::new();
        self.by_mac.retain(|_, b| {
            let Some(reason) = policy.ends(b, now) else {
                return true;
            };
            tree.lock().unwrap().delete(&b.row);
            events.push(("DeviceReleased!", describe(&b.request, reason)));
            false
        });
        self.dirty |= !events.is_empty();
        events
    }

    /// Brings the gateway in step. Says once that a device is blocked, or
    /// why it could not be, and keeps trying.
    fn apply(&mut self, g: Result<&mut impl Gateway, String>, tree: &Mutex<Tree>) -> Vec<Event> {
        let macs: Vec<&str> = self.by_mac.keys().map(String::as_str).collect();
        let outcome = g.and_then(|g| reconcile(g, &macs));
        self.dirty = outcome.is_err();
        let status = match &outcome {
            Ok(rows) => {
                self.rows = rows.clone();
                "Blocked".to_string()
            }
            Err(e) => format!("Error: {e}"),
        };
        let mut events = Vec::new();
        for b in self.by_mac.values_mut().filter(|b| !b.done) {
            b.done = outcome.is_ok();
            if b.error != status {
                b.error = status.clone();
                tree.lock().unwrap().set(&b.row, "Status", status.clone());
                events.push(("DeviceBlocked!", describe(&b.request, &status)));
            }
        }
        events
    }
}

fn describe(r: &Request, outcome: &str) -> Vec<(&'static str, String)> {
    vec![
        ("MACAddress", r.mac.clone()),
        ("IPAddress", r.address.clone()),
        ("HostName", r.name.clone()),
        ("Type", r.kind.to_string()),
        ("Outcome", outcome.to_string()),
    ]
}

/// A connection kept open while a device is blocked, and the rows to
/// delete over it when the app is stopped.
///
/// There may be little time then: RDK-B's Dobby kills an app half a second
/// after asking it to stop. With this, releasing every device is one
/// message, which the gateway carries out even if the app is killed as
/// soon as it is sent. A device left blocked by an app that is gone would
/// be blocked for good.
pub type Held = Arc<Mutex<Option<(Client, Vec<String>)>>>;

/// Waits for the app to be stopped, then releases every device.
pub fn release_on_stop(held: Held, socket: Option<String>) {
    usp::stop::watch();
    while !usp::stop::requested() {
        std::thread::sleep(Duration::from_millis(20));
    }
    if let Some((mut g, rows)) = held.lock().unwrap().take() {
        let rows: Vec<&str> = rows.iter().map(String::as_str).collect();
        if Gateway::delete(&mut g, &rows).is_err() {
            eprintln!("iot-guard: the held connection is gone, trying another");
        }
    }
    // Whatever that missed, such as a row made a moment ago.
    let released = connect(socket.as_deref(), ENDPOINT)
        .map_err(|e| e.to_string())
        .and_then(|mut g| reconcile(&mut g, &[]));
    if let Err(e) = released {
        eprintln!("iot-guard: releasing devices: {e}");
    }
    eprintln!("iot-guard: stopped");
    std::process::exit(0);
}

/// Blocks and releases devices for as long as the app runs, on a thread
/// of its own: a gateway can take seconds to rebuild its firewall, and
/// counting goes on meanwhile.
pub fn run(
    from: Receiver<Request>,
    tree: Arc<Mutex<Tree>>,
    held: Held,
    socket: Option<String>,
    emit: Emit,
) {
    let mut blocks = Blocks {
        // Rows left by a run that was killed are nobody's now.
        dirty: true,
        ..Blocks::default()
    };
    let mut tried: Option<Instant> = None;
    loop {
        let next = from.recv_timeout(Duration::from_millis(500));
        let now = Instant::now();
        let policy = schema::policy(&tree.lock().unwrap());
        let mut fresh = false;
        match next {
            Ok(r) => {
                let before = blocks.by_mac.len();
                blocks.request(r, &policy, &tree, now);
                fresh = blocks.by_mac.len() != before;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => std::thread::sleep(Duration::from_millis(500)),
        }
        let events = blocks.expire(&policy, &tree, now);
        fresh |= !events.is_empty();
        let due = tried.is_none_or(|t| now.duration_since(t) >= RETRY);
        let tell = |events: Vec<Event>| {
            for (event, args) in events {
                eprintln!("iot-guard: {event} {} {}", args[0].1, args[4].1);
                emit(ROOT, event, &args);
            }
        };
        tell(events);
        if blocks.dirty && (fresh || due) {
            tried = Some(now);
            let mut g = connect(socket.as_deref(), ENDPOINT).map_err(|e| e.to_string());
            tell(blocks.apply(g.as_mut().map_err(|e| e.clone()), &tree));
            let mut held = held.lock().unwrap();
            *held = None;
            if !blocks.rows.is_empty() {
                let g = connect(socket.as_deref(), STOP_ENDPOINT).ok();
                *held = g.map(|g| (g, blocks.rows.clone()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAMERA: &str = "02:00:00:00:00:10";
    const ALARM: &str = "02:00:00:00:00:20";

    #[derive(Default)]
    struct Fake {
        rows: Vec<(String, Vec<(String, String)>)>,
        rdkb: bool,
        none: bool,
        refuse: bool,
        sets: usize,
    }

    impl Gateway for Fake {
        fn get(&mut self, paths: &[&str]) -> Result<Vec<(String, String)>, String> {
            let path = paths[0];
            let found = |v: &str| Ok(vec![(path.to_string(), v.to_string())]);
            if self.none {
                return Ok(vec![]);
            }
            if path == "Device.Hosts.AccessControlNumberOfEntries" && !self.rdkb {
                return found("0");
            }
            if path.ends_with("ManagedDevices.Enable") && self.rdkb {
                return found("false");
            }
            let Some((table, name)) = path.split_once('*') else {
                return Ok(vec![]);
            };
            let name = &name[1..];
            Ok(self
                .rows
                .iter()
                .filter(|(r, _)| r.starts_with(table))
                .filter_map(|(r, p)| {
                    let v = &p.iter().find(|(k, _)| k == name)?.1;
                    Some((format!("{r}{name}"), v.clone()))
                })
                .collect())
        }
        fn add(&mut self, table: &str, params: Params) -> Result<String, String> {
            if self.refuse {
                return Err("refused".to_string());
            }
            let n = self.rows.len() + 1;
            let params = params.iter().map(|(k, v)| (k.to_string(), v.to_string()));
            let row = format!("{table}{n}.");
            self.rows.push((row.clone(), params.collect()));
            Ok(row)
        }
        fn set(&mut self, _: &str, _: Params) -> Result<(), String> {
            self.sets += 1;
            Ok(())
        }
        fn delete(&mut self, rows: &[&str]) -> Result<(), String> {
            self.rows.retain(|(r, _)| !rows.contains(&r.as_str()));
            Ok(())
        }
    }

    fn value<'a>(f: &'a Fake, row: usize, name: &str) -> &'a str {
        let params = &f.rows[row].1;
        &params.iter().find(|(k, _)| k == name).unwrap().1
    }

    #[test]
    fn a_device_is_one_deny_row_and_goes_again() {
        let mut f = Fake::default();
        let theirs = vec![("Alias".to_string(), "isp-rule".to_string())];
        f.rows.push((format!("{ACCESS_CONTROL}99."), theirs));
        // The row to release is known when it is made and when it was there.
        let made = reconcile(&mut f, &[CAMERA]).unwrap();
        assert_eq!(made, [f.rows[1].0.clone()]);
        assert_eq!(reconcile(&mut f, &[CAMERA]).unwrap(), made);
        assert_eq!(f.rows.len(), 2);
        assert_eq!(value(&f, 1, "PhysAddress"), CAMERA);
        assert_eq!(value(&f, 1, "AccessPolicy"), "Deny");
        assert!(reconcile(&mut f, &[]).unwrap().is_empty());
        assert_eq!(f.rows.len(), 1);
        assert_eq!(value(&f, 0, "Alias"), "isp-rule");
    }

    #[test]
    fn rdkb_has_its_own_table_which_has_to_be_on() {
        let mut f = Fake {
            rdkb: true,
            ..Fake::default()
        };
        reconcile(&mut f, &[CAMERA]).unwrap();
        assert_eq!((f.rows.len(), f.sets), (1, 1));
        assert_eq!(value(&f, 0, "MACAddress"), CAMERA);
        assert_eq!(value(&f, 0, "Type"), "Block");
    }

    #[test]
    fn a_gateway_that_cannot_block_says_so_only_when_asked() {
        let mut f = Fake {
            none: true,
            ..Fake::default()
        };
        assert!(reconcile(&mut f, &[]).is_ok());
        assert!(reconcile(&mut f, &[CAMERA]).is_err());
    }

    fn policy(on: bool, seconds: u64, never: &[&str]) -> Policy {
        Policy {
            on,
            kinds: vec!["Scan".to_string(), "Flood".to_string()],
            seconds,
            never: never.iter().map(|m| m.to_string()).collect(),
        }
    }

    fn request(mac: &str, kind: &'static str) -> Request {
        Request {
            mac: mac.to_string(),
            address: "192.168.1.20".to_string(),
            name: "camera".to_string(),
            kind,
        }
    }

    #[test]
    fn nothing_is_blocked_unless_the_policy_allows_it() {
        let tree = Mutex::new(Tree::new(schema::SCHEMA));
        let now = Instant::now();
        let mut b = Blocks::default();
        assert!(!schema::policy(&tree.lock().unwrap()).on);
        b.request(request(CAMERA, "Scan"), &policy(false, 60, &[]), &tree, now);
        b.request(
            request(CAMERA, "FanOut"),
            &policy(true, 60, &[]),
            &tree,
            now,
        );
        b.request(
            request(ALARM, "Scan"),
            &policy(true, 60, &[ALARM]),
            &tree,
            now,
        );
        assert!(b.by_mac.is_empty() && !b.dirty);
        b.request(
            request(CAMERA, "Scan"),
            &policy(true, 60, &[ALARM]),
            &tree,
            now,
        );
        assert_eq!(b.by_mac.len(), 1);
        assert_eq!(tree.lock().unwrap().rows(BLOCKS).len(), 1);
    }

    #[test]
    fn a_block_ends_with_its_time_or_its_permission() {
        let tree = Mutex::new(Tree::new(schema::SCHEMA));
        let now = Instant::now();
        let later = now + Duration::from_secs(61);
        for (p, at, reason) in [
            (policy(true, 60, &[]), later, "Expired"),
            (policy(true, 60, &[CAMERA]), now, "NeverBlock"),
            (policy(false, 60, &[]), now, "Policy"),
        ] {
            let mut b = Blocks::default();
            b.request(request(CAMERA, "Scan"), &policy(true, 60, &[]), &tree, now);
            assert!(b.expire(&policy(true, 60, &[]), &tree, now).is_empty());
            let ended = b.expire(&p, &tree, at);
            assert_eq!(ended[0].0, "DeviceReleased!");
            assert_eq!(ended[0].1[4].1, reason);
            assert!(b.dirty && tree.lock().unwrap().rows(BLOCKS).is_empty());
        }
        // Zero seconds has no end of its own.
        let mut b = Blocks::default();
        let forever = policy(true, 0, &[]);
        b.request(request(CAMERA, "Scan"), &forever, &tree, now);
        assert!(b
            .expire(&forever, &tree, now + Duration::from_secs(9_999_999))
            .is_empty());
    }

    #[test]
    fn a_refusal_is_told_once_and_the_block_when_it_works() {
        let tree = Mutex::new(Tree::new(schema::SCHEMA));
        let mut f = Fake {
            refuse: true,
            ..Fake::default()
        };
        let mut b = Blocks::default();
        b.request(
            request(CAMERA, "Scan"),
            &policy(true, 60, &[]),
            &tree,
            Instant::now(),
        );
        let told = b.apply(Ok(&mut f), &tree);
        assert_eq!(told[0].1[4].1, "Error: refused");
        assert!(b.apply(Ok(&mut f), &tree).is_empty() && b.dirty);
        f.refuse = false;
        let told = b.apply(Ok(&mut f), &tree);
        assert_eq!(
            (told[0].0, told[0].1[4].1.as_str()),
            ("DeviceBlocked!", "Blocked")
        );
        assert!(!b.dirty && b.apply(Ok(&mut f), &tree).is_empty());
    }
}
