//! Where new connections are seen: the gateway's connection table.
//!
//! Every connection the gateway forwards is listed there, including the
//! ones its hardware has taken over. The app gets at it in one of two
//! ways, whichever the gateway offers:
//!
//! - **By asking**, on prplOS: the gateway's own command
//!   `ConnectionTrackingQuery.RetrieveFlows()`, over USP. The app needs
//!   no privilege and no part of the gateway's network.
//! - **By reading** `/proc/net/nf_conntrack`, when the app shares the
//!   gateway's network.

use crate::detect::Flow;
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use usp::client::{Client, Error};

/// One connection: the address that opened it, and what it is to.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub address: IpAddr,
    pub flow: Flow,
}

pub type Status = Arc<Mutex<String>>;

fn say(status: &Status, now: &str) {
    let mut s = status.lock().unwrap();
    if *s != now {
        eprintln!("iot-guard: source: {now}");
        *s = now.to_string();
    }
}

const TABLE: &str = "/proc/net/nf_conntrack";
/// An unanswered connection stays in the table for 30 seconds or more, so
/// reading it this often misses few, and reading it costs CPU.
const POLL: Duration = Duration::from_secs(3);
/// The most connections remembered between two readings.
const MAX_TABLE: usize = 65536;

/// The connection on a line of the table, as its opener sent it: the
/// first `src`, `dst` and ports, the reply's come after.
pub fn table_line(line: &str) -> Option<(Seen, u16)> {
    let mut words = line.split_ascii_whitespace();
    let protocol: u8 = words.nth(3)?.parse().ok()?;
    let (mut src, mut dst, mut sport, mut dport) = (None, None, None, None);
    for word in words {
        let Some((name, value)) = word.split_once('=') else {
            continue;
        };
        match name {
            "src" if src.is_none() => src = value.parse::<IpAddr>().ok(),
            "dst" if dst.is_none() => dst = value.parse::<IpAddr>().ok(),
            "sport" if sport.is_none() => sport = value.parse::<u16>().ok(),
            "dport" if dport.is_none() => dport = value.parse::<u16>().ok(),
            // The second src starts the reply.
            "src" => break,
            _ => {}
        }
    }
    let seen = Seen {
        address: src?,
        flow: Flow {
            protocol,
            destination: dst?,
            port: dport.unwrap_or(0),
        },
    };
    Some((seen, sport.unwrap_or(0)))
}

/// The connections seen at the last reading, by which the next one tells
/// what is new.
#[derive(Default)]
struct Known {
    ids: HashSet<u64>,
    /// Whether there has been a reading. What was open before the app
    /// started is not new.
    read: bool,
}

/// One reading under way.
struct Reading<'a> {
    before: &'a mut Known,
    now: HashSet<u64>,
    to: &'a mut dyn FnMut(Seen),
}

impl<'a> Reading<'a> {
    fn new(before: &'a mut Known, to: &'a mut dyn FnMut(Seen)) -> Reading<'a> {
        let now = HashSet::with_capacity(before.ids.len());
        Reading { before, now, to }
    }

    fn connection(&mut self, seen: Seen, sport: u16) {
        let mut h = DefaultHasher::new();
        let f = &seen.flow;
        (seen.address, sport, f.protocol, f.destination, f.port).hash(&mut h);
        let id = h.finish();
        let new = self.now.len() < MAX_TABLE && self.now.insert(id);
        if new && self.before.read && !self.before.ids.contains(&id) {
            (self.to)(seen);
        }
    }

    /// Ends the reading. One that did not get the whole table keeps what
    /// was known, or a connection left out of it would be new again.
    fn done(mut self, whole: bool) {
        if !whole && self.before.ids.len() < MAX_TABLE {
            self.now.extend(&self.before.ids);
        }
        self.before.ids = self.now;
        self.before.read = true;
    }
}

/// Whether the table is there to read and is the gateway's: one in a
/// container with a network of its own is empty.
pub fn table_in_use() -> bool {
    std::fs::File::open(TABLE).is_ok_and(|f| BufReader::new(f).lines().next().is_some())
}

/// Follows the connection table by reading it, for as long as the app
/// runs.
pub fn follow_table(to: SyncSender<Seen>, status: Status) {
    let mut known = Known::default();
    let mut empty = 0;
    let mut send = |s| {
        let _ = to.send(s);
    };
    loop {
        match std::fs::File::open(TABLE) {
            Ok(f) => {
                let mut reading = Reading::new(&mut known, &mut send);
                let mut lines = 0;
                // A line at a time: the whole table can be megabytes.
                for line in BufReader::new(f).lines().map_while(Result::ok) {
                    lines += 1;
                    if let Some((seen, sport)) = table_line(&line) {
                        reading.connection(seen, sport);
                    }
                }
                reading.done(true);
                // A gateway always has connections of its own. A container
                // with a network of its own reads its own table, which is
                // empty, and would watch nothing without saying so.
                empty = if lines == 0 { empty + 1 } else { 0 };
                if empty >= 5 {
                    say(
                        &status,
                        "Error: the connection table is empty, the app needs the gateway's network",
                    );
                } else if lines > 0 {
                    say(&status, "Enabled");
                }
            }
            Err(e) => say(&status, &format!("Error: {TABLE}: {e}")),
        }
        std::thread::sleep(POLL);
    }
}

/// The most connections asked for at once. On prplOS 5.2.1 an answer of
/// 207 KB arrives and a longer one comes back empty. A connection is
/// about 160 bytes of it, and one between IPv6 addresses up to 230.
const MAX_ANSWER: usize = 900;
/// A full answer can be a few short of the number asked for: prplOS gives
/// 199 for 200.
const SHORT: usize = 5;
/// The number asked for first. prplOS fills its answer up to the number
/// asked for with empty entries, so asking for many costs the same in a
/// home with ten connections as in one with a thousand.
const FIRST_ANSWER: usize = 200;

/// The connections in the answer to RetrieveFlows, a JSON object with a
/// list of flat objects in it. The command gives no way to page.
pub fn answer(json: &str) -> Vec<(Seen, u16)> {
    let Some((_, list)) = json.split_once('[') else {
        return Vec::new();
    };
    list.split('}').filter_map(answer_one).collect()
}

fn answer_one(object: &str) -> Option<(Seen, u16)> {
    let object = object.split_once('{')?.1;
    // No value holds a comma or a quote. An IPv6 address holds colons.
    let value = |name: &str| {
        object.split(',').find_map(|pair| {
            let (k, v) = pair.split_once(':')?;
            (k.trim().trim_matches('"') == name).then(|| v.trim().trim_matches('"'))
        })
    };
    let port = |name| value(name).and_then(|p| p.parse().ok()).unwrap_or(0);
    let seen = Seen {
        address: value("SourceIP")?.parse().ok()?,
        flow: Flow {
            protocol: value("Protocol")?.parse().ok()?,
            destination: value("DestIP")?.parse().ok()?,
            port: port("DestPort"),
        },
    };
    Some((seen, port("SourcePort")))
}

/// Runs RetrieveFlows, for one protocol or for all, for at most so many
/// connections.
type Ask<'a> = dyn FnMut(Option<&str>, usize) -> Result<Vec<(Seen, u16)>, String> + 'a;

/// Reads the table by asking for it: for a few connections first, for
/// many when there are more, and when they do not fit one answer for each
/// protocol by itself. Says whether that was the whole table. When it was
/// not, the gateway chose which connections to show.
///
/// The command can also be asked for one source address, but on prplOS
/// 5.2.1 that finds nothing for a device in the home.
fn ask_all(ask: &mut Ask, reading: &mut Reading) -> Result<bool, String> {
    let mut count = |found: Vec<(Seen, u16)>| {
        for (seen, sport) in found {
            reading.connection(seen, sport);
        }
    };
    for most in [FIRST_ANSWER, MAX_ANSWER] {
        let found = ask(None, most)?;
        if found.len() + SHORT < most {
            count(found);
            return Ok(true);
        }
    }
    let mut whole = true;
    for protocol in ["tcp", "udp"] {
        let found = ask(Some(protocol), MAX_ANSWER)?;
        whole &= found.len() + SHORT < MAX_ANSWER;
        count(found);
    }
    Ok(whole)
}

/// Follows the connection table by asking the gateway for it with
/// `command`, for as long as the app runs.
pub fn follow_query(
    command: String,
    connect: impl Fn() -> Result<Client, Error>,
    to: SyncSender<Seen>,
    status: Status,
) {
    let mut known = Known::default();
    let mut send = |s| {
        let _ = to.send(s);
    };
    let mut client = None;
    loop {
        let outcome = (|| {
            if client.is_none() {
                client = Some(connect().map_err(|e| e.to_string())?);
            }
            let g = client.as_mut().ok_or("not connected")?;
            let mut ask = |protocol: Option<&str>, most: usize| {
                let max = most.to_string();
                let mut args = vec![("MaxRtrvEntries", max.as_str())];
                args.extend(protocol.map(|p| ("Protocol", p)));
                let out = g.operate(&command, &args).map_err(|e| e.to_string())?;
                // Not a table without connections, which has a Status.
                if out.is_empty() {
                    return Err("the answer was empty".to_string());
                }
                Ok(out.iter().flat_map(|(_, v)| answer(v)).collect())
            };
            let mut reading = Reading::new(&mut known, &mut send);
            let whole = ask_all(&mut ask, &mut reading)?;
            reading.done(whole);
            Ok::<(), String>(())
        })();
        match outcome {
            Ok(()) => say(&status, "Enabled"),
            Err(e) => {
                say(&status, &format!("Error: {command}: {e}"));
                client = None;
            }
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "ipv4     2 tcp      6 117 SYN_SENT src=192.168.1.178 dst=198.18.0.1 sport=40112 dport=23 packets=1 bytes=60 [UNREPLIED] src=198.18.0.1 dst=10.0.1.10 sport=23 dport=40112 packets=0 bytes=0 mark=0 zone=0 use=2";
    const UDP6: &str = "ipv6     10 udp      17 29 src=2001:db8::10 dst=2001:db8:1::1 sport=5000 dport=40000 [UNREPLIED] src=2001:db8:1::1 dst=2001:db8::10 sport=40000 dport=5000 mark=0 use=2";
    const OFFLOADED: &str = "ipv4     2 udp      17 src=192.168.1.178 dst=198.18.0.2 sport=5 dport=443 src=198.18.0.2 dst=10.0.1.10 sport=443 dport=5 [OFFLOAD] mark=0 use=3";
    const PING: &str = "ipv4     2 icmp     1 29 src=192.168.1.178 dst=198.18.0.3 type=8 code=0 id=9 [UNREPLIED] src=198.18.0.3 dst=10.0.1.10 type=0 code=0 id=9 mark=0 use=2";

    #[test]
    fn a_line_is_read_from_the_openers_side() {
        let (s, sport) = table_line(TCP).unwrap();
        assert_eq!(s.address, "192.168.1.178".parse::<IpAddr>().unwrap());
        assert_eq!(s.flow.destination, "198.18.0.1".parse::<IpAddr>().unwrap());
        assert_eq!((s.flow.protocol, s.flow.port, sport), (6, 23, 40112));
        let (s, _) = table_line(UDP6).unwrap();
        assert_eq!((s.flow.protocol, s.flow.port), (17, 40000));
        assert!(s.address.is_ipv6());
    }

    #[test]
    fn an_offloaded_connection_and_one_without_ports_are_read_too() {
        let (s, _) = table_line(OFFLOADED).unwrap();
        assert_eq!((s.flow.protocol, s.flow.port), (17, 443));
        assert_eq!(s.flow.destination, "198.18.0.2".parse::<IpAddr>().unwrap());
        let (s, _) = table_line(PING).unwrap();
        assert_eq!((s.flow.protocol, s.flow.port), (1, 0));
        assert_eq!(table_line("nonsense"), None);
    }

    /// Reads `lines` against `known` and returns what was new.
    fn read(known: &mut Known, lines: &[&str], whole: bool) -> usize {
        let mut got = 0;
        let mut to = |_| got += 1;
        let mut r = Reading::new(known, &mut to);
        for (seen, sport) in lines.iter().filter_map(|l| table_line(l)) {
            r.connection(seen, sport);
        }
        r.done(whole);
        got
    }

    #[test]
    fn a_connection_is_new_once_and_not_when_it_was_there_first() {
        let mut k = Known::default();
        assert_eq!(read(&mut k, &[TCP], true), 0);
        assert_eq!(read(&mut k, &[TCP, UDP6], true), 1);
        assert_eq!(read(&mut k, &[TCP, UDP6, PING], true), 1);
        // Gone from the table and back is a new connection.
        assert_eq!(read(&mut k, &[TCP], true), 0);
        assert_eq!(read(&mut k, &[TCP, UDP6], true), 1);
    }

    #[test]
    fn a_connection_left_out_of_a_full_answer_is_not_new_again() {
        let mut k = Known::default();
        read(&mut k, &[TCP, UDP6], true);
        assert_eq!(read(&mut k, &[TCP], false), 0);
        assert_eq!(read(&mut k, &[UDP6], false), 0);
    }

    // From prplOS 5.2.1, cut to two flows, the second made IPv6.
    const ANSWER: &str = r#"{"Results":[{"RxPackets":1,"DestIP":"198.18.0.1","DestPort":"23","TxBytes":80,"Protocol":"6","SourcePort":"32021","RxBytes":69,"TxPackets":1,"SourceIP":"192.168.1.2"},{"RxPackets":1,"DestIP":"2001:db8:1::1","DestPort":"443","TxBytes":78,"Protocol":"17","SourcePort":"45978","RxBytes":67,"TxPackets":1,"SourceIP":"2001:db8::10"}],"Status":"Complete"}"#;

    #[test]
    fn an_answer_is_read_like_the_table() {
        let a = answer(ANSWER);
        assert_eq!(a.len(), 2);
        let (s, sport) = &a[0];
        assert_eq!(s.address, "192.168.1.2".parse::<IpAddr>().unwrap());
        assert_eq!(s.flow.destination, "198.18.0.1".parse::<IpAddr>().unwrap());
        assert_eq!((s.flow.protocol, s.flow.port, *sport), (6, 23, 32021));
        assert_eq!(a[1].0.address, "2001:db8::10".parse::<IpAddr>().unwrap());
        assert_eq!((a[1].0.flow.protocol, a[1].0.flow.port), (17, 443));
        for empty in [
            "",
            "{}",
            r#"{"Results":[],"Status":"Complete"}"#,
            "[{\"a\":",
        ] {
            assert!(answer(empty).is_empty());
        }
    }

    /// Asks a gateway with so many TCP and UDP connections. Returns what
    /// it was asked, how many were new, and whether that was all.
    fn asked(tcp: usize, udp: usize) -> (Vec<(Option<String>, usize)>, usize, bool) {
        let mut asked = Vec::new();
        let mut run = |protocol: Option<&str>, most: usize| {
            asked.push((protocol.map(str::to_string), most));
            let (tcp, udp) = match protocol {
                Some("tcp") => (tcp, 0),
                Some(_) => (0, udp),
                None => (tcp, udp),
            };
            let flows = (0..tcp).map(|n| (6, n)).chain((0..udp).map(|n| (17, n)));
            // One short, as prplOS is.
            Ok(flows.take(most - 1).map(|(p, n)| flow(p, n)).collect())
        };
        let mut known = Known {
            read: true,
            ..Known::default()
        };
        let mut new = 0;
        let mut to = |_| new += 1;
        let mut reading = Reading::new(&mut known, &mut to);
        let whole = ask_all(&mut run, &mut reading).unwrap();
        reading.done(whole);
        (asked, new, whole)
    }

    #[test]
    fn a_quiet_home_is_asked_about_once_and_for_little() {
        assert_eq!(asked(20, 30), (vec![(None, FIRST_ANSWER)], 50, true));
    }

    #[test]
    fn a_busy_home_is_asked_for_each_protocol() {
        let (questions, new, whole) = asked(700, 600);
        assert_eq!((questions.len(), new, whole), (4, 1300, true));
        // More than the answers hold is known to be a part.
        let (_, new, whole) = asked(700, 5000);
        assert_eq!((new, whole), (700 + MAX_ANSWER - 1, false));
    }

    fn flow(protocol: u8, n: usize) -> (Seen, u16) {
        let seen = Seen {
            address: [192, 168, 1, 2].into(),
            flow: Flow {
                protocol,
                destination: std::net::Ipv4Addr::from(0xc612_0000 + n as u32).into(),
                port: 23,
            },
        };
        (seen, 1000)
    }
}
