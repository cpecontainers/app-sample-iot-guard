//! What the app reads from the gateway's own data model, through its USP
//! Broker: the home's devices, and whether the gateway can be asked for
//! its connections. It writes nothing there.

use std::collections::HashMap;
use std::net::IpAddr;
use usp::client::{Client, Error};

/// A device in the home.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Host {
    pub mac: String,
    pub name: String,
}

/// The home's devices by address, IPv4 and IPv6, from
/// `Device.Hosts.Host.{i}.`.
pub fn hosts(g: &mut Client) -> Result<HashMap<IpAddr, Host>, Error> {
    // A path the gateway does not have, IPv6 addresses for one, comes back
    // empty and the rest still count.
    let found = g.get(&[
        "Device.Hosts.Host.*.PhysAddress",
        "Device.Hosts.Host.*.HostName",
        "Device.Hosts.Host.*.IPAddress",
        "Device.Hosts.Host.*.IPv6Address.*.IPAddress",
    ])?;
    let params: Vec<_> = found.into_iter().flat_map(|f| f.params).collect();
    Ok(by_address(&params))
}

fn by_address(params: &[(String, String)]) -> HashMap<IpAddr, Host> {
    // Device.Hosts.Host.<i>. and what follows it.
    let split = |path: &str| -> Option<(String, String)> {
        let rest = path.strip_prefix("Device.Hosts.Host.")?;
        let (row, name) = rest.split_once('.')?;
        Some((row.to_string(), name.to_string()))
    };
    let mut rows: HashMap<String, Host> = HashMap::new();
    for (path, value) in params {
        match split(path) {
            Some((row, n)) if n == "PhysAddress" => {
                rows.entry(row).or_default().mac = value.to_ascii_lowercase()
            }
            Some((row, n)) if n == "HostName" => rows.entry(row).or_default().name = value.clone(),
            _ => {}
        }
    }
    params
        .iter()
        .filter(|(path, _)| path.ends_with("IPAddress"))
        .filter_map(|(path, value)| {
            let host = rows.get(&split(path)?.0)?;
            (!host.mac.is_empty()).then_some((value.parse().ok()?, host.clone()))
        })
        .collect()
}

/// The home's devices by IPv4 address from the ARP table, for a gateway
/// without a host table. It is the gateway's only when the app is on the
/// gateway's network. Neighbours on the way out to the internet are not
/// in the home.
pub fn neighbours() -> HashMap<IpAddr, Host> {
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    in_the_home(&read("/proc/net/arp"), &read("/proc/net/route"))
}

fn in_the_home(arp: &str, route: &str) -> HashMap<IpAddr, Host> {
    let out: Vec<&str> = route
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let interface = f.next()?;
            (f.next()? == "00000000").then_some(interface)
        })
        .collect();
    arp.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (address, mac, interface) = (f.first()?, f.get(3)?, f.get(5)?);
            let host = Host {
                mac: mac.to_ascii_lowercase(),
                name: String::new(),
            };
            let there = *mac != "00:00:00:00:00:00" && !out.contains(interface);
            there.then_some((address.parse().ok()?, host))
        })
        .collect()
}

/// The command that answers with the gateway's connection table, on a
/// gateway that has it. prplOS puts its own prefix on the object, which a
/// vendor's build may change.
pub fn flow_query(g: &mut Client) -> Option<String> {
    let mut objects = vec![
        "Device.X_PRPLWARE-COM_ConnectionTrackingQuery.".to_string(),
        "Device.ConnectionTrackingQuery.".to_string(),
    ];
    let own = std::env::var("IOT_GUARD_QUERY_OBJECT").unwrap_or_default();
    if !own.is_empty() {
        objects.insert(0, own);
    }
    let has = |g: &mut Client, object: &str| {
        let found = g.get(&[&format!("{object}MaxNotifyQueries")]);
        found.is_ok_and(|f| f.iter().any(|f| !f.params.is_empty()))
    };
    let object = objects.into_iter().find(|o| has(g, o))?;
    Some(format!("{object}RetrieveFlows()"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn a_host_is_found_by_every_address_it_has() {
        let h = by_address(&pairs(&[
            ("Device.Hosts.Host.1.PhysAddress", "02:00:00:00:00:1A"),
            ("Device.Hosts.Host.1.HostName", "doorbell"),
            ("Device.Hosts.Host.1.IPAddress", "192.168.1.20"),
            (
                "Device.Hosts.Host.1.IPv6Address.1.IPAddress",
                "2001:db8::20",
            ),
            ("Device.Hosts.Host.12.PhysAddress", ""),
            ("Device.Hosts.Host.12.IPAddress", "192.168.1.21"),
            ("Device.Hosts.Host.2.PhysAddress", "02:00:00:00:00:02"),
            ("Device.Hosts.Host.2.IPAddress", ""),
        ]));
        assert_eq!(h.len(), 2);
        for a in ["192.168.1.20", "2001:db8::20"] {
            let host = &h[&a.parse::<IpAddr>().unwrap()];
            assert_eq!(
                (host.mac.as_str(), host.name.as_str()),
                ("02:00:00:00:00:1a", "doorbell")
            );
        }
    }

    #[test]
    fn the_arp_table_gives_the_home_and_not_the_wan() {
        let arp = "IP address       HW type     Flags       HW address            Mask     Device
10.0.1.2         0x1         0x2         52:55:0a:00:01:02     *        eth1
192.168.1.178    0x1         0x2         02:00:00:00:00:1A     *        br-lan
192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        br-lan
";
        let route = "Iface Destination Gateway Flags
eth1 00000000 0201000A 0003
br-lan 0001A8C0 00000000 0001
";
        let h = in_the_home(arp, route);
        assert_eq!(h.len(), 1);
        let doorbell = "192.168.1.178".parse::<IpAddr>().unwrap();
        assert_eq!(h[&doorbell].mac, "02:00:00:00:00:1a");
    }
}
