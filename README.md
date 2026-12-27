# app-sample-iot-guard

A sample app from [cpecontainers](https://github.com/cpecontainers) that
runs on the home gateway and spots a device in the home that starts to
behave as an infected one does. It tells the ISP over USP and, if the
ISP's policy allows it, blocks the device.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/response-dark.png">
  <img src="docs/images/response-light.png" alt="An infected camera scans the internet through the home gateway. IoT guard on the gateway sends an anomaly event to the ISP's management system, which notifies the subscriber. The subscriber asks for the camera to be blocked, and the management system blocks it on the gateway. With the AutoBlock policy on, the gateway blocks it first and tells the ISP.">
</picture>

It looks at who each device contacts and how often. It does not look
inside the traffic, so encryption makes no difference, and a device that
never does a DNS lookup is seen like any other.

It is built from the
[cpecontainers app template](https://github.com/cpecontainers/app-template)
on the [usp](https://github.com/cpecontainers/usp) library.

## What it looks for

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/anomalies-dark.png">
  <img src="docs/images/anomalies-light.png" alt="Normal: a few addresses the device uses every day. Scan: 100 addresses on one port. Fan-out: 300 addresses, and four times the device's own peak. Flood: 1,000 connections to one address. All in a minute.">
</picture>

- Web ports are left out of Scan, because one page can load from dozens
  of addresses.
- DNS is left out of Flood, because a gateway sees a connection for every
  query.
- A Fan-out is measured against the device's own peak, so a computer that
  shares files all day is not reported for it.

## Using it

A Controller subscribes to the events of
`Device.X_CPECONTAINERS-IO_IoTGuard.`:

| Event | When |
|---|---|
| `Anomaly!` | A device passes a limit. Sent once, at that moment |
| `AnomalyEnded!` | Two windows have passed without it |
| `DeviceBlocked!` | The app blocked a device, or could not. `Outcome` says which |
| `DeviceReleased!` | A block ended: `Expired`, `NeverBlock` or `Policy` |

An `Anomaly!`, as it reached a message broker from the RDK-B gateway in
[compatibility.yaml](compatibility.yaml):

```
Type          Scan
MACAddress    02:00:00:00:00:10
IPAddress     10.0.0.104
HostName      front-doorbell
Protocol      TCP
Port          23
Address
Destinations  100
Connections   192
Examples      198.18.0.41,198.18.0.68,198.18.0.124
Devices       1
StartTime     2026-12-27T15:30:05Z
```

`Devices` is how many devices in this home are doing the same thing. That
many homes are doing it at once is for the ISP to see.

### Settings

Set over USP and kept across restarts.

| Parameter | Default | |
|---|---|---|
| `Enable` | `true` | |
| `Window` | 60 | Seconds counted together |
| `ScanThreshold` | 100 | Addresses on one port |
| `FanOutThreshold` | 300 | Addresses on any port |
| `FloodThreshold` | 1000 | Connections to one address |
| `AutoBlock` | `false` | Whether the app may block a device by itself |
| `AutoBlockTypes` | `Scan,Flood` | For which anomalies |
| `AutoBlockSeconds` | 3600 | For how long, from 60. 0 is until the ISP ends it |
| `NeverBlock` | | MAC addresses never to block, separated by commas |

### Blocking

With `AutoBlock` off, which is the default, the app changes nothing on
the gateway. The ISP can still block the device itself, by writing the
same table the app would.

With it on, the app adds a row for the device's MAC address to the
gateway's own access control: `Device.Hosts.AccessControl.`, or on RDK-B
its parental control. The device loses the internet and keeps the home
network. The app only ever removes rows it made.

A wrong guess can cut off a doorbell or an alarm. Before turning it on,
put devices that must stay online in `NeverBlock`. Listing a device that
is blocked releases it, and so does turning `AutoBlock` off or stopping
the app.

### What it shows

`Device.{i}.` has each device's counts for the last window and its peak.
`Anomaly.{i}.` keeps the last 20 anomalies, and `Block.{i}.` lists what is
blocked now. `SourceStatus` is `Enabled` when connections can be seen, and
otherwise says what is missing.

## What it needs from the gateway

The app reads the gateway's connection table. Connections the hardware
has taken over are in it too, since the first packet of each goes through
the kernel. How it gets to the table differs:

| | prplOS 5.2.1 | OpenWrt 24.10, iopsys stack | RDK-B 2026Q1 |
|---|---|---|---|
| How the table is read | The gateway's `RetrieveFlows()` command, over USP | `/proc/net/nf_conntrack` | `/proc/net/nf_conntrack` |
| The app's network | Its own | The gateway's | The gateway's |
| Added privileges | None | None | None |
| Installed as | The image | `iot-guard-bundle-amd64.tar` | `iot-guard-rdkb-arm64.tar` or `-armv7.tar` |

Everywhere it needs the USP Broker's two sockets. On prplOS the install
asks for them:

```
Device.SoftwareModules.InstallDU(
  URL="docker://ghcr.io/cpecontainers/app-sample-iot-guard:<version>-amd64",
  UUID="...",
  ExecutionEnvRef="generic",
  HostObject=[{Source="/var/run/usp", Destination="/run/usp", Options="type=mount,bind,create=dir"}])
```

On OpenWrt install the tar and not the image: swmodd gives an image a
network of its own, where the app sees nothing and says so. A tar brings
its own `config.json`, which decides its network and privileges, so
install only one you trust.

| Variable | Sets | Default |
|---|---|---|
| `IOT_GUARD_SOURCE` | `query`, `table` or `auto` | `auto` |
| `IOT_GUARD_QUERY_OBJECT` | The object with `RetrieveFlows()`, where a vendor has renamed it | prplOS's |
| `IOT_GUARD_STATE` | Where the settings are kept | `/var/lib/iot-guard/settings` |

## Build

```bash
cargo test
docker build --target binaries -o out .
rdkb/bundle.sh out/iot-guard-aarch64-unknown-linux-musl arm64 iot-guard.tar
```

## Limitations

- It is a sample and not a security product. It has no list of known bad
  addresses, and it does not recognise a particular infection.
- A slow scan, under the limit in every window, is not seen. Neither is
  one device in the home attacking another, which the gateway's switch
  carries without the kernel.
- A device behind another router in the home counts as that router.
- The table is read every three seconds, and a short connection that comes
  and goes between two readings is missed. In a flood of thousands of
  connections a second the counts are "at least".
- On prplOS one answer holds 900 connections, so past 900 TCP or 900 UDP
  connections in the home the app sees a part of them. A flood is still
  seen. Another device's scan at the same moment may not be.
- A device that has just joined is counted once the gateway's host table
  has it and the app has read it, up to 30 seconds later.
- On a gateway without `Device.Hosts.`, devices come from the ARP table:
  IPv4 only and without names.
- prplOS takes one access control row for each MAC address. Where the ISP
  already has one for a device, the app cannot add its own, and
  `DeviceBlocked!` says it failed.
- Blocking is by MAC address. A phone that uses a random address comes
  back as a new device.
- RDK-B does not start apps again after a reboot. Until the ISP's
  management system sets the app `Active`, nothing is watched.
- Settings are kept in the container. On a gateway that replaces it on an
  update, point `IOT_GUARD_STATE` at storage that outlives it.
