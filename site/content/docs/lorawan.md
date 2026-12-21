+++
title = "OMS over LoRaWAN"
description = "Decode OMS meters over LoRaWAN (OMS TR06): FPort and FRMPayload to typed, exact meter readings, OMS security profiles A, B and D, raw LoRaWAN 1.0.x frames, ChirpStack and TTN uplinks."
weight = 19
+++

## Layers

OMS TR06 puts the wireless M-Bus application layer into a LoRaWAN frame. The LoRaWAN
network replaces the M-Bus link layer; everything from the CI field on is the same.

```text
LoRaWAN:  MHDR  DevAddr FCtrl FCnt [FOpts]  FPort   FRMPayload                     MIC
                                            MBAL-CL CI [AFL] TPL header  records
```

The **FPort** names the M-Bus message (TR06 Table 4): its low nibble is the function code,
bits 5–4 the access class (uplink) or reply latency (downlink).

| FPort | Uplink | | FPort | Downlink |
|---|---|---|---|---|
| `x6` | SND-IR installation request | | `x6` | CNF-IR installation confirm |
| `x4` | SND-NR meter data | | `x4` | SND-NR data to the meter |
| `x7` | ACC-NR access slot (no payload) | | `x7` | SND-NKE link reset |
| `xA`, `x5` | ACC-DMD, ACC-DMD2 alarm | | `xA`, `xB` | REQ-UD1 alarm, REQ-UD2 data request |
| `x2` | SND-UD data, acknowledged | | `x2`, `x3` | SND-UD, SND-UD2 (reply expected) |
| `x8` | RSP-UD reply (`18`, `28` only) | | `x0`, `x1` | TPL-ACK, TPL-NACK |
| `x0`, `x1` | TPL-ACK, TPL-NACK (`1x`, `2x` only) | | | |

Uplinks use `0x`–`2x`, downlinks `1x`–`2x`.

Every other port belongs to another application: `Port::uplink` returns
`Error::NotOmsPort`, so nothing from a non-OMS port is read as meter data.

## Decode an uplink

Most network servers deliver FPort and the FRMPayload, already decrypted with the AppSKey:

```rust,ignore
use mbus_kit::lorawan::{self, Port};
use mbus_kit::oms::Key;
use mbus_kit::Address;

let port = Port::uplink(fport)?;                       // e.g. 0x14: SND-NR, class A/B
let meter: Address = "QDS-12345678-0A-07".parse()?;    // stored from its SND-IR
let key = Key::from_hex("000102030405060708090A0B0C0D0E0F").unwrap();
let mut buf = [0u8; 256];
let app = lorawan::open(&payload, Some(meter), &key, &mut buf)?;
println!("{} · {:?}", port.message, app.authenticity);  // "SND-NR · Encrypted" (profile A)
for record in app.records().into_iter().flatten() {
    println!("{}", record?);                           // "volume — 23456.789 m³"
}
```

`lorawan::parse` does the same without a key. `Body::Encrypted` then waits for one.

## The meter address

A short-header uplink does not say which meter sent it. The M-Bus address forms the
mode-5 IV and selects and derives the key, so pass the one the meter sent in its
installation request (SND-IR, always a long header) and store it per DevEUI. A long
header's own address wins over the one you pass. `Address` parses from
`MAN-IDIDIDID-VV-TT` (hex).

## Security profiles

| TR06 profile | M-Bus security | Supported |
|---|---|---|
| none | LoRaWAN only | yes: `Authenticity::None` |
| A | mode 5, AES-CBC | yes: `Encrypted` |
| B | mode 7 with AFL CMAC | yes: `Authenticated`, fragments joined with `fragment::Reassembly` |
| C | mode 13, TLS | no |
| D | mode 10, AES-CCM | yes: `Authenticated` |

## Raw LoRaWAN frames

With your own gateway or network server, `Session::open` (feature `oms`) verifies the MIC
with the NwkSKey and decrypts the FRMPayload with the AppSKey, for LoRaWAN 1.0.x data
frames:

```rust,ignore
use mbus_kit::lorawan::{self, Session};

let session = Session::new(nwk_s_key, app_s_key);
let mut out = [0u8; 242];
let frame = session.open(&phy_payload, fcnt_high, &mut out)?;   // Check::Mic on any change
let app = lorawan::parse(frame.payload, Some(meter))?;
```

Only 16 bits of the frame counter travel; `fcnt_high` is the upper half your network
server tracks. Join and proprietary frames are `Error::UnsupportedFrame`.

## What a MIC proves

Little about the meter. The NwkSKey belongs to the network operator, and every device of
an application shares the application server. A valid MIC says the frame passed through
the network, not that a meter wrote the reading. `Authenticity` stays what the M-Bus
layer proves: `None` without a security profile, `Authenticated` only with profile B or
D. A replayed frame passes every check: reject a frame counter, or an AFL counter, not
greater than the last one accepted from the device. The library keeps no state.

## From the shell

```sh
# FRMPayloads, hex, one per line
mbus decode uplinks.hex --fport 0x14 --meter QDS-12345678-0A-07 --key <32 hex>

# ChirpStack v3/v4 or TTN v3 uplink events, one JSON object per line
mosquitto_sub -t 'application/+/device/+/event/up' | mbus decode --key <32 hex> --json

# raw PHYPayloads with the session keys
mbus decode frames.hex --nwkskey <32 hex> --appskey <32 hex> --meter QDS-12345678-0A-07
```

`mbus decode` learns each device's meter address from its installation requests, by
DevEUI or DevAddr. In JSON, a `lorawan` object carries the port, the message, the
DevEUI, DevAddr and frame counter, and `meter_from` (`uplink` or `stored`).

## Verified

Every TR06 Annex A example decodes to its documented records, and every encrypted
PHYPayload opens to its plaintext: A.3 installation request, A.4 installation confirm,
A.5 profile A, A.6 profile B in two fragments, A.7 downlink. Every single-bit change, and
every inserted or removed byte, fails the MIC. TR06 has no profile-D example; the
OMS Annex N N.2.6 transport layer stands in. The A.7 SITP command (CI `C3`) is reported
as `Body::Unsupported`.
