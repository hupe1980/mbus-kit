//! OMS over LoRaWAN: the first byte is an FPort, classified both ways; the rest is opened
//! as a PHYPayload with fixed session keys, and parsed and opened as an FRMPayload with
//! and without a stored meter address. Records are rendered.
#![no_main]

use std::fmt::Write;

use libfuzzer_sys::fuzz_target;
use mbus_kit::lorawan::{self, Direction, Port, Session};
use mbus_kit::oms::Key;
use mbus_kit::{Address, Application, Body};

fn render(app: &Application<'_>, out: &mut String) {
    if let Body::Records(r) = &app.body {
        for rec in r.clone().flatten() {
            let _ = write!(out, "{rec}");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&fport, payload)) = data.split_first() else { return };
    let _ = Port::new(fport, Direction::Up).map(|p| (p.access(), p.latency()));
    let _ = Port::new(fport, Direction::Down).map(|p| (p.access(), p.latency()));
    let session = Session::new(Key::new([0; 16]), Key::new([0; 16]));
    let mut out = [0u8; 256];
    let _ = session.open(payload, u16::from(fport), &mut out);
    let meter = Address::from_link_bytes([0x93, 0x44, 0x78, 0x56, 0x34, 0x12, 0x0A, 0x07]);
    let key = Key::new([0; 16]);
    let mut text = String::new();
    for stored in [None, Some(meter)] {
        if let Ok(app) = lorawan::parse(payload, stored) {
            render(&app, &mut text);
        }
        let mut buf = [0u8; 256];
        if let Ok(app) = lorawan::open(payload, stored, &key, &mut buf) {
            render(&app, &mut text);
        }
    }
});
