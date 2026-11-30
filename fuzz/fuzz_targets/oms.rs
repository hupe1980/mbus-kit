//! Arbitrary bytes through the whole wireless chain with a fixed key: link layer (every
//! format), ELL, AFL, TPL, decryption, MAC and CRC checks, records and Display
//! (002-oms-security/SR-004). The first byte picks the CI for the application-only path.
//! Then the same bytes as records and tail through the simulator and back: it never
//! panics, and what it writes opens with the authenticity it was written with
//! (008-oms-sim/SR-005).
#![no_main]

use std::fmt::Write;

use libfuzzer_sys::fuzz_target;
use mbus_kit::app::{Authenticity, Ell};
use mbus_kit::oms::Key;
use mbus_kit::sim::{Security, Telegram};
use mbus_kit::wireless::{self, Format};
use mbus_kit::{Application, Body};

const KEY: Key = Key::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x11]);

fn drain(app: &Application<'_>, out: &mut String) {
    if let Body::Records(r) = &app.body {
        for rec in r.clone().flatten() {
            let _ = write!(out, "{rec}");
        }
    }
    out.clear();
}

fuzz_target!(|data: &[u8]| {
    let mut out = String::new();
    for format in [Format::A, Format::B, Format::Stripped] {
        let mut buf = [0u8; 600];
        if let Ok(Some((t, _))) = wireless::open(data, format, &KEY, &mut buf) {
            drain(&t.app, &mut out);
        }
    }
    // The application layer alone, link address fixed, every decryption path.
    let Some((&ci, rest)) = data.split_first() else { return };
    let link = mbus_kit::Address::from_link_bytes([0x93, 0x15, 0x78, 0x56, 0x34, 0x12, 0x33, 0x03]);
    if let Ok(app) = Application::parse_with_link(ci, rest, Some(link)) {
        drain(&app, &mut out);
        if let Body::Encrypted(e) = &app.body {
            let mut plain = [0u8; 300];
            if let Ok(inner) = e.decrypt(&KEY, &mut plain) {
                drain(&inner, &mut out);
            }
        }
    }
    simulate(ci, rest);
});

fn simulate(selector: u8, data: &[u8]) {
    let counter = u32::from(selector) * 1_000_003;
    let security = match selector % 5 {
        0 => Security::Plain,
        1 => Security::Mode5,
        2 => Security::Mode7 { counter, mac: false },
        3 => Security::Mode7 { counter, mac: true },
        _ => Security::Mode10 { counter },
    };
    let format = [Format::A, Format::B, Format::Stripped][usize::from(selector / 5 % 3)];
    let ell = match selector / 15 % 3 {
        0 => None,
        1 => Some(Ell { cc: 0x20, access_number: selector, receiver: None, session: None }),
        _ => Some(Ell { cc: 0x20, access_number: selector, receiver: None, session: Some(0x2000_0000 | counter >> 3) }),
    };
    let split = data.first().map_or(0, |&b| usize::from(b)).min(data.len());
    let (records, tail) = data.split_at(split);
    let link = mbus_kit::Address::from_link_bytes([0x93, 0x15, 0x78, 0x56, 0x34, 0x12, 0x33, 0x03]);
    let t = Telegram { ell, access_number: selector, tail, ..Telegram::new(link, security, records) };
    let mut raw = [0u8; 300];
    let Ok(n) = t.write(&KEY, format, &mut raw) else { return };
    let mut buf = [0u8; 600];
    let (opened, used) = wireless::open(&raw[..n], format, &KEY, &mut buf).unwrap().unwrap();
    assert_eq!(used, n);
    let expected = match security {
        Security::Mode7 { mac: true, .. } | Security::Mode10 { .. } => Authenticity::Authenticated { counter },
        Security::Plain if ell.is_none_or(|e| !e.encrypted()) => Authenticity::None,
        _ => Authenticity::Encrypted,
    };
    assert_eq!(opened.app.authenticity, expected);
}
