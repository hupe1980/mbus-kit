//! Arbitrary bytes into the wireless link layer (every format) and the layer chain, and
//! as a payload through `encode` and back (008-oms-sim/SR-005).
#![no_main]

use libfuzzer_sys::fuzz_target;
use mbus_kit::wireless::{Format, control, decode, encode};
use mbus_kit::{Application, Body};

fuzz_target!(|data: &[u8]| {
    for format in [Format::A, Format::B, Format::Stripped] {
        let mut out = [0u8; 512];
        if let Ok(Some((frame, _))) = decode(data, format, &mut out) {
            if let Ok(Application { body: Body::Records(r), .. }) = frame.application() {
                for rec in r.flatten() {
                    let _ = rec.quantity().map(|q| q.to_string());
                }
            }
        }
        let link = mbus_kit::Address::from_link_bytes([0x93, 0x15, 0x78, 0x56, 0x34, 0x12, 0x33, 0x03]);
        let mut wire = [0u8; 300];
        if let Ok(n) = encode(format, control::SND_NR, &link, 0x7A, data, &mut wire) {
            let (frame, used) = decode(&wire[..n], format, &mut out).unwrap().unwrap();
            assert_eq!((used, frame.ci, frame.payload), (n, 0x7A, data));
        }
    }
});
