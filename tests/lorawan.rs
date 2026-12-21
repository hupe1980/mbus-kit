//! OMS over LoRaWAN against OMS TR06 v2.0.8 Annex A: every example frame from its
//! encrypted column (PHYPayload, AppSKey) to its plaintext columns (M-Bus layer, records),
//! and Annex N N.2.6's transport layer as a security-profile-D uplink.

use mbus_kit::lorawan::{self, Access, Direction, Latency, Message, Port};
use mbus_kit::{Address, Body, Error};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(char::is_ascii_hexdigit).collect();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn values(app: &mbus_kit::Application<'_>) -> Vec<String> {
    app.records().unwrap().map(|r| r.unwrap().to_string()).collect()
}

/// Table A.2: QDS water meter 12345678, version 10.
const METER: &str = "QDS-12345678-0A-07";
const MK: &str = "000102030405060708090A0B0C0D0E0F";

/// A.3 installation request: FRMPayload as plaintext (no OMS security profile).
const A3_PLAIN: &str = "72 78563412 9344 0A 07 01 00 0880 046D2D099826 01FDFD0264 0CFD1078563412";
/// A.4 installation confirm (downlink).
const A4_PLAIN: &str = "80 78563412 9344 0A 07 01 19 00C0";
/// A.5 security profile A: the FRMPayload (TPL plain, records encrypted with MK).
const A5_PAYLOAD: &str = "7A 02 00 20 85 B6 49 17 3E 11 9E 5B CE CF 7F FD 0F CE EA FD E6 CA D6 2F F7 1E C0 0B F9 BF 78 0C AE F4 5B F5 F3";
/// A.6 security profile B, two fragments.
const A6_PAYLOAD: [&str; 2] = [
    "90 09 01 78 65 B3 0A 00 00 26 00 7A 02 00 20 07 10 F0 76 F3 A6 81 0C 58 0A 18 30 6E 68 28 3F 0C A9 70 FE 94 73 C3 84 9F AE 5D C1 15 AD DB 04 E3 DF",
    "90 0A 02 04 E2 2C DA B9 4E B5 7D CA",
];
/// A.7 downlink, ASP10 (SITP) with AFL, two fragments.
const A7_PLAIN: [&str; 2] = [
    "90 05 01 70 40 35 00 C3 78563412 9344 0A 07 31 00 00C0 2600 00 20 00 32 21 00 0F000000 0000000030 04 01 370000 000000000000 2F2F2F",
    "90 02 02 00 2F 4E BA 27 27 E9 6D 2F A2",
];

/// The PHYPayloads (encrypted column, AppSKey), with the plaintext FRMPayload each
/// decrypts to: (frame, fcnt, direction, fport, plaintext).
const FRAMES: [(&str, u32, Direction, u8, &str); 7] = [
    (
        "40 4D3C2B1A 80 0100 16 9D9D06D9FAD63CCA71E82502B12F3A7FC42E6EDA30D7A7F1B7790AE7DEA012 AA9840AB",
        1,
        Direction::Up,
        0x16,
        A3_PLAIN,
    ),
    ("60 4D3C2B1A 80 0100 16 F975B37C52BE888A32DCB116FF 8D5AE8E2", 1, Direction::Down, 0x16, A4_PLAIN),
    (
        "40 4D3C2B1A 80 0200 14 D2F08BF1F481F1471D27CDF06A697EEAD7E434013E0DF1ED5BDB1310781DEA72A5A6331A1F 1569BC2A",
        2,
        Direction::Up,
        0x14,
        A5_PAYLOAD,
    ),
    (
        "40 4D3C2B1A 80 0200 14 38FB8AA91484B250231053D1A6A62110C8DAA80F7E462B9AA6DDE375E98AAD72A222967B9F985FC055AD1809124A1C0445 B21EA85D",
        2,
        Direction::Up,
        0x14,
        A6_PAYLOAD[0],
    ),
    ("40 4D3C2B1A 80 0300 14 0F9D11759033263536 9E5A3B 371443D4", 3, Direction::Up, 0x14, A6_PAYLOAD[1]),
    (
        "60 4D3C2B1A 80 0200 13 02660DCA608DBBCA3E09CCF1DBADB73EE535741D997AB4362ECF816CB9C7B80CF20DD9A350CFB266129645 00CDB0D138D5BD15 63CBDD91",
        2,
        Direction::Down,
        0x13,
        A7_PLAIN[0],
    ),
    ("60 4D3C2B1A 80 0300 13 A4081AE65336D34313DB773167 B9A5D54B", 3, Direction::Down, 0x13, A7_PLAIN[1]),
];

/// A.5's and A.6's records (Table A.5, plaintext column).
const A5_VALUES: [&str; 4] = [
    "volume — 23456.789 m³",
    "date and time — 2020-06-24 09:45",
    "volume · storage 1 — 12345.678 m³",
    "date · storage 1 — 2019-12-31",
];

#[test]
fn ports() {
    let p = Port::uplink(0x16).unwrap();
    assert_eq!((p.direction, p.message, p.access()), (Direction::Up, Message::SndIr, Some(Access::ClassAB)));
    let p = Port::downlink(0x13).unwrap();
    assert_eq!((p.message, p.latency()), (Message::SndUd2, Some(Latency::Normal)));
    for fport in [0x00, 0x01, 0x08, 0x0B, 0x1B, 0x30, 0x70, 0xE0] {
        assert_eq!(Port::uplink(fport), Err(Error::NotOmsPort(fport)), "{fport:#04x}");
    }
    assert_eq!(Port::downlink(0x06), Err(Error::NotOmsPort(0x06)));
    assert_eq!(Port::new(0x14, Direction::Down).unwrap().message, Message::SndNr);
}

#[test]
fn a3_installation_request() {
    let payload = hex(A3_PLAIN);
    // The long header names the meter, whatever address the caller passes.
    let other: Address = "ABC-00000001-01-04".parse().unwrap();
    for stored in [None, Some(other)] {
        let app = lorawan::parse(&payload, stored).unwrap();
        assert_eq!(app.meter(), Some(METER.parse().unwrap()));
        assert_eq!(app.authenticity, mbus_kit::app::Authenticity::None);
        assert_eq!(
            values(&app),
            [
                "date and time — 2020-06-24 09:45",
                "remaining battery life — 100 months",
                "customer location — 12345678",
            ]
        );
    }
}

#[test]
fn a4_installation_confirm() {
    let payload = hex(A4_PLAIN);
    let app = lorawan::parse(&payload, None).unwrap();
    assert_eq!(app.ci, 0x80);
    assert!(matches!(app.body, Body::Empty));
    assert_eq!(app.meter(), Some(METER.parse().unwrap()));
}

#[test]
fn a5_without_the_key_stays_encrypted() {
    let payload = hex(A5_PAYLOAD);
    let app = lorawan::parse(&payload, Some(METER.parse().unwrap())).unwrap();
    let Body::Encrypted(e) = &app.body else { panic!("{:?}", app.body) };
    assert_eq!(e.security, mbus_kit::app::Security::Mode5);
    assert_eq!(e.encrypted_len, 32);
    // Without the stored address no key can be looked up, but the header is readable.
    let app = lorawan::parse(&payload, None).unwrap();
    assert_eq!(app.meter(), None);
    assert_eq!(app.header.short().unwrap().access_number, 2);
}

#[test]
fn empty_payload_is_the_port_alone() {
    assert_eq!(lorawan::parse(&[], None).unwrap_err(), Error::UnexpectedEnd);
}

#[test]
fn addresses_parse() {
    let a: Address = METER.parse().unwrap();
    assert_eq!(a.to_string(), "QDS 12345678 water v10");
    assert_eq!("qds-12345678-0a-07".parse::<Address>(), Ok(a));
    for bad in [
        "",
        "QDS-12345678-0A",
        "QDS-1234567-0A-07",
        "Q1S-12345678-0A-07",
        "QDS-12345678-0A-07-00",
        "QDS-1234567X-0A-07",
    ] {
        assert!(bad.parse::<Address>().is_err(), "{bad}");
    }
}

#[cfg(feature = "oms")]
mod oms {
    use super::*;
    use mbus_kit::Check;
    use mbus_kit::app::Authenticity;
    use mbus_kit::fragment::Reassembly;
    use mbus_kit::lorawan::Session;
    use mbus_kit::oms::Key;

    fn key(s: &str) -> Key {
        Key::from_hex(s).unwrap()
    }

    fn session() -> Session {
        Session::new(key("00112233445566778899AABBCCDDEEFF"), key("30313233343536373839414243444546"))
    }

    #[test]
    fn annex_a_frames_open_to_their_plaintext() {
        let s = session();
        for (frame, fcnt, direction, fport, plain) in FRAMES {
            let mut out = [0u8; 256];
            let f = s.open(&hex(frame), 0, &mut out).unwrap_or_else(|e| panic!("{frame}: {e}"));
            assert_eq!(f.payload, hex(plain), "{frame}");
            assert_eq!(
                (f.fcnt, f.direction, f.fport, f.dev_addr),
                (fcnt, direction, Some(fport), 0x1A2B_3C4D)
            );
            assert!(f.adr && !f.ack && !f.confirmed);
            Port::new(fport, direction).unwrap();
            // A verified MIC adds nothing to what the M-Bus layer proves.
            if fport == 0x16 {
                assert_eq!(lorawan::parse(f.payload, None).unwrap().authenticity, Authenticity::None);
            }
        }
    }

    #[test]
    fn every_flipped_bit_inserted_or_removed_byte_fails_the_mic() {
        let s = session();
        for (frame, ..) in FRAMES {
            let raw = hex(frame);
            for i in 0..raw.len() {
                for bit in 0..8 {
                    let mut bad = raw.clone();
                    bad[i] ^= 1 << bit;
                    let mut out = [0u8; 256];
                    let r = s.open(&bad, 0, &mut out);
                    // A changed MHDR may also be an unsupported frame type: never a payload.
                    assert!(r.is_err(), "{frame} byte {i} bit {bit}");
                }
                let mut longer = raw.clone();
                longer.insert(i, 0);
                let mut out = [0u8; 256];
                assert!(s.open(&longer, 0, &mut out).is_err());
                let mut shorter = raw.clone();
                shorter.remove(i);
                assert!(s.open(&shorter, 0, &mut out).is_err());
            }
        }
    }

    #[test]
    fn wrong_counter_half_wrong_key_and_short_frames() {
        let s = session();
        let raw = hex(FRAMES[0].0);
        let mut out = [0u8; 256];
        assert_eq!(s.open(&raw, 1, &mut out).unwrap_err(), Error::Verification(Check::Mic));
        let wrong = Session::new(key(MK), key(MK));
        assert_eq!(wrong.open(&raw, 0, &mut out).unwrap_err(), Error::Verification(Check::Mic));
        for n in 0..12 {
            assert!(s.open(&raw[..n], 0, &mut out).is_err());
        }
        // A join request is not a data frame.
        assert_eq!(s.open(&[0x00; 23], 0, &mut out).unwrap_err(), Error::UnsupportedFrame(0x00));
        let mut small = [0u8; 4];
        assert_eq!(s.open(&raw, 0, &mut small).unwrap_err(), Error::OutputTooSmall);
    }

    #[test]
    fn keys_never_print() {
        let s = session();
        let text = format!("{s:?} {}", Error::Verification(Check::Mic));
        for k in ["00112233", "30313233", "0x30, 0x31"] {
            assert!(!text.to_ascii_uppercase().contains(&k.to_ascii_uppercase()), "{text}");
        }
    }

    #[test]
    fn a5_profile_a() {
        let payload = hex(A5_PAYLOAD);
        let mut buf = [0u8; 64];
        let app = lorawan::open(&payload, Some(METER.parse().unwrap()), &key(MK), &mut buf).unwrap();
        assert_eq!(app.authenticity, Authenticity::Encrypted);
        assert_eq!(values(&app), A5_VALUES);
        // Without the meter's address there is nothing to look the key up by.
        let mut buf = [0u8; 64];
        let app = lorawan::open(&payload, None, &key(MK), &mut buf).unwrap();
        assert!(matches!(app.body, Body::Encrypted(_)));
    }

    fn a6(payloads: &[Vec<u8>; 2]) -> mbus_kit::Result<Option<(Authenticity, Vec<String>)>> {
        let meter = Some(METER.parse().unwrap());
        let mut buf = [0u8; 256];
        let mut message = Reassembly::new(&mut buf);
        let first = lorawan::parse(&payloads[0], meter)?;
        let second = lorawan::parse(&payloads[1], meter)?;
        // A flipped "more fragments" bit ends the message after the first fragment.
        let app = match message.push(&first)? {
            Some(app) => app,
            None => match message.push(&second)? {
                Some(app) => app,
                None => return Ok(None),
            },
        };
        let Body::Encrypted(e) = &app.body else { return Ok(Some((app.authenticity, vec![]))) };
        let mut out = [0u8; 256];
        let app = e.decrypt(&key(MK), &mut out)?;
        let v = app
            .records()
            .map(|r| r.filter_map(Result::ok).map(|r| r.to_string()).collect())
            .unwrap_or_default();
        Ok(Some((app.authenticity, v)))
    }

    #[test]
    fn a6_profile_b_with_fragments() {
        let payloads = [hex(A6_PAYLOAD[0]), hex(A6_PAYLOAD[1])];
        let (authenticity, v) = a6(&payloads).unwrap().unwrap();
        assert_eq!(authenticity, Authenticity::Authenticated { counter: 2739 });
        assert_eq!(v, A5_VALUES);
        for f in 0..2 {
            for i in 0..payloads[f].len() {
                for bit in 0..8 {
                    let mut bad = payloads.clone();
                    bad[f][i] ^= 1 << bit;
                    // The AFL's FCL is outside the CMAC (OMS Vol. 2 §9.3.3): a reserved bit
                    // may flip, but nothing authenticated may change.
                    if let Ok(Some((a, v))) = a6(&bad) {
                        assert!(
                            a == Authenticity::None || v == A5_VALUES,
                            "fragment {f} byte {i} bit {bit}: {a:?} {v:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a6_fragment_from_another_meter_is_refused() {
        let mut buf = [0u8; 256];
        let mut message = Reassembly::new(&mut buf);
        let p1 = hex(A6_PAYLOAD[0]);
        let p2 = hex(A6_PAYLOAD[1]);
        message.push(&lorawan::parse(&p1, Some(METER.parse().unwrap())).unwrap()).unwrap();
        let other = Some("QDS-12345679-0A-07".parse().unwrap());
        assert_eq!(
            message.push(&lorawan::parse(&p2, other).unwrap()).unwrap_err(),
            Error::FragmentFromOtherMeter
        );
    }

    #[test]
    fn profile_d_mode_10() {
        // Annex N N.2.6 from its transport layer on: what a mode-10 meter puts in the
        // FRMPayload; the address is the one its link layer carried.
        let payload = hex("7A7500112A1001B30A0000C882038E223BBC1091CEB8C0A1009D388A5AF7883A5B5A7FD6");
        let meter = Some("ELS-12345678-33-03".parse().unwrap());
        let mut buf = [0u8; 64];
        let app = lorawan::open(&payload, meter, &key(MK), &mut buf).unwrap();
        assert_eq!(app.authenticity, Authenticity::Authenticated { counter: 2739 });
        assert_eq!(
            values(&app),
            ["volume — 28504.27 m³", "date and time — 2008-05-31 23:50", "error flags — 0"]
        );
    }

    #[test]
    fn a7_sitp_is_a_named_gap() {
        // The downlink opens (MIC, AppSKey) and reassembles; its SITP (CI C3) is kept as
        // bytes, not decoded.
        let mut buf = [0u8; 256];
        let mut message = Reassembly::new(&mut buf);
        let p1 = hex(A7_PLAIN[0]);
        let p2 = hex(A7_PLAIN[1]);
        assert!(message.push(&lorawan::parse(&p1, None).unwrap()).unwrap().is_none());
        let app = message.push(&lorawan::parse(&p2, None).unwrap()).unwrap().unwrap();
        assert_eq!(app.ci, 0xC3);
        assert!(matches!(app.body, Body::Unsupported(b) if b.len() == 52));
    }
}
