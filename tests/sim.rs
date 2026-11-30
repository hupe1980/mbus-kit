//! The OMS telegram writer (spec 008). The Annex N frames are the evidence; the round
//! trips only show that writer and decoder agree.
#![cfg(feature = "oms")]

use mbus_kit::app::{Authenticity, Ell};
use mbus_kit::oms::Key;
use mbus_kit::sim::{Security, Telegram};
use mbus_kit::wireless::{self, Format};
use mbus_kit::{Address, Check, Error, Manufacturer, Medium};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// OMS Vol. 2 Annex N: the meter `93 15 78 56 34 12 33 03` and its records.
const METER: Address = Address {
    manufacturer: Manufacturer(0x1593),
    id: [0x78, 0x56, 0x34, 0x12],
    version: 0x33,
    medium: Medium::GAS,
};
const RECORDS: [u8; 17] =
    [0x0C, 0x14, 0x27, 0x04, 0x85, 0x02, 0x04, 0x6D, 0x32, 0x37, 0x1F, 0x15, 0x02, 0xFD, 0x17, 0x00, 0x00];
const ELL: Ell = Ell { cc: 0x20, access_number: 0x75, receiver: None, session: None };

fn key(s: &str) -> Key {
    Key::from_hex(s).unwrap()
}

fn write(t: &Telegram<'_>, k: &Key, format: Format) -> Vec<u8> {
    let mut out = [0u8; 400];
    let n = t.write(k, format, &mut out).unwrap();
    out[..n].to_vec()
}

#[test]
fn annex_n_frames_byte_for_byte() {
    // 008-oms-sim/SR-003
    let n21 = Telegram {
        access_number: 0x2A,
        synchronous: true,
        ..Telegram::new(METER, Security::Mode5, &RECORDS)
    };
    assert_eq!(
        write(&n21, &key("0102030405060708090A0B0C0D0E0F11"), Format::A),
        hex(
            "2E44931578563412330333637A2A0020255923C95AAA26D1B2E7493BC2AD013EC4A6F6D3529B520EDFF0EA6DEFC955B29D6D69EBF3EC8A"
        ),
        "N.2.1 mode 5"
    );
    let k = key("000102030405060708090A0B0C0D0E0F");
    let n23 = Telegram {
        ell: Some(ELL),
        access_number: 0x75,
        ..Telegram::new(METER, Security::Mode7 { counter: 2739, mac: true }, &RECORDS)
    };
    assert_eq!(
        write(&n23, &k, Format::A),
        hex(
            "434493157856341233037AC98C2075900F002C25B30A000021924D4FBA372FB66E017A75002007109058475F4BC9D1281DF878B80A1B0F98B629024AAC7279429398BFC549233C0140829B93BAA1"
        ),
        "N.2.3 mode 7"
    );
    assert_eq!(
        write(&n23, &k, Format::Stripped),
        hex(
            "434493157856341233038C2075900F002C25B30A000021924D4F2FB66E017A75002007109058475F4BC91DF878B80A1B0F98B629024AAC727942BFC549233C0140829B93"
        ),
        "N.2.3 stripped"
    );
    let n26 = Telegram {
        ell: Some(ELL),
        access_number: 0x75,
        synchronous: true,
        ..Telegram::new(METER, Security::Mode10 { counter: 2739 }, &RECORDS)
    };
    assert_eq!(
        write(&n26, &k, Format::A),
        hex(
            "30449315785634123303B56B8C20757A7500112A1001B30A0000C882C518038E223BBC1091CEB8C0A1009D388A5A5E96F7883A5B5A7FD684D8"
        ),
        "N.2.6 mode 10"
    );
}

/// Open `raw` and return the authenticity and each record's (value bytes, authenticity).
fn open(
    raw: &[u8],
    format: Format,
    k: &Key,
) -> mbus_kit::Result<(Authenticity, Vec<(String, Authenticity)>)> {
    let mut buf = [0u8; 1024];
    let (t, used) = wireless::open(raw, format, k, &mut buf)?.expect("whole frame");
    assert_eq!(used, raw.len());
    let records = t.app.records().expect("records").map(|r| r.map(|r| (r.to_string(), r.authenticity)));
    Ok((t.app.authenticity, records.collect::<mbus_kit::Result<_>>()?))
}

fn volume(litres: u32) -> [u8; 6] {
    let [a, b, c, d] = litres.to_le_bytes();
    [0x04, 0x13, a, b, c, d]
}

const MODES: fn(u32) -> [Security; 5] = |c| {
    [
        Security::Plain,
        Security::Mode5,
        Security::Mode7 { counter: c, mac: false },
        Security::Mode7 { counter: c, mac: true },
        Security::Mode10 { counter: c },
    ]
};

#[test]
fn a_simulated_meter_opens_every_time() {
    // 008-oms-sim/SR-005: every mode × format × ELL × tail, rising counters.
    let k = key("2B7E151628AED2A6ABF7158809CF4F3C");
    let encrypted_ell = Ell { cc: 0x20, access_number: 1, receiver: None, session: Some(0x2000_0001) };
    let tail = [0x02, 0xFD, 0x17, 0x00, 0x00];
    for counter in 1..=1000u32 {
        let records = volume(counter * 7);
        for security in MODES(counter) {
            for format in [Format::A, Format::B, Format::Stripped] {
                for ell in [None, Some(ELL), Some(encrypted_ell)] {
                    for tail in [&[][..], &tail[..]] {
                        if counter > 20 && (format != Format::A || ell == Some(encrypted_ell)) {
                            continue; // the full matrix for the first 20, format A after
                        }
                        let t = Telegram {
                            ell,
                            access_number: counter as u8,
                            tail,
                            ..Telegram::new(METER, security, &records)
                        };
                        let raw = write(&t, &k, format);
                        let (auth, recs) = open(&raw, format, &k).unwrap();
                        let expected = match security {
                            Security::Plain if ell == Some(encrypted_ell) => Authenticity::Encrypted,
                            Security::Plain => Authenticity::None,
                            Security::Mode5 | Security::Mode7 { mac: false, .. } => Authenticity::Encrypted,
                            Security::Mode7 { .. } | Security::Mode10 { .. } => {
                                Authenticity::Authenticated { counter }
                            }
                        };
                        assert_eq!(auth, expected, "{security:?} {format:?} {ell:?}");
                        assert_eq!(
                            recs[0].0,
                            format!("volume — {}.{:03} m³", counter * 7 / 1000, counter * 7 % 1000)
                        );
                        assert_eq!(recs.len(), 1 + usize::from(!tail.is_empty()));
                    }
                }
            }
        }
    }
}

#[test]
fn empty_records_and_the_wrong_key() {
    let k = key("2B7E151628AED2A6ABF7158809CF4F3C");
    let wrong = key("2B7E151628AED2A6ABF7158809CF4F3D");
    for security in MODES(5) {
        let raw = write(&Telegram::new(METER, security, &[]), &k, Format::A);
        let (_, recs) = open(&raw, Format::A, &k).unwrap();
        assert!(recs.is_empty(), "{security:?}");
        let expected = match security {
            Security::Plain => continue,
            Security::Mode5 | Security::Mode7 { mac: false, .. } => Error::Verification(Check::Marker),
            Security::Mode7 { .. } => Error::Verification(Check::Mac),
            Security::Mode10 { .. } => Error::Verification(Check::Tag),
        };
        assert_eq!(open(&raw, Format::A, &wrong).unwrap_err(), expected, "{security:?}");
    }
}

#[test]
fn an_unprotected_tail_is_reported_per_record() {
    // 008-oms-sim/SR-001: the attack the feedback could not build.
    use Authenticity::{Encrypted, None as Plain};
    let k = key("2B7E151628AED2A6ABF7158809CF4F3C");
    let records = volume(1_000);
    let forged = volume(999_999);
    for security in [Security::Mode5, Security::Mode7 { counter: 9, mac: false }] {
        let t = Telegram { tail: &forged, ..Telegram::new(METER, security, &records) };
        let (auth, recs) = open(&write(&t, &k, Format::A), Format::A, &k).unwrap();
        assert_eq!(auth, Encrypted);
        assert_eq!(recs.iter().map(|r| r.1).collect::<Vec<_>>(), [Encrypted, Plain], "{security:?}");
        // Behind a decrypted ELL the tail is inside the ELL's ciphertext.
        let ell = Ell { cc: 0x20, access_number: 3, receiver: None, session: Some(0x2000_0003) };
        let t = Telegram { ell: Some(ell), ..t };
        let (_, recs) = open(&write(&t, &k, Format::A), Format::A, &k).unwrap();
        assert_eq!(
            recs.iter().map(|r| r.1).collect::<Vec<_>>(),
            [Encrypted, Encrypted],
            "{security:?} in ELL"
        );
    }
    // With a MAC or tag, the tail is authenticated, and every tail byte is covered.
    for (security, check) in [
        (Security::Mode7 { counter: 9, mac: true }, Check::Mac),
        (Security::Mode10 { counter: 9 }, Check::Tag),
    ] {
        let t = Telegram { tail: &forged, ..Telegram::new(METER, security, &records) };
        let raw = write(&t, &k, Format::Stripped);
        let (auth, recs) = open(&raw, Format::Stripped, &k).unwrap();
        assert_eq!(auth, Authenticity::Authenticated { counter: 9 });
        assert!(recs.iter().all(|r| r.1 == auth), "{security:?}");
        let tail_at = raw.len() - forged.len() - if check == Check::Tag { 8 } else { 0 };
        for i in tail_at..tail_at + forged.len() {
            let mut bad = raw.clone();
            bad[i] ^= 0x01;
            assert_eq!(
                open(&bad, Format::Stripped, &k).unwrap_err(),
                Error::Verification(check),
                "{security:?} byte {i}"
            );
        }
    }
}

#[test]
fn manufacturer_data_says_what_protects_it() {
    // Independent review 2026-11-30: manufacturer data runs into an unprotected tail.
    let k = key("2B7E151628AED2A6ABF7158809CF4F3C");
    let records = [0x01, 0x13, 0x05, 0x0F, 0x11];
    for (security, expected) in [
        (Security::Mode5, Authenticity::None),
        (Security::Mode7 { counter: 3, mac: true }, Authenticity::Authenticated { counter: 3 }),
    ] {
        for (tail, expected) in [(&[][..], None), (&[0xDE, 0xAD][..], Some(expected))] {
            let t = Telegram { tail, ..Telegram::new(METER, security, &records) };
            let raw = write(&t, &k, Format::A);
            let mut buf = [0u8; 512];
            let (t, _) = wireless::open(&raw, Format::A, &k, &mut buf).unwrap().unwrap();
            let mut recs = t.app.records().unwrap();
            assert_eq!(recs.by_ref().count(), 1);
            assert!(recs.manufacturer_data().unwrap().ends_with(tail));
            let inside =
                if security == Security::Mode5 { Authenticity::Encrypted } else { t.app.authenticity };
            assert_eq!(
                recs.manufacturer_authenticity(),
                expected.unwrap_or(inside),
                "{security:?} {tail:02X?}"
            );
        }
    }
}

#[test]
fn too_long_or_too_small_is_an_error_never_a_frame() {
    // 008-oms-sim/SR-005
    let k = key("2B7E151628AED2A6ABF7158809CF4F3C");
    let big = [0x2F; 300];
    for security in MODES(1) {
        let mut out = [0u8; 600];
        assert_eq!(
            Telegram::new(METER, security, &big).write(&k, Format::A, &mut out),
            Err(Error::InvalidLength)
        );
        let t = Telegram::new(METER, security, &RECORDS);
        let n = t.write(&k, Format::B, &mut out).unwrap();
        assert_eq!(t.write(&k, Format::B, &mut out[..n - 1]), Err(Error::OutputTooSmall), "{security:?}");
    }
    // Mode 5/7: 15 blocks mean "to the end", so 15 blocks and a tail cannot be said.
    let fifteen = [0x2F; 15 * 16 - 2];
    let mut out = [0u8; 600];
    let t = Telegram { tail: &[0x2F], ..Telegram::new(METER, Security::Mode5, &fifteen) };
    assert_eq!(t.write(&k, Format::Stripped, &mut out), Err(Error::InvalidLength));
}

#[test]
fn a_telegram_holds_no_key() {
    // 008-oms-sim/SR-004
    let t = Telegram::new(METER, Security::Mode10 { counter: 1 }, &RECORDS);
    let debug = format!("{t:?}");
    assert!(!debug.contains("Key"), "{debug}");
}
