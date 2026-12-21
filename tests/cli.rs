//! The `mbus` tool, run as a process: decode with keys and fragments, JSON
//! lines, a stick stream on stdin, a wired readout through a simulated TCP gateway, and
//! usage errors.
#![cfg(feature = "cli")]

mod bus;

use std::io::{Read, Write};
use std::process::{Command, Output, Stdio};

fn mbus(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mbus"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/corpus/wireless/");

#[test]
fn decode_a_fixture_with_its_key_as_text_and_json() {
    let o = mbus(&["decode", &format!("{CORPUS}oms-n2.3-mode7-afl.hex")], b"");
    assert!(o.status.success());
    let text = stdout(&o);
    assert!(text.contains("ELS 12345678 gas v51 · access 117 · authenticated (counter 2739)"), "{text}");
    assert!(text.contains("  volume — 28504.27 m³"), "{text}");
    let o = mbus(&["decode", &format!("{CORPUS}oms-n2.3-mode7-afl.hex"), "--json"], b"");
    let json = stdout(&o);
    assert_eq!(json.lines().count(), 1, "{json}");
    assert!(json.starts_with(r#"{"meter":{"manufacturer":"ELS","id":"12345678""#), "{json}");
    assert!(json.contains(r#""value":28504.27,"unit":"m3""#), "{json}");
    // What was verified, on the object and per record.
    assert!(json.contains(r#""authenticity":"authenticated","counter":2739"#), "{json}");
    assert!(json.contains(r#""unit":"m3","authenticity":"authenticated","text""#), "{json}");
}

#[test]
fn an_unprotected_tail_is_marked() {
    // A mode-5 telegram whose last record travels in the clear.
    use mbus_kit::sim::{Security, Telegram};
    let key = mbus_kit::oms::Key::new([0x11; 16]);
    let meter = bus::addr(12_345_678);
    let records = [0x04, 0x13, 0xE8, 0x03, 0x00, 0x00];
    let tail = [0x04, 0x13, 0x3F, 0x42, 0x0F, 0x00];
    let t = Telegram { tail: &tail, ..Telegram::new(meter, Security::Mode5, &records) };
    let mut raw = [0u8; 128];
    let n = t.write(&key, mbus_kit::wireless::Format::A, &mut raw).unwrap();
    let line: String = raw[..n].iter().map(|b| format!("{b:02X}")).collect::<String>() + "\n";
    let o = mbus(&["decode", "--key", "11111111111111111111111111111111"], line.as_bytes());
    let text = stdout(&o);
    assert!(text.contains("  volume — 1.000 m³\n"), "{text}");
    assert!(text.contains("  volume — 999.999 m³  (unprotected)\n"), "{text}");
    let o = mbus(&["decode", "--key", "11111111111111111111111111111111", "--json"], line.as_bytes());
    let json = stdout(&o);
    assert!(json.contains(r#""value":1.000,"unit":"m3","authenticity":"encrypted""#), "{json}");
    assert!(json.contains(r#""value":999.999,"unit":"m3","authenticity":"none""#), "{json}");
}

#[test]
fn fragments_on_consecutive_lines_become_one_telegram() {
    // OMS Annex N N.3, three fragments; the key on the command line.
    let n3 = include_str!("fragment.rs");
    let frames: Vec<&str> = n3
        .lines()
        .skip_while(|l| !l.starts_with("const N3"))
        .skip(1)
        .take(3)
        .map(|l| l.trim().trim_matches(|c| c == '"' || c == ','))
        .collect();
    let input = frames.join("\n");
    let o = mbus(&["decode", "--key", "000102030405060708090A0B0C0D0E0F", "--json"], input.as_bytes());
    let json = stdout(&o);
    assert_eq!(json.lines().count(), 1, "{json}");
    assert!(json.contains(r#""authenticity":"authenticated","counter":2739"#), "{json}");
}

#[test]
fn a_stick_stream_on_stdin() {
    let bytes = [
        0xA5u8, 0xC2, 0x03, 0x19, 0x44, 0x24, 0x23, 0x85, 0x07, 0x60, 0x14, 0x40, 0x18, 0xA1, 0x51, 0x49,
        0x00, 0x13, 0x53, 0x55, 0xB8, 0x53, 0x18, 0x92, 0xDF, 0x2B, 0x27, 0x37, 0x34, 0x56, 0x60, 0xEB,
    ];
    let o = mbus(&["listen", "-", "--stick", "im871a"], &bytes);
    assert!(o.status.success(), "{o:?}");
    // CI A1 is not decoded, but the meter and the signal still are.
    let out = stdout(&o);
    assert!(out.contains("HYD 14600785 pressure v64 · -80 dBm"), "{out}");
    assert!(out.contains("CI A1 not decoded"), "{out}");
}

/// A simulated TCP gateway in front of meter 12345678 at primary 1, sending `telegrams`.
fn gateway(telegrams: u8) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut bus = bus::Bus::new(&[12_345_678]);
        bus.meters[0].telegrams = telegrams;
        let mut buf = [0u8; 64];
        let mut pending = Vec::new();
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            pending.extend_from_slice(&buf[..n]);
            if let Ok(Some((_, len))) = mbus_kit::wired::Frame::parse(&pending) {
                let reply = bus.send(&pending[..len]);
                pending.drain(..len);
                stream.write_all(&reply).unwrap();
            }
        }
    });
    (addr, handle)
}

#[test]
fn read_a_meter_through_a_tcp_gateway() {
    // One command from address to records, here against a simulated gateway.
    let (addr, gateway) = gateway(1);
    let o = mbus(&["read", &format!("tcp:{addr}"), "1", "--json"], b"");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let json = stdout(&o);
    assert!(json.contains(r#""meter":{"manufacturer":"KAM","id":"12345678""#), "{json}");
    gateway.join().unwrap();
}

// An incomplete readout is printed, but never a success.
#[test]
fn an_incomplete_readout_fails_after_printing_what_was_read() {
    // 20 telegrams, the default limit is 16.
    let (addr, gateway) = gateway(20);
    let o = mbus(&["read", &format!("tcp:{addr}"), "1", "--json"], b"");
    assert_eq!(o.status.code(), Some(1));
    let json = stdout(&o);
    assert_eq!(json.lines().filter(|l| l.starts_with(r#"{"meter""#)).count(), 16, "{json}");
    let last = json.lines().last().unwrap();
    assert!(
        last.starts_with(r#"{"error":"incomplete readout after 16 telegram(s): telegram limit reached"#),
        "{last}"
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("incomplete readout"));
    gateway.join().unwrap();
    let o = mbus(&["read", "tcp:127.0.0.1:1", "251"], b"");
    assert_eq!(o.status.code(), Some(2), "251 is refused before connecting");
    assert!(String::from_utf8_lossy(&o.stderr).contains("not a primary address (0–250)"));
}

#[test]
fn usage_errors_say_what_is_wrong() {
    let o = mbus(&["listen", "-"], b"");
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("which stick?"));
    // A rejected key is not echoed back.
    let o = mbus(&["decode", "--key", "0102030405060708090A0B0C0D0E0F1"], b"");
    assert_eq!(o.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&o.stderr).contains("0102030405"));
    let o = mbus(&["--version"], b"");
    assert!(stdout(&o).starts_with("mbus "));
    let o = mbus(&["decode", "--json"], b"0102\n");
    assert!(stdout(&o).starts_with(r#"{"error":"#), "{}", stdout(&o));
}

#[test]
fn decode_streams_line_by_line() {
    // Each telegram comes out while stdin is still open, so the
    // tool never holds the whole input.
    use std::io::BufRead;
    let mut child = Command::new(env!("CARGO_BIN_EXE_mbus"))
        .args(["decode", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    for _ in 0..3 {
        stdin.write_all(b"68 03 03 68 08 01 78 81 16\n").unwrap();
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        assert!(line.starts_with(r#"{"meter":null,"ci":"78""#), "{line}");
    }
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn a_reader_that_stops_early_is_no_error() {
    // `mbus decode … | head -1`: the pipe closes, the tool ends quietly.
    let mut child = Command::new(env!("CARGO_BIN_EXE_mbus"))
        .arg("decode")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let mut stdin = child.stdin.take().unwrap();
    for _ in 0..1000 {
        if stdin.write_all(b"68 03 03 68 08 01 78 81 16\n").is_err() {
            break;
        }
    }
    drop(stdin);
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success(), "{o:?}");
    assert!(!String::from_utf8_lossy(&o.stderr).contains("panicked"));
}

#[test]
fn a_layout_from_another_meter_does_not_expand_a_compact_frame() {
    // Independent review 2026-12-22: a plaintext frame from XYZ 11111111 whose layout
    // collides with KAM 12345678's signature must not rewrite KAM's encrypted compact frame.
    let input = "format stripped\nkey 42424242424242424242424242424242\n\
        15443A631111111101077884F1E4B48F001400000000\n\
        1B442D2C7856341201078D200100000020102A613718CE16EB402C7B\n";
    let o = mbus(&["decode"], input.as_bytes());
    let out = stdout(&o);
    assert!(!out.contains("1234.56"), "{out}");
    assert!(out.contains("compact frame"), "{out}");
}

#[test]
fn lorawan_uplinks_from_a_network_server_and_raw_frames() {
    let key = "000102030405060708090A0B0C0D0E0F";
    // TR06 A.5 as a ChirpStack event, the meter learnt from A.3 of the same DevEUI.
    let events = concat!(
        r#"{"deviceInfo":{"devEui":"0011223344556677"},"fPort":22,"data":"cnhWNBKTRAoHAQAIgARtLQmYJgH9/QJkDP0QeFY0Eg=="}"#,
        "\n",
        r#"{"deviceInfo":{"devEui":"0011223344556677"},"fPort":20,"data":"egIAIIW2SRc+EZ5bzs9//Q/O6v3mytYv9x7AC/m/eAyu9Fv18w=="}"#,
        "\n",
        r#"{"end_device_ids":{"dev_eui":"0011\"};rm"},"uplink_message":{"f_port":20,"frm_payload":"egIAIA=="}}"#,
        "\n",
    );
    let o = mbus(&["decode", "--key", key, "--json"], events.as_bytes());
    let out = stdout(&o);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(
        lines[0].contains(r#""message":"SND-IR""#) && lines[0].contains(r#""meter_from":"uplink""#),
        "{out}"
    );
    assert!(
        lines[1].contains(r#""meter_from":"stored""#) && lines[1].contains(r#""value":23456.789"#),
        "{out}"
    );
    // A hostile DevEUI is dropped, and the output stays one valid object.
    assert!(!lines[2].contains("rm") && lines[2].starts_with('{') && lines[2].ends_with('}'), "{out}");

    // Raw frames with the session keys; an FPort outside TR06 Table 4 is one error line.
    let frames = "404D3C2B1A80020014D2F08BF1F481F1471D27CDF06A697EEAD7E434013E0DF1ED5BDB1310781DEA72A5A6331A1F1569BC2A\n";
    let o = mbus(
        &[
            "decode",
            "--nwkskey",
            "00112233445566778899AABBCCDDEEFF",
            "--appskey",
            "30313233343536373839414243444546",
            "--meter",
            "QDS-12345678-0A-07",
            "--key",
            key,
        ],
        frames.as_bytes(),
    );
    let out = stdout(&o);
    assert!(out.contains("DevAddr 1A2B3C4D FCnt 2") && out.contains("volume — 23456.789 m³"), "{out}");
    let o = mbus(&["decode", "--fport", "0x70"], b"7A02002085\n");
    assert_eq!(stdout(&o).trim(), "error: FPort 112 (0x70) carries no OMS message in this direction");
}

#[test]
fn interleaved_fragments_of_two_meters_are_joined_per_meter() {
    // OMS Annex N N.3 (mode 7) and N.5 (mode 10): two meters, fragments alternating.
    let n3 = [
        "3908496A78563412010714648E80113A63665544330A319009017865D438B30A000056007A050050071030539A7C63ABDB1CBCA6D43CB02D762A1E1626FEEF0E8E95",
        "3908496A78563412010714648E80123A63665544330A3190020240C4E9B390278E41A48BAD1438BDE38D4D116630215F5DEFF6392B6BE31A9FC812757BE805B4B186",
        "3B08496A78563412010763428E80133A63665544330A31900A0304BE41AF47ED4C9CC11A7806CC3E0457C725B4B2CD8C9BE7FEF078777187CCEF8E2AF51CC7299583EF7AC7F2",
    ];
    let n5 = [
        "3808A73D785634120107609E8E80113A63665544330A3190050170401E8C5C007A0500492A1001B30A000002B12BDDB947A6B89CF8F54DE4BFC89CF83612082060",
        "3908A73D7856341201075B0D8E80123A63665544330A319002024085E9E0290B675FE6DB08EE8B55812989108B08876B131CEF2145AC232C9CE243505181F012DEBE",
        "3608A73D78563412010718098E80133A63665544330A3190020300948399C52AB98A7EC51DB7CDC02F51E17AAB87D99EC6B259D28BE41370F8741B9D99274E",
    ];
    let input: String = n3.into_iter().zip(n5).flat_map(|(a, b)| [a, "\n", b, "\n"]).collect();
    let o = mbus(&["decode", "--key", "000102030405060708090A0B0C0D0E0F", "--json"], input.as_bytes());
    let out = stdout(&o);
    let joined: Vec<&str> = out.lines().filter(|l| l.contains(r#""authenticity":"authenticated""#)).collect();
    assert_eq!(joined.len(), 2, "{out}\n{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn a_second_installation_request_rebinds_the_device() {
    // TR06 A.3 as QDS 12345678, then again as QDS 87654321, then A.5 (short header).
    let events = concat!(
        r#"{"deviceInfo":{"devEui":"0011223344556677"},"fPort":22,"data":"cnhWNBKTRAoHAQAIgARtLQmYJgH9/QJkDP0QeFY0Eg=="}"#,
        "\n",
        r#"{"deviceInfo":{"devEui":"0011223344556677"},"fPort":22,"data":"ciFDZYeTRAoHAQAIgARtLQmYJgH9/QJkDP0QeFY0Eg=="}"#,
        "\n",
        r#"{"deviceInfo":{"devEui":"0011223344556677"},"fPort":20,"data":"egIAIIW2SRc+EZ5bzs9//Q/O6v3mytYv9x7AC/m/eAyu9Fv18w=="}"#,
        "\n",
    );
    let o = mbus(&["decode", "--json"], events.as_bytes());
    let out = stdout(&o);
    let last = out.lines().last().unwrap_or_default();
    assert!(last.contains(r#""id":"87654321""#) && last.contains(r#""meter_from":"stored""#), "{out}");
}
