//! `mbus`: decode, read, search and listen to M-Bus and wireless M-Bus meters.
//!
//! ```text
//! cargo install mbus-kit --features cli
//! mbus decode captures.hex --key 0102…0F11 --json
//! mbus read /dev/ttyUSB0 5
//! mbus search /dev/ttyUSB0
//! mbus listen /dev/ttyUSB0 --stick im871a --mode t1 --key 0102…0F11
//! ```

use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::Duration;

use mbus_kit::app::Authenticity;
use mbus_kit::compact::{Format as Layout, FormatCache};
use mbus_kit::fragment::Reassembly;
use mbus_kit::json::{Json, JsonAddress, JsonString, Lorawan};
use mbus_kit::lorawan::{self, Direction, Session};
use mbus_kit::master::{Baud, Heard, Outcome, Readout, SecondaryAddress, Target};
use mbus_kit::oms::Key;
use mbus_kit::serial::{Bus, Error};
use mbus_kit::stick::{LinkMode, Message, Receiver, Stick};
use mbus_kit::wired::Frame;
use mbus_kit::wireless::{self, Format};
use mbus_kit::{Address, Application, Body, Header};
use std::collections::HashMap;

/// `println!` that ends the process quietly when the reader has gone (`mbus … | head`),
/// and with exit code 1 when stdout fails otherwise.
macro_rules! out {
    ($($arg:tt)*) => {{
        let mut stdout = io::stdout().lock();
        if let Err(e) = writeln!(stdout, $($arg)*) {
            std::process::exit(i32::from(e.kind() != io::ErrorKind::BrokenPipe));
        }
    }};
}

const USAGE: &str = "\
mbus — M-Bus and wireless M-Bus meters

usage:
  mbus decode [FILE] [--key HEX]... [--format a|b|stripped] [--json]
              [--fport N] [--meter MAN-ID-VV-TT] [--nwkskey HEX --appskey HEX]
      hex telegrams, one per line (stdin without FILE); wired or wireless, detected;
      rtl-wmbus lines; `key …` and `format …` lines; compact frames and fragments joined.
      OMS over LoRaWAN: FRMPayloads on --fport, PHYPayloads with the session keys, or
      network-server uplink events (ChirpStack, TTN JSON lines); --meter is the address
      for short-header uplinks (learnt per DevEUI from installation requests)
  mbus read DEVICE ADDRESS [--baud 2400] [--key HEX]... [--json] [--no-stty]
      read a wired meter: ADDRESS is a primary address (0–250), an 8-digit ID, or
      an ID with wildcards (1234FFFF); DEVICE is a serial device or tcp:HOST:PORT
  mbus search DEVICE [--baud …] [--json] [--no-stty]
      find every meter on the bus by secondary address
  mbus listen DEVICE --stick im871a|iu891a|amb8465 [--mode t1|c1|c1t1|s1]
              [--key HEX]... [--json] [--setup] [--no-stty]
      receive radio telegrams through a stick (DEVICE `-`: a recorded stream on stdin);
      --setup prepares an Amber stick once (writes its flash)

The serial device is configured with stty (8E1 for M-Bus, 8N1 for sticks) unless
--no-stty is given.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(msg)) => {
            eprintln!("mbus: {msg}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Run(msg)) => {
            eprintln!("mbus: {msg}");
            ExitCode::FAILURE
        }
    }
}

enum Failure {
    Usage(String),
    Run(String),
}

impl<E: std::fmt::Display> From<E> for Failure {
    fn from(e: E) -> Self {
        Self::Run(e.to_string())
    }
}

/// Command-line options shared by every command.
#[derive(Default)]
struct Options {
    positional: Vec<String>,
    keys: Vec<Key>,
    json: bool,
    stty: bool,
    setup: bool,
    baud: Option<Baud>,
    format: Option<Format>,
    stick: Option<Stick>,
    mode: Option<LinkMode>,
    fport: Option<u8>,
    meter: Option<Address>,
    nwk_s_key: Option<Key>,
    app_s_key: Option<Key>,
}

fn options(args: &[String]) -> Result<Options, Failure> {
    let usage = |m: String| Failure::Usage(m);
    let mut o = Options { stty: true, ..Options::default() };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or_else(|| usage(format!("{name} needs a value")));
        match a.as_str() {
            "--json" => o.json = true,
            "--no-stty" => o.stty = false,
            "--setup" => o.setup = true,
            "--key" => {
                let v = value("--key")?;
                o.keys.push(Key::from_hex(&v).ok_or_else(|| usage("a key is 32 hex digits".into()))?);
            }
            "--fport" => {
                let v = value("--fport")?;
                let n = match v.strip_prefix("0x") {
                    Some(h) => u8::from_str_radix(h, 16).ok(),
                    None => v.parse().ok(),
                };
                o.fport = Some(n.ok_or_else(|| usage(format!("--fport takes 0–255 or 0x00–0xFF, not {v}")))?);
            }
            "--meter" => {
                o.meter = Some(value("--meter")?.parse().map_err(|e| usage(format!("--meter: {e}")))?)
            }
            "--nwkskey" => {
                o.nwk_s_key = Some(
                    Key::from_hex(&value("--nwkskey")?)
                        .ok_or_else(|| usage("a key is 32 hex digits".into()))?,
                );
            }
            "--appskey" => {
                o.app_s_key = Some(
                    Key::from_hex(&value("--appskey")?)
                        .ok_or_else(|| usage("a key is 32 hex digits".into()))?,
                );
            }
            "--baud" => {
                let v = value("--baud")?;
                let n: u32 =
                    v.parse().map_err(|_| usage(format!("--baud takes bits per second, not {v}")))?;
                o.baud = Some(Baud::try_from(n).map_err(|e| usage(e.to_string()))?);
            }
            "--format" => {
                o.format = Some(
                    parse_format(&value("--format")?).ok_or_else(|| usage("--format a|b|stripped".into()))?,
                )
            }
            "--stick" => {
                o.stick = Some(match value("--stick")?.as_str() {
                    "im871a" | "im170a" => Stick::Im871a,
                    "iu891a" | "im891a" | "iu893a" => Stick::Iu891a,
                    "amb8465" | "amb8665" | "amber" => Stick::Amb8465,
                    other => return Err(usage(format!("unknown stick {other}"))),
                });
            }
            "--mode" => {
                o.mode = Some(match value("--mode")?.to_ascii_lowercase().as_str() {
                    "s1" => LinkMode::S1,
                    "t1" => LinkMode::T1,
                    "c1" => LinkMode::C1,
                    "c1t1" | "ct" | "c1+t1" => LinkMode::C1T1,
                    other => return Err(usage(format!("unknown mode {other}"))),
                });
            }
            flag if flag.starts_with("--") => return Err(usage(format!("unknown option {flag}"))),
            other => o.positional.push(other.to_owned()),
        }
    }
    Ok(o)
}

fn parse_format(f: &str) -> Option<Format> {
    match f {
        "a" | "A" => Some(Format::A),
        "b" | "B" => Some(Format::B),
        "stripped" => Some(Format::Stripped),
        _ => None,
    }
}

fn run(args: &[String]) -> Result<(), Failure> {
    let (cmd, rest) = args.split_first().ok_or_else(|| Failure::Usage("no command".into()))?;
    let o = options(rest)?;
    match cmd.as_str() {
        "decode" => decode(&o),
        "read" => read(&o),
        "search" => search(&o),
        "listen" => listen(&o),
        "help" | "-h" | "--help" => {
            out!("{USAGE}");
            Ok(())
        }
        "--version" | "version" => {
            out!("mbus {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        other => Err(Failure::Usage(format!("unknown command {other}"))),
    }
}

// ---- output

/// What a telegram passes through: keys, learnt layouts, the output style.
struct Ctx {
    keys: Vec<Key>,
    /// Compact-frame layouts per meter and per protection of the frame they came from: a
    /// compact frame is only expanded with a layout at least as protected as itself.
    formats: HashMap<(Option<Address>, u8), FormatCache<8, 255>>,
    /// AFL reassembly per sender (`None`: wired, where the fragments do not say). Its
    /// 16 KiB buffer lives as long as the process: one per meter that fragments.
    fragments: HashMap<Option<Address>, Reassembly<'static>>,
    json: bool,
    rssi: Option<i16>,
    /// LoRaWAN: the fields of the uplink being handled.
    lorawan: Option<Lorawan>,
    /// LoRaWAN: the M-Bus address per device (DevEUI, or DevAddr for raw frames), from
    /// long-header uplinks (TR06 §4.3).
    meters: HashMap<Device, Address>,
    meter: Option<Address>,
    session: Option<Session>,
    fport: Option<u8>,
}

impl Ctx {
    fn new(o: &Options) -> Self {
        let session = match (&o.nwk_s_key, &o.app_s_key) {
            (Some(n), Some(a)) => Some(Session::new(n.clone(), a.clone())),
            _ => None,
        };
        Self {
            keys: o.keys.clone(),
            formats: HashMap::new(),
            fragments: HashMap::new(),
            json: o.json,
            rssi: None,
            lorawan: None,
            meters: HashMap::new(),
            meter: o.meter,
            session,
            fport: o.fport,
        }
    }
}

/// A LoRaWAN device: its EUI from a network server, or its address in a raw frame.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Device {
    Eui(u64),
    Addr(u32),
}

/// How strongly a telegram is protected, for comparing layouts with compact frames.
const fn rank(a: Authenticity) -> u8 {
    match a {
        Authenticity::None => 0,
        Authenticity::Encrypted => 1,
        Authenticity::Authenticated { .. } => 2,
    }
}

/// Decrypt with every key until one opens it.
fn decrypt<'o>(e: &mbus_kit::app::Encrypted<'_>, keys: &[Key], out: &'o mut [u8]) -> Option<Application<'o>> {
    let mut found = None;
    for key in keys {
        if e.decrypt(key, &mut *out).is_ok() {
            found = Some(key);
            break;
        }
    }
    e.decrypt(found?, out).ok()
}

/// Decrypt, join, expand and print one application.
fn handle(app: &Application<'_>, ctx: &mut Ctx, join: bool) {
    match &app.body {
        Body::Encrypted(e) => {
            let mut plain = vec![0u8; 2 * e.data.len() + 17]; // a mode-10 tail may need room behind
            let keys = ctx.keys.clone();
            if let Some(inner) = decrypt(e, &keys, &mut plain) {
                return handle(&inner, ctx, join);
            }
            if !ctx.keys.is_empty() && !ctx.json {
                out!("  no key opens it ({:?})", e.security);
            }
            show(app, ctx);
        }
        Body::Fragment(_) if join => {
            // One reassembly per sender, so interleaved meters do not break each other.
            let sender = app.meter();
            let mut f =
                ctx.fragments.remove(&sender).unwrap_or_else(|| Reassembly::new(Vec::leak(vec![0; 16_384])));
            match f.push(app) {
                Ok(Some(message)) => handle(&message, ctx, false),
                Ok(None) => {
                    if !ctx.json {
                        out!("  fragment {} (waiting for more)", app.afl.map_or(0, |a| a.fragment_id()));
                    }
                }
                Err(e) => eprintln!("mbus: fragment: {e}"),
            }
            ctx.fragments.insert(sender, f);
        }
        Body::Compact(_) => {
            let mut out = [0u8; 600];
            let mut result = Err(mbus_kit::Error::UnsupportedCi(app.ci));
            for r in (rank(app.authenticity)..=2).rev() {
                if let Some(cache) = ctx.formats.get(&(app.meter(), r)) {
                    result = app.expand(cache, &mut out);
                    if result.is_ok() {
                        break;
                    }
                }
            }
            match result {
                Ok(full) => show(&full, ctx),
                Err(e) => {
                    if !ctx.json {
                        out!("  compact frame: {e} (a full frame of this meter teaches the layout)");
                    }
                    show(app, ctx);
                }
            }
        }
        Body::Format(layout) => {
            ctx.formats.entry((app.meter(), rank(app.authenticity))).or_default().insert(layout);
            show(app, ctx);
        }
        Body::Records(records) => {
            let mut layout = [0u8; 255];
            if let Some(l) = Layout::of(records, &mut layout) {
                ctx.formats.entry((app.meter(), rank(app.authenticity))).or_default().insert(&l);
            }
            show(app, ctx);
        }
        _ => show(app, ctx),
    }
}

fn show(app: &Application<'_>, ctx: &Ctx) {
    if ctx.json {
        out!("{}", Json::new(app).rssi(ctx.rssi).lorawan(ctx.lorawan));
        return;
    }
    if let Some(l) = &ctx.lorawan {
        out!("{}", lorawan_line(l));
    }
    let mut line = String::new();
    if let Some(m) = app.meter() {
        line.push_str(&m.to_string());
    }
    if let Some(dbm) = ctx.rssi {
        line.push_str(&format!(" · {dbm} dBm"));
    }
    match app.header {
        Header::Long(h) => line.push_str(&format!(" · access {}", h.short.access_number)),
        Header::Short(s) => line.push_str(&format!(" · access {}", s.access_number)),
        Header::None => {}
    }
    line.push_str(match app.authenticity {
        Authenticity::None => " · not authenticated",
        Authenticity::Encrypted => " · decrypted, not authenticated",
        Authenticity::Authenticated { .. } => " · authenticated",
    });
    if let Authenticity::Authenticated { counter } = app.authenticity {
        line.push_str(&format!(" (counter {counter})"));
    }
    out!("{}", line.trim_start_matches(" · "));
    match &app.body {
        Body::Records(records) => {
            let mut records = records.clone();
            for r in records.by_ref() {
                match r {
                    Ok(r)
                        if app.authenticity != Authenticity::None && r.authenticity == Authenticity::None =>
                    {
                        out!("  {r}  (unprotected)");
                    }
                    Ok(r) => out!("  {r}"),
                    Err(e) => out!("  record error: {e}"),
                }
            }
            if let Some(m) = records.manufacturer_data().filter(|m| !m.is_empty()) {
                let unprotected = app.authenticity != Authenticity::None
                    && records.manufacturer_authenticity() == Authenticity::None;
                out!("  manufacturer data: {m:02X?}{}", if unprotected { "  (unprotected)" } else { "" });
            }
        }
        Body::Encrypted(e) => {
            out!("  encrypted · {:?} · {} bytes (pass --key)", e.security, e.data.len())
        }
        Body::Compact(c) => out!("  compact frame · signature {:04X}", c.signature),
        Body::Format(f) => out!("  format frame · signature {:04X} (remembered)", f.signature),
        Body::Fragment(d) => out!("  fragment · {} bytes", d.len()),
        Body::ApplicationError(b) => out!("  application error {b:02X?}"),
        Body::Alarm(b) => out!("  alarm {b:02X?}"),
        Body::Unsupported(b) => out!("  CI {:02X} not decoded · {} bytes", app.ci, b.len()),
        Body::Empty => out!("  no application data"),
        _ => out!("  (not shown by this version)"),
    }
}

// ---- decode

fn decode(o: &Options) -> Result<(), Failure> {
    let input: Box<dyn BufRead> = match o.positional.first() {
        Some(path) if path != "-" => Box::new(io::BufReader::new(std::fs::File::open(path)?)),
        _ => Box::new(io::BufReader::new(io::stdin())),
    };
    let mut ctx = Ctx::new(o);
    let mut format = o.format;
    for line in input.lines() {
        let line = line?;
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with(['=', '!']) {
            continue;
        }
        if let Some(f) = line.strip_prefix("format ") {
            format = parse_format(f.trim());
            continue;
        }
        if let Some(k) = line.strip_prefix("key ") {
            ctx.keys.push(Key::from_hex(k.trim()).ok_or("a key line needs 32 hex digits")?);
            continue;
        }
        if let Some(directive) = lorawan_directive(line, &mut ctx)? {
            if directive {
                continue;
            }
        }
        if line.starts_with('{') {
            if let Err(e) = decode_event(line, &mut ctx) {
                report(&e, &ctx);
            }
            continue;
        }
        // rtl-wmbus: MODE;CRC_OK;3OUTOF6_OK;TIME;RSSI;RSSI;ID;0x<frame without CRCs>
        let (hex, this_format) = match line.rsplit_once(';') {
            Some((meta, frame)) if meta.split(';').nth(1) == Some("1") => {
                (frame.trim().trim_start_matches("0x").to_owned(), Some(Format::Stripped))
            }
            Some(_) => continue,
            None => (line.to_owned(), format),
        };
        let digits: String = hex.chars().filter(char::is_ascii_hexdigit).collect();
        if digits.len() % 2 != 0 {
            eprintln!("mbus: odd number of hex digits: {line}");
            continue;
        }
        let bytes: Vec<u8> = (0..digits.len() / 2)
            .filter_map(|i| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).ok())
            .collect();
        let result = if ctx.session.is_some() {
            decode_phy(&bytes, &mut ctx)
        } else if let Some(fport) = ctx.fport {
            let port = lorawan::Port::uplink(fport).or_else(|_| lorawan::Port::downlink(fport));
            port.and_then(|port| decode_lorawan(&bytes, Lorawan::new(port), &mut ctx))
        } else {
            decode_one(&bytes, this_format, &mut ctx)
        };
        if let Err(e) = result {
            report(&e, &ctx);
        }
        if !ctx.json {
            out!();
        }
    }
    Ok(())
}

fn report(e: &mbus_kit::Error, ctx: &Ctx) {
    if ctx.json {
        out!("{{\"error\":{}}}", JsonString(&e.to_string()));
    } else {
        out!("error: {e}");
    }
}

// ---- LoRaWAN (OMS TR06)

/// `nwkskey …`, `appskey …`, `meter …` and `fport …` lines: `Some(true)` when consumed.
fn lorawan_directive(line: &str, ctx: &mut Ctx) -> Result<Option<bool>, Failure> {
    let Some((word, value)) = line.split_once(' ') else { return Ok(None) };
    let value = value.trim();
    let key =
        || Key::from_hex(value).ok_or_else(|| Failure::Run(format!("a {word} line needs 32 hex digits")));
    match word {
        "nwkskey" | "appskey" => {
            let k = key()?;
            let (n, a) = match ctx.session.take() {
                Some(s) => (s.nwk_s_key, s.app_s_key),
                None => (Key::new([0; 16]), Key::new([0; 16])),
            };
            ctx.session = Some(if word == "nwkskey" { Session::new(k, a) } else { Session::new(n, k) });
        }
        "meter" => ctx.meter = Some(value.parse().map_err(|e| Failure::Run(format!("meter line: {e}")))?),
        "fport" => {
            let n = value
                .strip_prefix("0x")
                .map_or_else(|| value.parse().ok(), |h| u8::from_str_radix(h, 16).ok());
            ctx.fport = Some(n.ok_or_else(|| Failure::Run(format!("fport line: {value} is not 0–255")))?);
        }
        _ => return Ok(None),
    }
    Ok(Some(true))
}

/// A PHYPayload opened with the session keys (FCnt high half 0).
fn decode_phy(bytes: &[u8], ctx: &mut Ctx) -> mbus_kit::Result<()> {
    let Some(session) = &ctx.session else { return Ok(()) };
    let mut out = [0u8; 256];
    let frame = session.open(bytes, 0, &mut out)?;
    let Some(fport) = frame.fport else {
        if !ctx.json {
            out!("LoRaWAN {:08X} FCnt {} · no payload (MAC commands only)", frame.dev_addr, frame.fcnt);
        }
        return Ok(());
    };
    let port = lorawan::Port::new(fport, frame.direction)?;
    let info = Lorawan { port, dev_eui: None, dev_addr: Some(frame.dev_addr), fcnt: Some(frame.fcnt) };
    decode_lorawan(frame.payload, info, ctx)
}

/// An FRMPayload on an OMS port.
fn decode_lorawan(payload: &[u8], info: Lorawan, ctx: &mut Ctx) -> mbus_kit::Result<()> {
    if payload.is_empty() {
        if ctx.json {
            out!(
                "{{\"lorawan\":{{\"fport\":{},\"message\":\"{}\"}},\"body\":\"none\"}}",
                info.port.fport,
                info.port.message
            );
        } else {
            out!("{} · no payload", lorawan_line(&info));
        }
        return Ok(());
    }
    let device = info.dev_eui.map(Device::Eui).or(info.dev_addr.map(Device::Addr));
    let stored = device.and_then(|d| ctx.meters.get(&d).copied()).or(ctx.meter);
    let app = lorawan::parse(payload, stored)?;
    if let (Header::Long(l), Some(d)) = (app.header, device) {
        ctx.meters.insert(d, l.address);
    }
    ctx.lorawan = Some(info);
    handle(&app, ctx, true);
    ctx.lorawan = None;
    Ok(())
}

fn lorawan_line(l: &Lorawan) -> String {
    let mut line = format!("LoRaWAN FPort 0x{:02X} {}", l.port.fport, l.port.message);
    match (l.port.access(), l.port.latency()) {
        (Some(lorawan::Access::None), _) => line.push_str(" · application not reachable"),
        (Some(lorawan::Access::ClassAB), _) => line.push_str(" · class A/B"),
        (Some(lorawan::Access::ClassC), _) => line.push_str(" · class C"),
        (None, Some(lorawan::Latency::Fast)) => line.push_str(" · fast reply"),
        (None, _) => line.push_str(" · downlink"),
    }
    if let Some(eui) = l.dev_eui {
        line.push_str(&format!(" · DevEUI {eui:016X}"));
    }
    if let (Some(a), Some(n)) = (l.dev_addr, l.fcnt) {
        line.push_str(&format!(" · DevAddr {a:08X} FCnt {n}"));
    }
    line
}

/// A network server's uplink event, one JSON object per line: ChirpStack v4 (`fPort`,
/// `data`, `deviceInfo.devEui`), ChirpStack v3 (`devEUI`) or The Things Stack v3
/// (`f_port`, `frm_payload`, `dev_eui`). Events without a payload (joins, status) are
/// skipped. A field lookup, not a JSON parser: the first occurrence of each name counts.
fn decode_event(line: &str, ctx: &mut Ctx) -> mbus_kit::Result<()> {
    let field = |names: &[&str]| names.iter().find_map(|n| json_field(line, n));
    let (Some(fport), Some(data)) = (field(&["fPort", "f_port"]), field(&["data", "frm_payload"])) else {
        return Ok(());
    };
    let fport: u8 = fport.parse().map_err(|_| mbus_kit::Error::InvalidLength)?;
    let payload = base64(data).ok_or(mbus_kit::Error::InvalidLength)?;
    let dev_eui = field(&["devEui", "dev_eui", "devEUI"]).and_then(|e| {
        if e.len() == 16 && e.bytes().all(|b| b.is_ascii_hexdigit()) {
            u64::from_str_radix(e, 16).ok()
        } else {
            base64(e).and_then(|b| <[u8; 8]>::try_from(b).ok()).map(u64::from_be_bytes)
        }
    });
    let port = lorawan::Port::new(fport, Direction::Up)?;
    decode_lorawan(&payload, Lorawan { port, dev_eui, dev_addr: None, fcnt: None }, ctx)
}

/// The text of `"name": "value"` or `"name": 123` in a JSON line (no escapes: base64,
/// hex and numbers have none).
fn json_field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let at = line.find(&format!("\"{name}\""))? + name.len() + 2;
    let rest = line.get(at..)?.trim_start().strip_prefix(':')?.trim_start();
    match rest.strip_prefix('"') {
        Some(s) => s.split('"').next(),
        None => rest.get(..rest.find(|c: char| !c.is_ascii_digit())?).filter(|n| !n.is_empty()),
    }
}

/// Standard base64 (RFC 4648 §4), padding optional.
fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes().take_while(|&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn decode_one(bytes: &[u8], format: Option<Format>, ctx: &mut Ctx) -> mbus_kit::Result<()> {
    let wired = matches!(bytes, [0x68, _, _, 0x68, ..] | [0x10, ..] | [0xE5]);
    if wired && format.is_none() {
        let Some((frame, _)) = Frame::parse(bytes)? else { return Err(mbus_kit::Error::UnexpectedEnd) };
        let Frame::Long { ci, data, .. } = frame else {
            if !ctx.json {
                out!("{frame:?}");
            }
            return Ok(());
        };
        handle(&Application::parse(ci, data)?, ctx, true);
        return Ok(());
    }
    let formats: &[Format] = match &format {
        Some(f) => std::slice::from_ref(f),
        None => &[Format::A, Format::Stripped, Format::B],
    };
    let mut last = mbus_kit::Error::UnexpectedEnd;
    for &f in formats {
        let mut buf = [0u8; 600];
        match wireless::decode(bytes, f, &mut buf) {
            Ok(Some((frame, _))) => {
                handle(&frame.application()?, ctx, true);
                return Ok(());
            }
            Ok(None) => last = mbus_kit::Error::UnexpectedEnd,
            Err(e) => last = e,
        }
    }
    Err(last)
}

// ---- wired

/// A serial device or a TCP gateway.
enum Port {
    Device(std::fs::File),
    Tcp(TcpStream),
}

impl Read for Port {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Device(f) => f.read(buf),
            // A socket reads 0 bytes only when the gateway closed it.
            Self::Tcp(s) => match s.read(buf)? {
                0 if !buf.is_empty() => {
                    Err(io::Error::new(ErrorKind::UnexpectedEof, "the gateway closed the connection"))
                }
                n => Ok(n),
            },
        }
    }
}

impl Write for Port {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Device(f) => f.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Device(f) => f.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

/// `stty` for 8E1 (M-Bus) or 8N1 (sticks), raw. M-Bus reads return at once (the driver
/// polls and times every reply itself); stick reads wait up to 100 ms.
fn stty(device: &str, baud: u32, even_parity: bool) -> Result<(), Failure> {
    let flag = if cfg!(target_os = "macos") { "-f" } else { "-F" };
    let parity: &[&str] = if even_parity { &["parenb", "-parodd"] } else { &["-parenb"] };
    let status = std::process::Command::new("stty")
        .arg(flag)
        .arg(device)
        .arg(baud.to_string())
        .args(["cs8", "-cstopb"])
        .args(parity)
        .args(["raw", "-echo", "min", "0", "time", if even_parity { "0" } else { "1" }])
        .status()
        .map_err(|e| format!("stty: {e} (configure the port yourself and pass --no-stty)"))?;
    if !status.success() {
        return Err(Failure::Run(format!("stty could not configure {device} (pass --no-stty to skip)")));
    }
    Ok(())
}

fn open_bus(o: &Options) -> Result<Bus<Port>, Failure> {
    let device = o.positional.first().ok_or_else(|| Failure::Usage("which device?".into()))?;
    let baud = o.baud.unwrap_or(Baud::B2400);
    let (port, slack) = if let Some(addr) = device.strip_prefix("tcp:") {
        let stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_millis(10)))?;
        (Port::Tcp(stream), 200)
    } else {
        if o.stty && cfg!(unix) {
            stty(device, baud.bits_per_second(), true)?;
        }
        (Port::Device(std::fs::OpenOptions::new().read(true).write(true).open(device)?), 50)
    };
    Ok(Bus::new(port, baud).slack(Duration::from_millis(slack)))
}

fn read(o: &Options) -> Result<(), Failure> {
    let what = o
        .positional
        .get(1)
        .ok_or_else(|| Failure::Usage("which address? (0–250, an 8-digit ID or 1234FFFF)".into()))?;
    let target = if what.len() <= 3 {
        let a = what.parse().ok().filter(|a: &u8| *a <= 250);
        Target::Primary(a.ok_or_else(|| Failure::Usage(format!("{what} is not a primary address (0–250)")))?)
    } else {
        let id = SecondaryAddress::pattern(what).filter(|_| what.len() == 8);
        Target::Secondary(
            id.ok_or_else(|| Failure::Usage(format!("{what} is not an 8-digit ID or pattern")))?,
        )
    };
    let mut bus = open_bus(o)?;
    let mut ctx = Ctx::new(o);
    let keys = ctx.keys.clone();
    let more_follows = |app: &Application<'_>| {
        let Body::Encrypted(e) = &app.body else { return None };
        let mut plain = vec![0u8; 2 * e.data.len() + 17]; // a mode-10 tail may need room behind
        let inner = decrypt(e, &keys, &mut plain)?;
        let mut records = inner.records()?;
        records.by_ref().try_for_each(|r| r.map(drop)).ok()?;
        Some(records.more_follows())
    };
    let (telegrams, incomplete) = match bus.run_readout_with(Readout::new(target), more_follows) {
        Ok(telegrams) => (telegrams, None),
        Err(Error::Incomplete { outcome, telegrams }) => (telegrams, Some(outcome)),
        Err(e) => return Err(e.into()),
    };
    for telegram in &telegrams {
        handle(&telegram.application()?, &mut ctx, true);
    }
    // What was read is printed, but an incomplete readout is never a success.
    let Some(outcome) = incomplete else { return Ok(()) };
    let msg = format!("incomplete readout after {} telegram(s): {outcome}", telegrams.len());
    let hint = hint(outcome);
    if o.json {
        match &hint {
            Some(h) => out!("{{\"error\":{},\"hint\":{}}}", JsonString(&msg), JsonString(h)),
            None => out!("{{\"error\":{}}}", JsonString(&msg)),
        }
    }
    Err(Failure::Run(match hint {
        Some(h) => format!("{msg}\nhint: {h}"),
        None => msg,
    }))
}

/// What an installer checks when a readout heard no valid reply.
fn hint(outcome: Outcome) -> Option<String> {
    let Outcome::NoReply { heard } = outcome else { return None };
    Some(match heard {
        Heard::OtherAddress(a) => {
            format!("a meter answers from primary address {a}: read that address, or fix the configured one")
        }
        Heard::Unexpected => "something other than a meter answered: a second master on the line, or a \
                              converter echoing the request"
            .into(),
        Heard::Garbled => "several meters answered at once (a shared primary address, or a pattern that \
                           matches more than one) or the line is noisy"
            .into(),
        Heard::Nothing => "nothing on the line: check power and wiring of meter and converter, the \
                           baud rate (--baud) and the address"
            .into(),
    })
}

fn search(o: &Options) -> Result<(), Failure> {
    let mut bus = open_bus(o)?;
    if !o.json {
        eprintln!("searching (every empty probe waits for the response timeout) …");
    }
    let found = bus.search()?;
    for meter in &found.meters {
        if o.json {
            out!("{{\"meter\":{}}}", JsonAddress(meter));
        } else {
            out!("{meter}");
        }
    }
    for id in &found.ambiguous {
        if o.json {
            out!("{{\"ambiguous\":{}}}", JsonString(&id.to_string()));
        } else {
            out!("{id}: several meters share this ID (use their fabrication numbers)");
        }
    }
    for id in &found.unreadable {
        if o.json {
            out!("{{\"unreadable\":{}}}", JsonString(&id.to_string()));
        } else {
            out!("{id}: a meter answers this selection but does not name itself");
        }
    }
    if !found.complete {
        eprintln!("mbus: the search gave up at its selection limit: is the line stuck?");
    }
    Ok(())
}

// ---- radio

fn listen(o: &Options) -> Result<(), Failure> {
    let stick = o.stick.ok_or_else(|| Failure::Usage("which stick? --stick im871a|iu891a|amb8465".into()))?;
    let mode = o.mode.unwrap_or(LinkMode::T1);
    let device = o.positional.first().map_or("-", String::as_str);
    let mut port: Box<dyn Read> = if device == "-" {
        Box::new(io::stdin())
    } else {
        if o.stty && cfg!(unix) {
            stty(device, stick.baud(), false)?;
        }
        let mut file = std::fs::OpenOptions::new().read(true).write(true).open(device)?;
        if o.setup {
            for command in stick.setup() {
                file.write_all(command.bytes())?;
                std::thread::sleep(Duration::from_millis(300));
            }
        }
        let listen =
            stick.listen(mode).ok_or_else(|| Failure::Run(format!("{stick:?} cannot receive {mode}")))?;
        file.write_all(listen.bytes())?;
        eprintln!("listening for {mode} on {device} ({stick:?}, {} Bd) …", stick.baud());
        Box::new(file)
    };
    let mut ctx = Ctx::new(o);
    let mut rx = Receiver::new(stick);
    let mut chunk = [0u8; 512];
    loop {
        let n = match port.read(&mut chunk) {
            Ok(0) if device == "-" => return Ok(()),
            Ok(n) => n,
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => 0,
            Err(e) => return Err(e.into()),
        };
        let mut rest = &chunk[..n];
        loop {
            let taken = rx.extend(rest);
            rest = &rest[taken..];
            while let Some(message) = rx.next_message() {
                match message {
                    Ok(Message::Telegram(t)) => {
                        let mut frame = [0u8; 600];
                        match wireless::decode(t.frame, Format::Stripped, &mut frame) {
                            Ok(Some((f, _))) => match f.application() {
                                Ok(app) => {
                                    ctx.rssi = t.rssi_dbm;
                                    handle(&app, &mut ctx, true);
                                }
                                Err(e) => eprintln!("mbus: {}: {e}", f.address),
                            },
                            Ok(None) => eprintln!("mbus: truncated telegram"),
                            Err(e) => eprintln!("mbus: telegram: {e}"),
                        }
                    }
                    Ok(Message::Response { group, id, payload }) => {
                        if !o.json {
                            eprintln!("stick: {group:02X}/{id:02X} {payload:02X?}");
                        }
                    }
                    Err(e) => eprintln!("stick: skipped ({e})"),
                }
            }
            if rest.is_empty() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_heard_gets_its_own_hint() {
        let hints: Vec<String> = [Heard::Nothing, Heard::Garbled, Heard::Unexpected, Heard::OtherAddress(6)]
            .into_iter()
            .map(|heard| hint(Outcome::NoReply { heard }).unwrap())
            .collect();
        for (i, h) in hints.iter().enumerate() {
            assert!(hints.iter().skip(i + 1).all(|o| o != h));
        }
        assert!(hints[3].contains("primary address 6"));
        assert_eq!(hint(Outcome::Complete), None);
    }
}
