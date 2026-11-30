//! The blocking serial driver (spec 005 US1, US4) against the simulated bus behind a
//! simulated converter: echo, line noise, replies split into small chunks, reads that
//! time out, and port errors.

mod bus;

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use mbus_kit::master::{Baud, Event, Heard, Outcome, Readout, Search, SecondaryAddress, Target};
use mbus_kit::serial::{Bus, Error};

/// A level converter in front of the simulated bus.
struct Converter {
    bus: bus::Bus,
    echo: bool,
    noise: Vec<u8>,
    chunk: usize,
    rx: VecDeque<u8>,
    fail: bool,
    /// Bytes before the echo (line switching noise).
    pre_echo: Vec<u8>,
    /// Replaces the meter's reply to a `REQ_UD2`.
    rewrite: Option<fn(Vec<u8>) -> Vec<u8>>,
}

impl Converter {
    fn new(ids: &[u32]) -> Self {
        Self {
            bus: bus::Bus::new(ids),
            echo: false,
            noise: Vec::new(),
            chunk: 64,
            rx: VecDeque::new(),
            fail: false,
            pre_echo: Vec::new(),
            rewrite: None,
        }
    }
}

impl Write for Converter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.fail {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "unplugged"));
        }
        if self.echo {
            self.rx.extend(&self.pre_echo);
            self.rx.extend(buf);
        }
        let mut reply = self.bus.send(buf);
        if let (Some(rewrite), [0x10, c, ..]) = (self.rewrite, buf) {
            if c & 0x4F == 0x4B {
                reply = rewrite(reply);
            }
        }
        if !reply.is_empty() {
            self.rx.extend(&self.noise);
        }
        self.rx.extend(reply);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Converter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.rx.is_empty() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "nothing"));
        }
        let n = buf.len().min(self.chunk).min(self.rx.len());
        for b in buf.iter_mut().take(n) {
            *b = self.rx.pop_front().unwrap();
        }
        Ok(n)
    }
}

/// The telegrams the state machine yields when fed directly (no port).
fn direct(ids: &[u32], telegrams: u8, target: Target) -> Vec<Vec<u8>> {
    let mut bus = bus::Bus::new(ids);
    bus.meters.iter_mut().for_each(|m| m.telegrams = telegrams);
    let mut readout = Readout::new(target);
    let mut out = Vec::new();
    while let Some(req) = readout.next_request() {
        let reply = bus.send(req.bytes());
        let event = if reply.is_empty() { readout.timeout(&[]) } else { readout.reply(&reply) };
        if let Event::Telegram(_) = event {
            out.push(reply);
        }
    }
    out
}

fn fast(c: Converter) -> Bus<Converter> {
    Bus::new(c, Baud::B38400).slack(Duration::ZERO)
}

#[test]
fn readout_through_echo_noise_and_chunks_equals_the_state_machine() {
    // SC-002 (005)
    let want = direct(&[12_345_678], 3, Target::Primary(1));
    assert_eq!(want.len(), 3);
    for (echo, noise, chunk) in
        [(false, vec![], 64), (true, vec![], 64), (true, vec![0x00, 0xFF], 1), (false, vec![0x16], 3)]
    {
        let mut c = Converter::new(&[12_345_678]);
        c.bus.meters[0].telegrams = 3;
        (c.echo, c.noise, c.chunk) = (echo, noise.clone(), chunk);
        let got = fast(c).readout(Target::Primary(1)).unwrap();
        let got: Vec<Vec<u8>> = got.iter().map(|t| t.bytes().to_vec()).collect();
        assert_eq!(got, want, "echo {echo}, noise {noise:02X?}, chunk {chunk}");
    }
}

#[test]
fn telegrams_decode_and_secondary_readout_selects() {
    let mut c = Converter::new(&[12_345_678, 87_654_321]);
    c.echo = true;
    let mut bus = fast(c);
    let target = Target::Secondary(SecondaryAddress::id(87_654_321).unwrap());
    let telegrams = bus.readout(target).unwrap();
    let app = telegrams[0].application().unwrap();
    assert_eq!(app.meter().unwrap().to_string(), "KAM 87654321 heat (outlet) v1");
    assert_eq!(app.records().unwrap().count(), 1);
}

#[test]
fn a_silent_meter_is_no_reply_after_the_retries_and_bounded_in_time() {
    let started = Instant::now();
    let mut bus = fast(Converter::new(&[]));
    assert!(matches!(
        bus.readout(Target::Primary(7)),
        Err(Error::Incomplete { outcome: Outcome::NoReply { heard: Heard::Nothing }, .. })
    ));
    // SND_NKE three times at 38400 Bd: 3 × (9 ms + 50 ms), plus scheduling.
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    assert_eq!(bus.into_inner().bus.log.len(), 3);
}

#[test]
fn port_errors_are_returned() {
    let mut c = Converter::new(&[12_345_678]);
    c.fail = true;
    let err = fast(c).readout(Target::Primary(1)).unwrap_err();
    assert!(matches!(&err, Error::Io(e) if e.kind() == io::ErrorKind::BrokenPipe), "{err}");
    assert_eq!(err.to_string(), "port: unplugged");
}

#[test]
fn search_finds_every_meter_through_the_converter() {
    // US4: two meters collide on the first digit, echo on. (Every empty probe waits the
    // full response timeout, as on a real bus: the collision depth sets the test time.)
    let ids = [12_345_678, 19_999_999, 87_654_321];
    let mut c = Converter::new(&ids);
    c.echo = true;
    let found = fast(c).search().unwrap();
    let mut got: Vec<String> = found.meters.iter().map(|a| a.id_number().unwrap().to_string()).collect();
    got.sort();
    assert_eq!(got, ["12345678", "19999999", "87654321"]);
    assert!(found.ambiguous.is_empty());
    assert!(found.complete);
}

#[test]
fn commands_are_acknowledged() {
    let mut bus = fast(Converter::new(&[12_345_678]));
    assert!(bus.command(&mbus_kit::master::link_reset(1)).unwrap());
    assert!(!bus.command(&mbus_kit::master::link_reset(9)).unwrap(), "nobody at 9");
    assert!(bus.command(&mbus_kit::master::link_reset(0xFF)).unwrap(), "broadcast is not answered");
}

#[test]
fn a_tcp_gateway_is_a_port_too() {
    // A real socket with a read timeout: the driver's timing over std::net, as against an
    // Ethernet M-Bus gateway.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let gateway = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut bus = bus::Bus::new(&[12_345_678]);
        bus.meters[0].telegrams = 2;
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
                // Deliver in two pieces, 5 ms apart.
                let (a, b) = reply.split_at(reply.len() / 2);
                stream.write_all(a).unwrap();
                std::thread::sleep(Duration::from_millis(5));
                stream.write_all(b).unwrap();
            }
        }
    });
    let stream = std::net::TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
    let mut bus = Bus::new(stream, Baud::B9600);
    let telegrams = bus.readout(Target::Primary(1)).unwrap();
    assert_eq!(telegrams.len(), 2);
    drop(bus);
    gateway.join().unwrap();
}

/// A converter that answers every request with random bytes (sometimes a valid E5).
struct Noise {
    x: u64,
    rx: VecDeque<u8>,
}

impl Write for Noise {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.x ^= self.x << 13;
        self.x ^= self.x >> 7;
        self.x ^= self.x << 17;
        let n = (self.x % 40) as usize;
        if self.x % 5 == 0 {
            self.rx.push_back(0xE5);
        }
        for i in 0..n {
            self.rx.push_back((self.x >> (i % 56)) as u8);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Noise {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.rx.len()).min(7);
        for b in buf.iter_mut().take(n) {
            *b = self.rx.pop_front().unwrap();
        }
        if n == 0 { Err(io::ErrorKind::WouldBlock.into()) } else { Ok(n) }
    }
}

#[test]
fn garbage_from_the_bus_ends_every_readout() {
    // 005-io-shells/SR-001: bounded, no panic, whatever arrives.
    for seed in 1..=20u64 {
        let port = Noise { x: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), rx: VecDeque::new() };
        let mut bus = Bus::new(port, Baud::B38400).slack(Duration::ZERO);
        let started = Instant::now();
        let _ = bus.readout(Target::Primary(1));
        assert!(started.elapsed() < Duration::from_secs(5), "seed {seed}");
    }
}

/// A port that never stops sending.
struct Babbler(u8);

impl Write for Babbler {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Babbler {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0 = self.0.wrapping_add(1);
        buf.fill(self.0 | 0x01); // never a valid frame start alone, never quiet
        Ok(buf.len())
    }
}

#[test]
fn a_port_that_never_falls_silent_cannot_hold_the_driver() {
    // 005-io-shells/SR-001, 009-wired-diagnostics/SR-003: time and memory are bounded per reply.
    let started = Instant::now();
    let mut bus = Bus::new(Babbler(0), Baud::B9600).slack(Duration::ZERO);
    assert!(matches!(
        bus.readout(Target::Primary(1)),
        Err(Error::Incomplete { outcome: Outcome::NoReply { heard: Heard::Garbled }, .. })
    ));
    // Every probe looks like a collision: the search gives up at its limit and says so.
    let found = bus.run_search(Search::new().max_selections(200)).unwrap();
    assert!(!found.complete);
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
}

/// A meter that acknowledges SND_NKE and answers REQ_UD2 with one long frame whose data
/// contains `E5`, delivered in 24-byte chunks like a USB converter.
struct E5InData {
    rx: VecDeque<u8>,
}

impl Write for E5InData {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf == [0x10, 0x40, 0x05, 0x45, 0x16] {
            self.rx.push_back(0xE5);
        } else {
            let data =
                [0x78, 0x56, 0x34, 0x12, 0x24, 0x40, 0x01, 0x07, 0x55, 0, 0, 0, 0x03, 0x13, 0xE5, 0x31, 0x00];
            let mut out = [0u8; 64];
            let n = mbus_kit::wired::Frame::Long { c: 0x08, a: 5, ci: 0x72, data: &data }
                .encode(&mut out)
                .unwrap();
            self.rx.extend(&out[..n]);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for E5InData {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.rx.len()).min(24);
        if n == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        for b in buf.iter_mut().take(n) {
            *b = self.rx.pop_front().unwrap();
        }
        Ok(n)
    }
}

#[test]
fn an_e5_inside_a_frame_still_arriving_is_data_not_an_ack() {
    // Independent review 2026-11-27: the readout used to end "complete" with no telegram.
    let mut bus = Bus::new(E5InData { rx: VecDeque::new() }, Baud::B9600).slack(Duration::ZERO);
    let telegrams = bus.readout(Target::Primary(5)).unwrap();
    assert_eq!(telegrams.len(), 1);
    assert_eq!(telegrams[0].application().unwrap().records().unwrap().count(), 1);
}

// ---- spec 007: readout integrity through the driver

// 007-readout-integrity/SR-002
#[test]
fn a_limited_readout_is_an_error_that_keeps_its_telegrams() {
    let mut c = Converter::new(&[12_345_678]);
    c.bus.meters[0].telegrams = 2;
    match fast(c).run_readout(Readout::new(Target::Primary(1)).max_telegrams(1)) {
        Err(e @ Error::Incomplete { outcome: Outcome::LimitReached, .. }) => {
            assert_eq!(
                e.to_string(),
                "incomplete readout after 1 telegram(s): telegram limit reached, the meter has more records"
            );
            let Error::Incomplete { telegrams, .. } = e else { unreachable!() };
            assert_eq!(telegrams.len(), 1);
        }
        other => panic!("{other:?}"),
    }
}

// 007-readout-integrity/SR-004
#[test]
fn an_undecodable_telegram_still_deselects() {
    let mut c = Converter::new(&[12_345_678]);
    c.rewrite = Some(|_| {
        let mut out = [0u8; 16];
        let n = mbus_kit::wired::Frame::Long { c: 0x08, a: 0xFD, ci: 0x72, data: &[0x78, 0x56] }
            .encode(&mut out)
            .unwrap();
        out[..n].to_vec()
    });
    let mut bus = fast(c);
    let r = bus.readout(Target::Secondary(SecondaryAddress::id(12_345_678).unwrap()));
    assert!(matches!(r, Err(Error::Incomplete { outcome: Outcome::Invalid(_), .. })), "{r:?}");
    let log = bus.into_inner().bus.log;
    assert_eq!(log.last().unwrap(), &[0x10, 0x40, 0xFD, 0x3D, 0x16], "ends with the deselection");
}

// noise before the echo, a stray start byte before the reply.
#[test]
fn noise_before_the_echo_or_a_stray_start_byte_does_not_lose_the_reply() {
    let want = direct(&[12_345_678], 2, Target::Primary(1));
    for (pre_echo, noise) in [(vec![0x00], vec![]), (vec![0x00, 0xFF], vec![0x68]), (vec![], vec![0x10])] {
        let mut c = Converter::new(&[12_345_678]);
        c.bus.meters[0].telegrams = 2;
        (c.echo, c.pre_echo, c.noise) = (true, pre_echo.clone(), noise.clone());
        let got = fast(c).readout(Target::Primary(1)).unwrap();
        let got: Vec<Vec<u8>> = got.iter().map(|t| t.bytes().to_vec()).collect();
        assert_eq!(got, want, "pre-echo {pre_echo:02X?}, noise {noise:02X?}");
    }
}

/// A converter on a real line: the request takes its transmission time, and each reply
/// arrives `delays[n]` after the end of request `n` (`flush` returns at once).
struct Line {
    bus: bus::Bus,
    baud: u32,
    delays: Vec<Duration>,
    pending: Vec<(Instant, Vec<u8>)>,
}

impl Write for Line {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.bus.log.len();
        let reply = self.bus.send(buf);
        let on_line = Duration::from_millis(buf.len() as u64 * 11 * 1000 / u64::from(self.baud));
        let delay = self.delays.get(n).copied().unwrap_or(Duration::from_millis(20));
        if !reply.is_empty() {
            self.pending.push((Instant::now() + on_line + delay, reply));
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Line {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        std::thread::sleep(Duration::from_millis(1));
        let now = Instant::now();
        let Some(i) = self.pending.iter().position(|(t, _)| *t <= now) else {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "nothing"));
        };
        let (_, bytes) = self.pending.remove(i);
        buf[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}

// the response timeout runs from the end of the request, not from `flush`.
#[test]
fn a_slow_meter_within_its_timeout_is_read_at_300_baud() {
    // 300 Bd: a 5-byte request takes 183 ms; the meter may answer up to 1150 ms later.
    let line = Line {
        bus: bus::Bus::new(&[12_345_678]),
        baud: 300,
        delays: vec![Duration::from_millis(1000); 2],
        pending: Vec::new(),
    };
    let mut bus = Bus::new(line, Baud::B300).slack(Duration::ZERO);
    assert_eq!(bus.readout(Target::Primary(1)).unwrap().len(), 1);
    assert_eq!(bus.into_inner().bus.log.len(), 2, "no request repeated");
}

// A late acknowledgement is not the answer to REQ_UD2.
#[test]
fn a_late_acknowledgement_never_completes_a_readout() {
    let line = Line {
        bus: bus::Bus::new(&[12_345_678]),
        baud: 2400,
        delays: vec![Duration::from_millis(260)], // past the 210 ms window of the first SND_NKE
        pending: Vec::new(),
    };
    let mut bus = Bus::new(line, Baud::B2400).slack(Duration::ZERO);
    let telegrams = bus.readout(Target::Primary(1)).unwrap();
    assert_eq!(telegrams.len(), 1);
}

// Independent review 2026-11-30: a meter later than the window answers the request and its
// repetition; the second answer was taken as the next page (page 0 twice, one page short).
#[test]
fn a_late_meter_answering_twice_does_not_shift_the_pages() {
    let mut b = bus::Bus::new(&[12_345_678]);
    b.meters[0].telegrams = 3;
    let ms = Duration::from_millis;
    let line = Line {
        bus: b,
        baud: 2400,
        delays: vec![ms(10), ms(300), ms(200), ms(200), ms(200)],
        pending: Vec::new(),
    };
    let mut bus = Bus::new(line, Baud::B2400).slack(Duration::ZERO);
    let telegrams = bus.readout(Target::Primary(1)).unwrap();
    let access: Vec<u8> =
        telegrams.iter().map(|t| t.application().unwrap().header.short().unwrap().access_number).collect();
    assert_eq!(access.len(), 3, "{access:?}");
    assert!(access.windows(2).all(|w| w[0] != w[1]), "a page twice: {access:?}");
}

// ---- spec 009: a reply ends on a quiet line; what a readout heard

/// A port that answers the n-th request with `replies[n]` at once (empty: silence) and
/// starts with `stale` bytes from an earlier exchange in its buffer.
struct Script {
    replies: VecDeque<Vec<u8>>,
    rx: VecDeque<u8>,
    written: usize,
}

impl Script {
    fn new(stale: &[u8], replies: &[Vec<u8>]) -> Self {
        Self { replies: replies.iter().cloned().collect(), rx: stale.iter().copied().collect(), written: 0 }
    }
}

impl Write for Script {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written += 1;
        self.rx.extend(self.replies.pop_front().unwrap_or_default());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Script {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.rx.len()).min(16);
        if n == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        for b in buf.iter_mut().take(n) {
            *b = self.rx.pop_front().unwrap();
        }
        Ok(n)
    }
}

/// A one-page reply from primary 5 (KAM 12345678), `1F` at the end when `more`; its data
/// holds an `E5` byte.
fn page5(more: bool) -> Vec<u8> {
    let mut data =
        vec![0x78, 0x56, 0x34, 0x12, 0x2D, 0x2C, 0x01, 0x04, 0x55, 0, 0, 0, 0x03, 0x13, 0xE5, 0x31, 0x00];
    if more {
        data.push(0x1F);
    }
    let mut out = [0u8; 64];
    let n = mbus_kit::wired::Frame::Long { c: 0x08, a: 5, ci: 0x72, data: &data }.encode(&mut out).unwrap();
    out[..n].to_vec()
}

fn script(stale: &[u8], replies: &[Vec<u8>]) -> Bus<Script> {
    Bus::new(Script::new(stale, replies), Baud::B38400).slack(Duration::ZERO)
}

// 009-wired-diagnostics/SR-001: the ems reproduction, a valid frame sent twice.
#[test]
fn a_collided_reply_is_garbled_never_a_telegram() {
    let twice = [page5(false), page5(false)].concat();
    let mut bus = script(&[], &[vec![0xE5], twice.clone(), twice.clone(), twice]);
    match bus.readout(Target::Primary(5)) {
        Err(Error::Incomplete { outcome: Outcome::NoReply { heard: Heard::Garbled }, telegrams }) => {
            assert!(telegrams.is_empty());
        }
        other => panic!("{other:?}"),
    }
    // Every byte was read: nothing left for the next exchange.
    assert!(bus.into_inner().rx.is_empty());
}

// 009-wired-diagnostics/SR-001 (FR-002: nothing of the collision leaks into the retry)
#[test]
fn a_clean_retry_after_a_collision_completes() {
    let twice = [page5(false), page5(false)].concat();
    let mut bus = script(&[], &[vec![0xE5], twice, page5(false)]);
    let telegrams = bus.readout(Target::Primary(5)).unwrap();
    assert_eq!(telegrams.len(), 1);
    assert_eq!(telegrams[0].bytes(), page5(false));
}

// 009-wired-diagnostics/SR-001: bytes left over from an earlier exchange are dropped.
#[test]
fn stale_bytes_in_the_port_are_not_the_next_reply() {
    let mut bus = script(&[0xE5, 0x00, 0x68], &[vec![0xE5], page5(false)]);
    assert_eq!(bus.readout(Target::Primary(5)).unwrap().len(), 1);
}

// Independent review 2026-11-30: a page cut off after an E5 data byte ended the readout
// "complete" with one page of three.
#[test]
fn a_cut_page_is_garbled_not_an_acknowledgement() {
    let page = page5(true);
    let cut = page[..page.len() - 2].to_vec();
    let mut bus = script(&[], &[vec![0xE5], page5(true), cut.clone(), cut.clone(), cut]);
    match bus.readout(Target::Primary(5)) {
        Err(Error::Incomplete { outcome: Outcome::NoReply { heard: Heard::Garbled }, telegrams }) => {
            assert_eq!(telegrams.len(), 1);
        }
        other => panic!("{other:?}"),
    }
}

// 009-wired-diagnostics/SR-002
#[test]
fn a_command_needs_a_lone_e5() {
    let ack = |reply: Vec<u8>| script(&[], &[reply]).command(&mbus_kit::master::link_reset(5)).unwrap();
    assert!(ack(vec![0xE5]));
    assert!(ack(vec![0x00, 0xE5]), "noise in front");
    assert!(!ack([vec![0xE5], page5(false)].concat()), "two slaves answered");
    assert!(!ack(vec![0xE5, 0xE5]), "two slaves answered");
    assert!(!ack(page5(true)[..12].to_vec()), "an E5 in a cut frame");
    assert!(!ack(vec![]));
}

// 009-wired-diagnostics/SR-004
#[test]
fn the_driver_says_what_it_heard() {
    let other = {
        let mut p = page5(false);
        p[5] = 6; // primary 6 …
        let n = p.len();
        p[n - 2] = p[4..n - 2].iter().fold(0u8, |a, b| a.wrapping_add(*b)); // … checksum fixed
        p
    };
    let mut bus = script(&[], &[vec![0xE5], other.clone(), other.clone(), other]);
    let err = bus.readout(Target::Primary(5)).unwrap_err();
    assert!(matches!(
        err,
        Error::Incomplete { outcome: Outcome::NoReply { heard: Heard::OtherAddress(6) }, .. }
    ));
    assert_eq!(
        err.to_string(),
        "incomplete readout after 0 telegram(s): no reply, heard a response from primary address 6"
    );
    // Two meters match a wildcard selection: their reads collide.
    let mut c = Converter::new(&[12_345_678, 12_999_999]);
    c.echo = true;
    let r = fast(c).readout(Target::Secondary(SecondaryAddress::pattern("12").unwrap()));
    assert!(
        matches!(r, Err(Error::Incomplete { outcome: Outcome::NoReply { heard: Heard::Garbled }, .. })),
        "{r:?}"
    );
}

// Independent review 2026-11-30: one noise byte in front of each reply made a single meter
// "ambiguous".
#[test]
fn noise_in_front_of_search_replies_is_not_a_collision() {
    let mut c = Converter::new(&[12_345_678]);
    c.noise = vec![0x00];
    let found = fast(c).search().unwrap();
    assert_eq!(found.meters.len(), 1, "{found:?}");
    assert!(found.ambiguous.is_empty());
    // The search ends by deselecting, so the last meter found does not stay selected.
    let mut c = Converter::new(&[12_345_678]);
    c.echo = true;
    let mut bus = fast(c);
    bus.search().unwrap();
    assert_eq!(bus.into_inner().bus.log.last().unwrap(), &[0x10, 0x40, 0xFD, 0x3D, 0x16]);
}

// 009-wired-diagnostics SC-004: one quiet period per exchange, no more.
#[test]
fn a_clean_readout_costs_one_quiet_period_per_exchange() {
    let mut c = Converter::new(&[12_345_678]);
    c.bus.meters[0].telegrams = 3;
    let started = Instant::now();
    assert_eq!(fast(c).readout(Target::Primary(1)).unwrap().len(), 3);
    // 4 exchanges × (40 ms quiet + transfer at 38400 Bd), plus scheduling.
    assert!(started.elapsed() < Duration::from_millis(600), "{:?}", started.elapsed());
}

/// A gateway that delivers each reply in two pieces, `gap` apart.
struct Gappy {
    bus: bus::Bus,
    gap: Duration,
    pending: VecDeque<(Instant, Vec<u8>)>,
}

impl Write for Gappy {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let reply = self.bus.send(buf);
        let (a, b) = reply.split_at(reply.len().min(10));
        self.pending.push_back((Instant::now(), a.to_vec()));
        self.pending.push_back((Instant::now() + self.gap, b.to_vec()));
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Gappy {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.pending.front() {
            Some((at, _)) if *at <= Instant::now() => {
                let (_, bytes) = self.pending.pop_front().unwrap();
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            _ => Err(io::ErrorKind::TimedOut.into()),
        }
    }
}

// Independent review 2026-11-30: a gateway pausing 70 ms inside a reply cut it in two.
#[test]
fn a_reply_with_a_gap_shorter_than_the_slack_is_one_reply() {
    let port =
        Gappy { bus: bus::Bus::new(&[12_345_678]), gap: Duration::from_millis(70), pending: VecDeque::new() };
    let mut bus = Bus::new(port, Baud::B2400).slack(Duration::from_millis(200));
    assert_eq!(bus.readout(Target::Primary(1)).unwrap().len(), 1);
}
