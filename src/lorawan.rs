//! OMS over LoRaWAN (OMS TR06 v2.0.8): the same meter data, carried by LoRaWAN instead
//! of the M-Bus link layer.
//!
//! ```text
//! LoRaWAN:  MHDR  DevAddr FCtrl FCnt [FOpts]  FPort   FRMPayload                    MIC
//!                                             MBAL-CL CI [AFL] TPL header  records
//! ```
//!
//! The **FPort** is the M-Bus adaptation layer's control field (TR06 Table 3): bits 7–6
//! the version (00), 5–4 the device's access class (uplink) or the reply latency
//! (downlink), 3–0 the M-Bus function code. [`Port::uplink`] and [`Port::downlink`]
//! accept the ports of TR06 Table 4 and name the message (`SND-NR`, `SND-IR`, …);
//! every other port belongs to another application ([`Error::NotOmsPort`]).
//!
//! The **FRMPayload** is what follows the CI field of a wireless M-Bus telegram: AFL,
//! transport header, records, with the same OMS security profiles (A = mode 5, B =
//! mode 7 with AFL, D = mode 10). There is no link layer, so a short-header uplink does
//! not say which meter sent it: pass the M-Bus address the meter sent in its
//! installation request (`SND-IR`, always a long header), stored per DevEUI (TR06 §4.3).
//! It forms the mode-5 IV and selects and derives the key. A long header's address wins.
//!
//! Most deployments get FPort and FRMPayload from the network server, already decrypted
//! with the AppSKey: use [`parse`], or [`open`] to decrypt the M-Bus layer too. With the
//! session keys, [`Session::open`] (feature `oms`) opens raw LoRaWAN 1.0.x frames from a
//! gateway or a capture.
//!
//! **What a LoRaWAN MIC proves.** It is keyed with the NwkSKey, which the network
//! operator holds, and every device of an application shares the application server.
//! It is not evidence that a meter sent a reading: [`Authenticity`](crate::app::Authenticity)
//! stays what the M-Bus layer proves, `None` for an uplink without an OMS security
//! profile. Replays pass every check: reject a frame counter or AFL counter not greater
//! than the last one accepted from the device.
//!
//! ```
//! use mbus_kit::lorawan::{self, Access, Message, Port};
//! use mbus_kit::Body;
//!
//! // OMS TR06 Annex A.3: an installation request on FPort 16h.
//! let port = Port::uplink(0x16)?;
//! assert_eq!((port.message, port.access()), (Message::SndIr, Some(Access::ClassAB)));
//! let payload = [
//!     0x72, 0x78, 0x56, 0x34, 0x12, 0x93, 0x44, 0x0A, 0x07, 0x01, 0x00, 0x08, 0x80, // long header
//!     0x04, 0x6D, 0x2D, 0x09, 0x98, 0x26, // date and time
//!     0x01, 0xFD, 0xFD, 0x02, 0x64, // battery lifetime: 100 months
//!     0x0C, 0xFD, 0x10, 0x78, 0x56, 0x34, 0x12, // metering point
//! ];
//! let app = lorawan::parse(&payload, None)?;
//! assert_eq!(app.meter().unwrap().to_string(), "QDS 12345678 water v10");
//! assert!(matches!(app.body, Body::Records(_)));
//! # Ok::<(), mbus_kit::Error>(())
//! ```

use core::fmt;

use crate::app::{Address, Application};
use crate::{Error, Result};

/// Which way a LoRaWAN frame travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the device.
    Up,
    /// To the device.
    Down,
}

/// The M-Bus message an FPort announces (OMS TR06 Table 4). `Display` gives the TR06
/// symbolic name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Message {
    /// Installation request (up, function 6).
    SndIr,
    /// Installation confirm (down, function 6).
    CnfIr,
    /// Application data: consumption or static data (up or down, function 4).
    SndNr,
    /// Additional access slot (up, function 7).
    AccNr,
    /// Alarm indication (up, function A).
    AccDmd,
    /// Alarm indication, compact sequence (up, function 5).
    AccDmd2,
    /// Alarm request (down, function A).
    ReqUd1,
    /// Data request (down, function B).
    ReqUd2,
    /// Data send, expecting an acknowledgement (up or down, function 2).
    SndUd,
    /// Data send, expecting a response (down, function 3).
    SndUd2,
    /// Link reset (down, function 7).
    SndNke,
    /// Response to a data request (up, function 8).
    RspUd,
    /// M-Bus acknowledgement (up or down, function 0).
    TplAck,
    /// M-Bus rejection: buffer overflow or invalid FPort (up or down, function 1).
    TplNack,
}

impl Message {
    /// The TR06 symbolic name, e.g. `SND-NR`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SndIr => "SND-IR",
            Self::CnfIr => "CNF-IR",
            Self::SndNr => "SND-NR",
            Self::AccNr => "ACC-NR",
            Self::AccDmd => "ACC-DMD",
            Self::AccDmd2 => "ACC-DMD2",
            Self::ReqUd1 => "REQ-UD1",
            Self::ReqUd2 => "REQ-UD2",
            Self::SndUd => "SND-UD",
            Self::SndUd2 => "SND-UD2",
            Self::SndNke => "SND-NKE",
            Self::RspUd => "RSP-UD",
            Self::TplAck => "TPL-ACK",
            Self::TplNack => "TPL-NACK",
        }
    }
}

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// When an uplinking device listens (TR06 §6.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Access {
    /// The application cannot take commands now (FPort `0x`).
    None,
    /// Class A or B: after its uplinks, or in ping slots (FPort `1x`).
    ClassAB,
    /// Class C: always (FPort `2x`).
    ClassC,
}

/// How soon a downlink wants its reply (TR06 §6.1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Latency {
    /// At the device's discretion (FPort `1x`).
    Normal,
    /// As soon as possible (FPort `2x`).
    Fast,
}

/// An OMS FPort: the M-Bus adaptation layer's control field (TR06 Tables 3 and 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Port {
    /// The FPort as received.
    pub fport: u8,
    /// Uplink or downlink.
    pub direction: Direction,
    /// The M-Bus message.
    pub message: Message,
}

impl Port {
    /// An uplink's FPort: `0x`, `1x` or `2x` with a function code of TR06 Table 4.
    pub const fn uplink(fport: u8) -> Result<Self> {
        let message = match (fport >> 4, fport & 0x0F) {
            (0..=2, 0x0) => Message::TplAck,
            (0..=2, 0x1) => Message::TplNack,
            (0..=2, 0x2) => Message::SndUd,
            (0..=2, 0x4) => Message::SndNr,
            (0..=2, 0x5) => Message::AccDmd2,
            (0..=2, 0x6) => Message::SndIr,
            (0..=2, 0x7) => Message::AccNr,
            (0..=2, 0x8) => Message::RspUd,
            (0..=2, 0xA) => Message::AccDmd,
            _ => return Err(Error::NotOmsPort(fport)),
        };
        // A device without access to its application sends no (N)ACK and no response
        // (TR06 Table 4: 10h/20h, 11h/21h, 18h/28h only); FPort 0 carries MAC commands.
        if fport >> 4 == 0 && matches!(message, Message::TplAck | Message::TplNack | Message::RspUd) {
            return Err(Error::NotOmsPort(fport));
        }
        Ok(Self { fport, direction: Direction::Up, message })
    }

    /// A downlink's FPort: `1x` or `2x` with a function code of TR06 Table 4.
    pub const fn downlink(fport: u8) -> Result<Self> {
        let message = match (fport >> 4, fport & 0x0F) {
            (1..=2, 0x0) => Message::TplAck,
            (1..=2, 0x1) => Message::TplNack,
            (1..=2, 0x2) => Message::SndUd,
            (1..=2, 0x3) => Message::SndUd2,
            (1..=2, 0x4) => Message::SndNr,
            (1..=2, 0x6) => Message::CnfIr,
            (1..=2, 0x7) => Message::SndNke,
            (1..=2, 0xA) => Message::ReqUd1,
            (1..=2, 0xB) => Message::ReqUd2,
            _ => return Err(Error::NotOmsPort(fport)),
        };
        Ok(Self { fport, direction: Direction::Down, message })
    }

    /// An FPort in `direction`.
    pub const fn new(fport: u8, direction: Direction) -> Result<Self> {
        match direction {
            Direction::Up => Self::uplink(fport),
            Direction::Down => Self::downlink(fport),
        }
    }

    /// The device's access class (uplinks only).
    pub const fn access(&self) -> Option<Access> {
        match (self.direction, self.fport >> 4) {
            (Direction::Up, 0) => Some(Access::None),
            (Direction::Up, 1) => Some(Access::ClassAB),
            (Direction::Up, _) => Some(Access::ClassC),
            (Direction::Down, _) => None,
        }
    }

    /// The requested reply latency (downlinks only).
    pub const fn latency(&self) -> Option<Latency> {
        match (self.direction, self.fport >> 4) {
            (Direction::Down, 1) => Some(Latency::Normal),
            (Direction::Down, _) => Some(Latency::Fast),
            (Direction::Up, _) => None,
        }
    }
}

/// Parse an FRMPayload: AFL, transport header and records, as after the CI field of a
/// wireless telegram. `meter` is the M-Bus address stored from the meter's installation
/// request; it stands in for the missing link layer (mode-5 IV, key lookup and
/// derivation). A long header's address takes precedence. An empty payload (an access
/// slot, `ACC-NR`) is [`Error::UnexpectedEnd`]: the port says all there is.
///
/// Encrypted layers stay [`Body::Encrypted`](crate::Body::Encrypted); [`open`] decrypts.
pub fn parse(payload: &[u8], meter: Option<Address>) -> Result<Application<'_>> {
    let (&ci, rest) = payload.split_first().ok_or(Error::UnexpectedEnd)?;
    Application::parse_with_link(ci, rest, meter)
}

/// [`parse`], then decrypt (and authenticate) the M-Bus layer with the meter's key from
/// `keys`: security profiles A (mode 5), B (mode 7) and D (mode 10). `buf` needs the
/// payload's length. Without the meter's key the parsed payload is returned, still
/// encrypted, not an error.
///
/// A fragment ([`Body::Fragment`](crate::Body::Fragment)) is returned as parsed: join the
/// fragments with [`Reassembly`](crate::fragment::Reassembly), then decrypt the message.
#[cfg(feature = "oms")]
pub fn open<'b, K: crate::oms::Keys + ?Sized>(
    payload: &'b [u8],
    meter: Option<Address>,
    keys: &K,
    buf: &'b mut [u8],
) -> Result<Application<'b>> {
    let app = parse(payload, meter)?;
    let crate::Body::Encrypted(e) = &app.body else { return Ok(app) };
    match e.decrypt(keys, buf) {
        Err(Error::NoKey) => Ok(app),
        other => other,
    }
}

#[cfg(feature = "oms")]
pub use phy::{Frame, Session};

#[cfg(feature = "oms")]
mod phy {
    use core::fmt;

    use super::Direction;
    use crate::oms::{self, Key};
    use crate::{Check, Error, Result};

    /// The session keys of one LoRaWAN 1.0.x device, for [`Session::open`]. Both are
    /// [`Key`]s: erased on drop, never printed.
    #[derive(Clone)]
    pub struct Session {
        /// Network session key: the MIC, and the payload on FPort 0.
        pub nwk_s_key: Key,
        /// Application session key: the FRMPayload on every other port.
        pub app_s_key: Key,
    }

    impl fmt::Debug for Session {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Session { .. }")
        }
    }

    /// A LoRaWAN data frame whose MIC verified, its FRMPayload decrypted.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Frame<'o> {
        /// Uplink or downlink.
        pub direction: Direction,
        /// A confirmed frame (the receiver acknowledges it).
        pub confirmed: bool,
        /// The device's network address.
        pub dev_addr: u32,
        /// The adaptive-data-rate bit.
        pub adr: bool,
        /// The frame acknowledges the last confirmed frame.
        pub ack: bool,
        /// The 32-bit frame counter the MIC covers. Reject one not greater than the last
        /// accepted from this device: the library keeps no state.
        pub fcnt: u32,
        /// The FPort, if the frame has a payload.
        pub fport: Option<u8>,
        /// The decrypted FRMPayload: for an OMS port, the M-Bus layers ([`super::parse`]).
        pub payload: &'o [u8],
    }

    impl Session {
        /// Session keys.
        pub const fn new(nwk_s_key: Key, app_s_key: Key) -> Self {
            Self { nwk_s_key, app_s_key }
        }

        /// Verify and decrypt a PHYPayload (LoRaWAN 1.0.x data frame) into `out` (the
        /// FRMPayload's length suffices).
        ///
        /// Only 16 bits of the frame counter travel: `fcnt_high` is the upper half the
        /// network server tracks (0 for a device's first 65 536 frames). The MIC is
        /// checked over every byte before anything is decrypted; a wrong key, counter or
        /// any changed byte is [`Check::Mic`]. Join and proprietary frames are
        /// [`Error::UnsupportedFrame`]; FOpts (MAC commands) are skipped.
        pub fn open<'o>(&self, phy: &[u8], fcnt_high: u16, out: &'o mut [u8]) -> Result<Frame<'o>> {
            let (body, mic) = phy.split_last_chunk::<4>().ok_or(Error::UnexpectedEnd)?;
            let (&[mhdr, a0, a1, a2, a3, fctrl, c0, c1], rest) =
                body.split_first_chunk::<8>().ok_or(Error::UnexpectedEnd)?;
            let (direction, confirmed) = match (mhdr >> 5, mhdr & 0x1F) {
                (2, 0) => (Direction::Up, false),
                (3, 0) => (Direction::Down, false),
                (4, 0) => (Direction::Up, true),
                (5, 0) => (Direction::Down, true),
                _ => return Err(Error::UnsupportedFrame(mhdr)),
            };
            let dir = u8::from(direction == Direction::Down);
            let [h0, h1] = fcnt_high.to_le_bytes();
            let len = u8::try_from(body.len()).map_err(|_| Error::InvalidLength)?;
            // LoRaWAN L2 1.0.4 §4.4: B0 = 49 00000000 Dir DevAddr FCnt 00 len(msg).
            let b0 = [0x49, 0, 0, 0, 0, dir, a0, a1, a2, a3, c0, c1, h0, h1, 0, len];
            let computed = oms::cmac(&self.nwk_s_key, &[&b0, body]);
            if !oms::mac_matches(computed.get(..4).unwrap_or(&[]), mic) {
                return Err(Error::Verification(Check::Mic));
            }
            let fopts_len = usize::from(fctrl & 0x0F);
            let rest = rest.get(fopts_len..).ok_or(Error::InvalidLength)?;
            let (fport, payload) = match rest.split_first() {
                Some((&p, data)) => (Some(p), data),
                None => (None, &[][..]),
            };
            let out = out.get_mut(..payload.len()).ok_or(Error::OutputTooSmall)?;
            out.copy_from_slice(payload);
            if let Some(port) = fport {
                // §4.3.3: S = AES(K, A_i), A_i = 01 00000000 Dir DevAddr FCnt 00 i, i from 1:
                // AES-CTR from A_1 (the payload is at most 15 blocks, so i never wraps).
                let key = if port == 0 { &self.nwk_s_key } else { &self.app_s_key };
                let a1 = [0x01, 0, 0, 0, 0, dir, a0, a1, a2, a3, c0, c1, h0, h1, 0, 1];
                oms::ctr_apply(key, &a1, out);
            }
            Ok(Frame {
                direction,
                confirmed,
                dev_addr: u32::from_le_bytes([a0, a1, a2, a3]),
                adr: fctrl & 0x80 != 0,
                ack: fctrl & 0x20 != 0,
                fcnt: u32::from_le_bytes([c0, c1, h0, h1]),
                fport,
                payload: out,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::string::ToString;

    #[cfg(feature = "oms")]
    #[test]
    fn fopts_past_the_end_are_refused_even_with_a_valid_mic() {
        use crate::oms::{self, Key};
        let nwk = Key::new([1; 16]);
        // Unconfirmed uplink, DevAddr 01020304, FCtrl announcing 15 FOpts bytes, FCnt 7, 2 bytes.
        let body = [0x40, 0x04, 0x03, 0x02, 0x01, 0x0F, 0x07, 0x00, 0xAA, 0xBB];
        let b0 = [0x49, 0, 0, 0, 0, 0, 0x04, 0x03, 0x02, 0x01, 0x07, 0x00, 0, 0, 0, 10];
        let mic = oms::cmac(&nwk, &[&b0, &body]);
        let mut frame = body.to_vec();
        frame.extend_from_slice(&mic[..4]);
        let session = Session::new(nwk, Key::new([2; 16]));
        let mut out = [0u8; 32];
        assert_eq!(session.open(&frame, 0, &mut out).unwrap_err(), Error::InvalidLength);
    }

    #[test]
    fn table_4() {
        let up: [(u8, Message); 9] = [
            (0x0, Message::TplAck),
            (0x1, Message::TplNack),
            (0x2, Message::SndUd),
            (0x4, Message::SndNr),
            (0x5, Message::AccDmd2),
            (0x6, Message::SndIr),
            (0x7, Message::AccNr),
            (0x8, Message::RspUd),
            (0xA, Message::AccDmd),
        ];
        let down: [(u8, Message); 9] = [
            (0x0, Message::TplAck),
            (0x1, Message::TplNack),
            (0x2, Message::SndUd),
            (0x3, Message::SndUd2),
            (0x4, Message::SndNr),
            (0x6, Message::CnfIr),
            (0x7, Message::SndNke),
            (0xA, Message::ReqUd1),
            (0xB, Message::ReqUd2),
        ];
        for fport in 0..=255u8 {
            let (hi, lo) = (fport >> 4, fport & 0x0F);
            let want_up = up
                .iter()
                .find(|(f, _)| *f == lo)
                .filter(|(f, _)| hi <= 2 && !(hi == 0 && matches!(f, 0x0 | 0x1 | 0x8)))
                .map(|(_, m)| *m);
            let want_down =
                down.iter().find(|(f, _)| *f == lo).filter(|_| (1..=2).contains(&hi)).map(|(_, m)| *m);
            assert_eq!(Port::uplink(fport).ok().map(|p| p.message), want_up, "up {fport:#04x}");
            assert_eq!(Port::downlink(fport).ok().map(|p| p.message), want_down, "down {fport:#04x}");
            if want_up.is_none() {
                assert_eq!(Port::uplink(fport), Err(Error::NotOmsPort(fport)));
            }
        }
        assert_eq!(Port::uplink(0x04).unwrap().access(), Some(Access::None));
        assert_eq!(Port::uplink(0x24).unwrap().access(), Some(Access::ClassC));
        assert_eq!(Port::downlink(0x2B).unwrap().latency(), Some(Latency::Fast));
        assert_eq!(Port::downlink(0x13).unwrap().access(), None);
        assert_eq!(Message::AccDmd2.to_string(), "ACC-DMD2");
    }
}
