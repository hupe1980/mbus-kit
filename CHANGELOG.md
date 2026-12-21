# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.5.0] - 2026-12-22

OMS over LoRaWAN, and every OMS 5.0.1 telegram family decoded or named.

### Added

- `lorawan` (OMS TR06 v2.0.8): `Port` names the M-Bus message of an FPort (TR06 Table 4)
  and refuses non-OMS ports (`Error::NotOmsPort`); `lorawan::parse` and `lorawan::open`
  turn an FRMPayload into an `Application`, with the meter address stored from the
  installation request; `Session::open` (feature `oms`) verifies and decrypts raw
  LoRaWAN 1.0.x data frames (`Check::Mic`, `Error::UnsupportedFrame`). Checked against
  every TR06 Annex A example; fuzzed.
- `mbus decode`: `--fport`, `--meter`, `--nwkskey`/`--appskey`, and ChirpStack v3/v4 and
  TTN v3 uplink events as JSON lines; meter addresses learnt per DevEUI or DevAddr.
- JSON: a `lorawan` object (`Json::lorawan`), and `"body":"unsupported"`.
- `Address: FromStr` (`QDS-12345678-0A-07`).
- `Readout::resolve` and `serial::run_readout_with`: a readout whose last page is
  encrypted or a fragment asks the caller whether more follow.
- Medium names for device types `1D`–`1F` (CO alarm, heat alarm, sensor device).

### Changed (breaking)

- `Body` is `#[non_exhaustive]`. A CI the crate does not decode is `Body::Unsupported`
  with the ELL, AFL and link address kept, no longer `Error::UnsupportedCi`.
- `Outcome::Undetermined`: a readout that ends on an encrypted page, a fragment or an
  application error is no longer `Complete`.
- An ELL with nothing behind it (an OMS ACC-NR or NACK) is `Body::Empty`, not an error.

### Fixed

- Mode 7 with no encrypted block but an AFL MAC did not check the MAC: it is now
  verified, and the records are `Authenticated`.
- Mode 13: the configuration field extension is consumed, so the encrypted data starts
  at the TLS record.
- A mode-10 message with an unencrypted tail over 256 bytes (a reassembled message) was
  refused; the associated data goes behind the message in the caller's buffer.
- JSON: compact-profile elements ignored a scaling VIFE (values off by a power of ten)
  and kept the unit under a unit-changing VIFE.
- `mbus decode`: a compact frame expanded with a layout learnt from another meter or a
  less protected frame; one reassembly was shared by all meters, so interleaved fragments
  broke each other; reassembled messages over 600 bytes could not be decrypted.

## [0.4.0] - 2026-11-30

A wired reply is judged whole, and a failed readout says what it heard.

### Changed (breaking)

- `Outcome::NoReply { heard: Heard }`: `Nothing`, `Garbled`, `Unexpected` or
  `OtherAddress(a)`, the most telling of the last request's tries. `mbus read` prints a
  hint for each.
- `Readout::timeout(received)` classifies `received` instead of ignoring it.
- `Target::Primary(253)` is refused (`Error::InvalidAddress`): the link reset before the
  read would deselect the slave. Read a selected meter as `Target::Secondary`.
- `wired::scan_ended` no longer finds frames inside a frame that was cut off; only a single
  stray start byte in front of a frame that ends the reply is skipped.
- `Bus::slack` is no longer `const` and is capped at 10 s.

### Added

- `TryFrom<u32> for Baud` and `Error::InvalidBaud`.
- `mbus read` takes ID patterns (`1234FFFF`).

### Fixed

- `serial::Bus` read a reply only up to its first complete frame. A collided reply was
  taken as one meter's telegram, and its tail was read as the next reply. Every reply is
  now read until the line is quiet; a frame with bytes behind it is garbled, and a
  command needs a lone `E5`.
- A page cut off after an `E5` data byte ended a readout as complete.
- Bytes waiting in the port before a request (a late reply) are dropped. A meter
  slower than the response window answered a request and its repetition, and the second
  answer was read as the next page (one page twice, one missing): after a request that
  succeeded only when repeated, the driver waits one more window and drops it.
- One noise byte in front of each search reply made a single meter "ambiguous".
- A gateway that delivers a reply in pieces further apart than 40 ms had it cut in two:
  the quiet time now includes the slack.
- The search leaves no meter selected: its last request deselects.
- `Bus::slack(Duration::MAX)` panicked.
- `mbus`: a TCP gateway closing the connection is an error, not silence; M-Bus serial
  reads no longer wait 100 ms each.

## [0.3.0] - 2026-11-30

Simulated OMS meters, and every record says what protects it.

### Added

- `sim::Telegram` (feature `oms`): writes OMS-secured wireless telegrams for gateway
  simulators and tests. Supports mode 5, mode 7 with or without AFL MAC, and mode 10;
  a plain or AES-CTR ELL; format A, B or stripped; and a plaintext tail after the
  protected part. It reproduces OMS Annex N N.2.1, N.2.3 and N.2.6 byte for byte.
- `Records::manufacturer_authenticity()`, and `manufacturer_authenticity` in JSON.

### Changed (breaking)

- `Record::authenticity` replaces `from_ciphertext`. It gives what covers the record's
  own bytes: a tail after mode-5 encryption is `None`, and a tail a mode-7 MAC or
  mode-10 tag covers is `Authenticated`. In JSON, every record has `authenticity`
  instead of `"encrypted":true`. `mbus decode` marks unprotected records
  `(unprotected)`.
- `wireless::encode(format, …)` replaces `encode_a` and writes formats B and stripped
  as well.
- `Error` implements `core::error::Error` in every build, also without `std`.
- `wireless::open` opens an encrypted ELL and an encrypted transport layer inside it in
  one call.
- Decrypting a transport layer that is not data records (alarm, error, compact, format,
  empty) is `Error::UnsupportedCi`. It used to come out as invented records, including
  under mode 10's tag.

### Fixed

- A mode-7 MAC is refused when the message control and the AFL disagree about whether
  the message length field is part of the MAC input.
- `Profile::element` with a huge index returns `None` instead of overflowing.
- The docs say that mode 7 authenticates the meter's identification number, not its
  manufacturer, version or device type. The security page no longer claims CCM tags of
  4–16 bytes; only 8-byte tags are accepted.

## [0.2.0] - 2026-11-27

A wired readout no longer hands over data it cannot vouch for.

### Changed (breaking)

- `Readout::outcome()`: `Complete`, `LimitReached`, `Invalid`, `WrongMeter` or
  `NoReply`. `is_complete()` is true only for `Complete`; a readout cut off by its
  telegram limit or by a broken record used to count as complete.
- `serial::Error::Incomplete { outcome, telegrams }` replaces `Error::NoReply`:
  `Bus::readout` is `Ok` only for a complete readout. `mbus read` prints what it got and
  exits 1.
- `Readout::reply` takes exactly one frame and accepts during a read only an `RSP_UD`
  from the requested primary address (any for 254 and secondary targets); anything else
  is a garbled reply. `Search` checks the control field too.
- An `E5` before the first telegram is repeated, not "complete with no data".
- Primary addresses 251, 252 and 255 are refused before anything is sent
  (`Error::InvalidAddress`).
- `Search::max_selections` defaults to 25 000 (250 meters need up to 20 080).

### Added

- `Readout::expect_meter(SecondaryAddress)`: bind a readout to the meter's printed
  identity. Secondary readouts are bound to their selection, and every telegram must come
  from the first telegram's meter (`Outcome::WrongMeter`).
- `Event::Unreadable` and `serial::Found::unreadable`: a meter that acknowledges a
  selection but does not name itself is reported, not dropped.
- `wired::scan_ended`, `wired::control::is_response`.

### Fixed

- A secondary readout that ends early deselects, also in the serial driver.
- `serial::Bus` starts the response timeout after the request's transmission time, finds
  a converter's echo behind noise, scales the end-of-reply gap with the baud rate, and
  accepts an `E5` with noise around it in `command`.
- `Readout::timeout` after the end no longer answers `Retrying`.
- `mbus` ends quietly when its output is closed early (`mbus decode … | head`) instead
  of panicking.

## [0.1.1] - 2026-11-27

### Fixed

- The release workflow accepts the static PIE binaries the musl targets produce
  (`file` reports them as "static-pie linked"); 0.1.0 shipped to crates.io only.
- CI fuzzes on the glibc target (the prebuilt `cargo-fuzz` defaulted to musl, where the
  sanitizers cannot run).

### Changed

- The README no longer describes the crate as part of a larger stack.

## [0.1.0] - 2026-11-27

### Added

- **JSON** (spec 006, `mbus_kit::json`, `no_std`, no allocation): `Json::new(&app)`
  (`.rssi(dbm)`) writes one object per telegram: meter, CI, access, status, RSSI,
  authenticity and counter, body kind, and every record with name, function, storage,
  tariff, subunit, modifiers, an exact decimal value with an ASCII unit code, `encrypted`
  and its display text; compact profiles as structured `profile` objects. `JsonRecord`,
  `JsonAddress`, `JsonString`. Fuzz target `json`.
- **The `mbus` tool** (feature `cli`): `decode`, `read`, `search`, `listen`, `--json`;
  configures serial devices with `stty`. Replaces the `decode`, `converter` and `listen`
  examples.
- `Application::expand`: a compact frame as a full application.
- Releases: a version tag builds `mbus` for Linux (x86_64, aarch64; static musl), macOS
  (Apple silicon) and Windows with SHA256 checksums, a CycloneDX SBOM and build
  provenance attestations, updates the Homebrew formula (`brew install
  hupe1980/tap/mbus`, tested on macOS and Linux after publishing) and publishes the crate
  through crates.io trusted publishing.

- **Real converters** (spec 005, `mbus_kit::serial`, feature `std`, no dependency):
  `Bus` drives `Readout`, `Search` and commands over any `Read + Write` (a level
  converter's serial device, a `TcpStream` to a gateway): first-byte deadline with
  `slack`, end on a complete frame or a quiet line, a hard end and a 512-byte cap per
  reply, converter echo removed, line noise skipped; `Telegram`, `Found { meters,
  ambiguous, complete }`, `serial::Error`. Example `converter`.
- **Receiver sticks** (`mbus_kit::stick`, `no_std`): `Receiver` decodes the IMST iM871A
  (HCI 1.6), IMST iU891A (gateway HCI 2.4, SLIP) and Amber AMB8465 (command mode) serial
  protocols into stripped telegrams with RSSI, timestamp and link mode; `Stick::listen`,
  `ping`, `setup`, `baud`. Checked against real captures. Example `listen`; fuzz targets
  `stick` and `serial`. `crc::crc16_x25`.
- `Search::max_selections` (default 20 000) and `Search::is_complete`: a stuck or
  babbling line no longer makes a search run for 10⁸ selections.
- The `decode` example reads rtl-wmbus lines.

- **Compact frames** (spec 004, `mbus_kit::compact`): CI `79`/`7B`/`73` as
  `Body::Compact`, format frames CI `69`/`6A`/`6B` as `Body::Format`; `Format::of`
  computes a full frame's layout and signature, `Format::received` checks a received one;
  the `Formats` lookup trait for your own cache and the fixed-size `FormatCache<N, B>`;
  `Compact::expand` rebuilds the records into your buffer and verifies the full-frame
  CRC. Errors `UnknownFormat(signature)`, `InvalidFormat`, `Check::FullFrameCrc`.
- **AFL fragment reassembly** (`mbus_kit::fragment::Reassembly`): fragments are
  `Body::Fragment`; `push` checks order, sender, announced length and MAC length and
  returns the whole message after the last fragment, which then decrypts and authenticates
  like an unfragmented one (the mode-7 CMAC covers the whole message). Errors
  `UnexpectedFragment { expected, found }`, `FragmentFromOtherMeter`. `Afl::fragment_id`.
  Checked against OMS Annex N N.3, N.4 and N.5.
- **Mode 10** (AES-128-CCM, feature `oms`, adds `ccm`): `Security::Mode10`, CFE, key
  version, TPL counter (`ShortHeader::counter`) and tag; `Authenticated { counter }` only
  after the tag verifies (`Check::Tag`), plaintext erased on failure. OMS Annex N N.2.6
  and a real Kamstrup meter.
- **Compact profiles** (`mbus_kit::profile`): `Record::profile()`, `Profile::values(base)`,
  `Profile::offset(k)`, `Profile::date(k, base)`, `Increment`, `Spacing`, `Offset`;
  OMS Annex G G.6/G.7, N.13 and a Techem heat cost allocator.
- **Data type M** (relative time offset) as `Value::Duration`, shown as
  `3 s before reception`. `Date::add_months` (month ends kept; `None` for an invalid date or a year out of range).
- The `decode` example expands compact frames with layouts learnt from earlier full
  frames and joins fragments on consecutive lines. Fuzz target `fragment`; corpus fixture
  OMS Annex N N.13.

- **Wired master** (spec 003, `mbus_kit::master`), sans-I/O: `Readout` (SND_NKE or
  deselect-select, `REQ_UD2` until no more records follow, FCB per EN 13757-2, retries,
  telegram cap), `Search` (wildcard scan with collision detection; meters sharing an ID
  reported as `Event::Ambiguous`), `SecondaryAddress` (wildcard patterns), command frames
  (`select`, `select_enhanced`, `deselect`, `set_primary_address`, `application_reset`,
  `set_baud`, `set_time`, `request_all_data`, `link_reset`), `Request` with timeouts in bit
  times; `wired::scan` for noisy lines; `DateTime::new`, `DateTime::to_type_f`; example
  `master`; fuzz target `master`.
- Energy and power display with SI prefixes, still exact: `218.37 kWh`; `{:#}` keeps the
  base unit.

- **OMS security** behind the opt-in feature `oms` (spec 002): security mode 5
  (AES-128-CBC), mode 7 (KDF, AES-128-CBC, AFL CMAC verified before decryption, constant
  time) and the ELL's AES-128-CTR with payload CRC. `oms::Key` (zeroized on drop, never
  printed, `from_hex`) and the `oms::Keys` lookup trait. Checked against OMS Vol. 2
  Annex N, Kamstrup, Techem, Qundis, Sensus and jMBus vectors; every single-bit flip of
  the mode-7 and ELL vectors is rejected.
- `Authenticity` on every `Application`: `None`, `Encrypted` (confidential, not
  integrity-protected: mode 5 and the ELL are malleable), or `Authenticated { counter }`
  (only after a verified CMAC). `Record::from_ciphertext` separates decrypted records
  from the unprotected plain tail of a partially encrypted payload.
- `wireless::open(raw, format, keys, buf)`: one call from radio bytes to address,
  authenticity and records; `wireless::Frame::application()`.
- The full layer chain: ELL (CI `8C`–`8F`), AFL (CI `90`), and the transport CIs `5A`,
  `5B`, `6E`–`70`, `71`, `74`, `75`, `80`, `8A`, `8B` with `Body::ApplicationError`,
  `Body::Alarm`, `Body::Empty`.
- `wireless::Format::Stripped` for receivers that already removed the CRCs.
- **Every record described** (spec 001): the `FD`, `FD FD`, `FB` and combinable VIFE
  tables of EN 13757-3:2018 as typed `Kind`, `Description` and `Modifier`;
  multiplicative corrections applied exactly; `quantity()` returns `None` for any VIFE
  that changes unit or meaning in a way the crate does not model.
- Data types J (time) and I (date-time with seconds, weekday, week, leap year);
  `Date::is_valid`, `DateTime::is_valid`; the EN 13757-3 century rule.
- Unsigned integers (data type C, `FC 11`) as `Value::UInt`; LVAR `F0`–`F6`.
- IEEE 754 reals as exact decimals (`Value::as_decimal`, `Record::quantity`), and
  `Quantity::round` (half to even) and `Quantity::significant` for explicit rounding.
- `Display` for `Record` (one line: "volume flow · maximum · storage 5 — 0.113 m³/h"),
  `Value`, `Kind`, `Modifier`, `Address`, `Date`, `Time`, `DateTime`. Meter-supplied
  text is escaped (`\xNN`), so a crafted telegram cannot put control sequences into a
  terminal or log.
- Plain-text VIF `FC` with VIFEs in the standard order, with a fallback for meters that
  put the text first (Elvaco CMa10).
- A corpus of 40 real and published telegrams (libmbus, wmbusmeters, jMBus, OMS Annex N),
  wired and wireless, with every deviation from the standard named and tested.
- The `decode` example: one telegram per line, wired/wireless and format detected, keys
  with `--key` or in the file; fuzz target `oms`; a no-floats test.
- Media names for repeaters, radio converters, gateways, valves, breakers.

### Changed (breaking)

- **Fixes from an independent review**: a mode-10 telegram with bytes between the
  encrypted part and the tag is refused unless the tag covers them (it was reported
  `Authenticated` with appended records); an AFL announcing a MAC that is absent fails
  with `Check::Mac` (it opened as `Encrypted`); security modes other than 5 and 7 stay
  `Encrypted` (mode 13 with a short payload was read as records); `wired::scan` waits for
  an incomplete frame instead of taking an `E5` in its data for an acknowledgement (a
  chunked reply ended a readout with no telegram); `DateTime::new` stops at 2299 (type
  F); format B with L + 1 of 129 or 130 is `InvalidLength`.
- The `decode`, `converter` and `listen` examples are gone: use `mbus`.

- `master::response_timeout_bits` is `response_timeout_ms(baud)` and `Request` has no
  `timeout_bits`: the timeout was counted in bit times at 2400 Bd, so its 50 ms shrank at
  higher rates (47 ms instead of 85 ms at 9600 Bd). `Request::timeout_ms(baud)` is now
  330 bit times at `baud` plus 50 ms.

- `Body` has the variants `Compact`, `Format` and `Fragment`; an AFL with a fragment ID
  other than 0 ends parsing with `Body::Fragment` instead of misreading the next piece
  as a transport layer. An AFL MAC without MCL (a last fragment) takes its length from
  the AFL length.

- `wireless::Address` is now `mbus_kit::Address` and is shared with `LongHeader`, which
  is `{ address, short }`.
- `Body::Encrypted` is a tuple variant holding `Encrypted`; `Application` has `ell`,
  `afl`, `authenticity`, `meter()`, `records()`; `ShortHeader` has `config_ext`.
- `Vib` moved to `mbus_kit::vif` with accessors (`vif()`, `plain_text()`);
  `Vib::describe` and `record::Description` are replaced by `Vib::description` /
  `Record::description` and `vif::Description`.
- `Record::quantity` applies corrections and refuses unmodelled VIFEs; it also converts
  reals exactly (D-012, superseding D-003).
- `DateTime` has `time: Time`, `has_seconds`, `leap_year`, `weekday`, `week`.
- A mode-5 configuration with zero encrypted blocks is plaintext (OMS Vol. 2 p. 62).

### Initial

- Wired M-Bus link layer (EN 13757-2): ACK, short, control and long frames with
  checksum, incremental parsing, encoding, `snd_nke` and `req_ud2`.
- Wireless M-Bus link layer (EN 13757-4): frame formats A and B with CRC-16/EN-13757
  per block, decoding into a caller buffer, format A encoding.
- Application layer (EN 13757-3), data records and values; the EN 13757-3 reference
  telegram decodes and re-encodes byte for byte.

[Unreleased]: https://github.com/hupe1980/mbus-kit/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/hupe1980/mbus-kit/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/hupe1980/mbus-kit/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/hupe1980/mbus-kit/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hupe1980/mbus-kit/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/hupe1980/mbus-kit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/hupe1980/mbus-kit/releases/tag/v0.1.0
