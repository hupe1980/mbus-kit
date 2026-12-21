+++
title = "Status"
description = "What mbus-kit implements, its OMS 5.0.1 and TR06 conformance, what has been verified against real and published telegrams, and what it does not support."
weight = 80
+++

## Implemented

| Area | Supported |
|---|---|
| Wired link layer | ACK, short, control and long frames; checksum; incremental parsing; resynchronising scan; encoding |
| Wired master | Multi-telegram readout with FCB, retries and an outcome (a failed one says what it heard); replies only from the addressed meter, optionally bound to its printed ID; secondary addressing with wildcards and fabrication number; bus search; set address, baud rate, clock, application reset; a blocking driver over any port or TCP gateway |
| JSON and the `mbus` tool | One JSON object per telegram (no_std); `mbus decode/read/search/listen` |
| Receiver sticks | IMST iM871A and iU891A, Amber AMB8465: telegrams with RSSI, receive-mode commands |
| Wireless link layer | Frame formats A and B with CRC-16/EN-13757 per block; frames with CRCs already removed; encoding in every format |
| Layers | ELL (CI `8C`–`8F`, also with nothing behind it), AFL (CI `90`) with fragment reassembly, transport CIs `72`, `7A`, `78`, `51`, `5A`, `5B`, `6E`–`70`, `71`, `74`, `75`, `80`, `8A`, `8B`; any other CI is `Body::Unsupported` with its outer layers kept |
| OMS over LoRaWAN | OMS TR06 v2.0.8: FPorts of Table 4, FRMPayloads with profiles A, B and D, AFL fragments; raw LoRaWAN 1.0.x frames (MIC, FRMPayload decryption); ChirpStack and TTN uplink events in `mbus` |
| Compact frames | CI `79`, `7B`, `73` expanded with a caller-owned layout cache and checked by the full-frame CRC; format frames CI `69`, `6A`, `6B` |
| OMS security (`oms`) | Mode 5, mode 7 with CMAC, mode 10 (AES-CCM), ELL AES-CTR; authenticity per telegram and per record; zeroized keys |
| Simulator (`oms`) | Secured telegrams: modes 5, 7 and 10, plain or encrypted ELL, plaintext tail, formats A, B, stripped |
| Records | DIF/DIFE; VIF with the primary, `FB`, `FD`, `FD FD` and combinable tables; plain-text VIF; LVAR; filler; manufacturer data |
| Values | Signed and unsigned integers, BCD (negative, invalid), IEEE reals as exact decimals, dates and times (types G, J, F, I), time offsets (type M), compact profiles (VIFE `13`, `1E`, `1F`) with dates, exact corrections |

## OMS 5.0.1 conformance

Checked against OMS Vol. 2 Issue 5.0.1 (2023-12) with Annexes B, F, N, P, Q and R, and
TR06 v2.0.8. Every telegram family is either decoded or named here.

| Family | OMS 5.0.1 | mbus-kit |
|---|---|---|
| Meter data, SND-NR / RSP-UD (CI `72`, `7A`) | §8.4, Annex D | decoded, every Annex B data point |
| Installation, access, ACK/NACK (CI `80`, `8A`, `8B`; ELL only) | §7.3 Table 28 | decoded, no records |
| Alarms (CI `71`, `74`, `75`), application errors (CI `6E`–`70`) | §8.8, Table 29 | plaintext: raw payload; encrypted: not decrypted |
| Commands (CI `51`, `5A`, `5B`) | Annex B Table B.2 | records; action codes `00`–`0F` read as record errors |
| ELL (`8C`, `8E`), AFL (`90`) with fragments | §5.2.2.2, §6 | decoded, fragments joined |
| Security profiles A, B, D (modes 5, 7, 10) | §9, Table 43 | decrypted; B and D authenticated, also with zero encrypted blocks |
| Profile C (mode 13, TLS), TLS handshake (CI `5F`, `9E`, `9F`) | Annex F | header parsed, not decrypted |
| Key selection by KeyID (consumer information, KeyID 8) | §9.2.2 Table 45 | not yet: one key per meter |
| Clock sync (CI `62`, `6C`, `6D`) | §8.7, N.8.2 | `Body::Unsupported` |
| SITP (CI `C3`–`C6`), image transfer (CI `C0`–`C2`, `C7`) | §9.4, Annex M | `Body::Unsupported` |
| Application select (CI `50`, `52`–`57`, `66`–`68`) | §8.10 | `Body::Unsupported` |
| DLMS, SML (CI `60`, `61`, `64`, `65`, `7C`–`7F`) | §8.5, §8.6 | `Body::Unsupported` (electricity) |
| Network management, baud rate, MBAL (CI `82`–`93`, `B8`–`BF`, `CF`) | Table 1 | `Body::Unsupported` |
| Frame format C (OMS LPWAN) | §5.2.3, Annex Q | not yet |
| C field as message type (SND-IR, ACC-DMD, …) | Table 16 | raw C field; named for LoRaWAN ports only |
| Device types, including `1D`–`1F` | §2.3 Table 2 | named |

## Verified

- **41 real and published telegrams** in `tests/corpus/`: 15 wired frames from
  libmbus (Kamstrup, Elster, Sensus, Siemens, Itron, Elvaco, Relay, EDC, EMU, ABB,
  Engelmann) and 26 wireless telegrams from the OMS Annex N, wmbusmeters and jMBus
  (Sensus, Techem, Qundis, Engelmann, Kamstrup, Zenner, Bmeters, Baylan, Weptech,
  Gran-System, Aventies, ebeco, Siemens). Every record matches the documented value;
  where the crate deliberately differs (manufacturer VIFEs, invalid BCD, reals), the
  fixture names the deviation.
- **OMS security**: OMS Vol. 2 Annex N examples for mode 5 (short and long header,
  partial encryption), mode 7 with AFL (radio, radio adapter, wired), and real Kamstrup
  ELL, Techem, Qundis, Sensus and ebeco telegrams with their keys. Every single-bit
  change to an authenticated mode-7 telegram or an ELL payload is rejected.
- **Mode 10** (AES-CCM): OMS Annex N N.2.6 and a real Kamstrup water meter with its
  corrupted twin; every single-bit change is rejected.
- **Fragments**: OMS Annex N N.3 (radio, mode 7 with CMAC), N.4 (wired, mode 5) and N.5
  (radio, mode 10), three fragments each. Every single-bit change to the N.3 pieces or
  its MAC is rejected. No other open implementation reassembles AFL fragments.
- **Compact frames**: the Kamstrup format-B compact frame and its corrupted twin (only
  the full-frame CRC catches it), kamwater full/compact pairs, the EN 13757-3 G.5
  example. **Compact profiles and type M**: OMS Annex G G.6/G.7, a Techem heat cost
  allocator, and N.13, whose 2 × 46 readings match the Annex table.
- The **wired master** against a simulated bus with realistic collisions (overlapping
  `E5`s, garbled replies): every meter of buses of up to 250 meters with clustered IDs is
  found; command frames match the m-bus.com, libmbus and pyMeterBus reference frames
  byte for byte. No frame from another address, direction or meter, and no cut-off
  readout, is reported as complete (tested and fuzzed).
- **Receiver sticks**: real captures from an iM871A (wmbusmeters issues #750, #1055,
  #1517), an AMB8465 (#1049) and an iU891A, and the vendors' command examples; corrupted
  and truncated stick frames cost only themselves. The **serial driver** against a
  simulated converter (echo, noise, 1-byte chunks, silence, random and endless replies,
  collisions, cut, late and split replies)
  and a real TCP socket.
- **JSON**: every corpus telegram parses with a strict RFC 8259 parser, its numbers equal
  the exact quantities; fuzzed.
- The **EN 13757-3 reference telegram** decodes to the documented values and re-encodes
  byte for byte. The **simulator** writes OMS Annex N N.2.1, N.2.3 and N.2.6 byte for
  byte from their inputs. CRC-16/EN-13757 and AES-CMAC match their published check values.
- **OMS over LoRaWAN**: every TR06 Annex A example (A.3–A.7) decodes to its documented
  records, and every encrypted PHYPayload opens to its plaintext; every single-bit change
  and every inserted or removed byte fails the MIC.
- Truncated, corrupted and random input is an error, never a panic: tested and fuzzed
  (wired, wireless, records, oms, master, fragment, stick, serial, json, lorawan; the simulator's
  output is opened again). The `no_std` release build has no panic path in the
  library's code.

## Not yet verified

- **Frame format B with two CRCs** (frames over 128 bytes): only the single-CRC case is
  confirmed by a real frame; the encoder writes what the decoder reads.
- **Mode 7 from a real meter**: only the OMS Annex N and TR06 Annex A examples are public.
- **OMS over LoRaWAN from a real meter**, and profile D over LoRaWAN: TR06 has no
  profile-D example; the N.2.6 transport layer stands in.
- **Real hardware on this project's bench**: the serial driver and the stick decoders
  are tested against simulations and recorded captures from other people's sticks.
- **An ELL-encrypted compact frame**: every public Kamstrup compact frame is published
  already decrypted; the path is the tested ELL decryption followed by the tested
  compact parser.
- EN 13757-3:2018 itself is not public; its tables were taken from the OMS data point
  list (Annex B) and cross-checked against four implementations.

## Not supported

- Mode 13 (TLS) and the bidirectional key exchange.
- Encrypted alarms, errors, clock sync, SITP and compact frames inside mode 5, 7 or 10.
  Annex N N.8.2 and N.12.2–N.12.4 show some of these.
- Data types K and L (daylight saving, listening window). No OMS data point uses them.
