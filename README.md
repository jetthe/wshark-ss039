# SUBSET-039 NRBC Wireshark Lua dissector

`subset039_nrbc.lua` is a Wireshark Lua dissector for the ERTMS/ETCS **NRBC (Neighbour RBC)
messages** defined by ERA **SUBSET-039 v3.2.0, "FIS for the RBC/RBC Handover"**
(<https://www.era.europa.eu/system/files/2023-01/sos3_index012_-_subset-039_v320.pdf>),
together with the matching **SUBSET-026 v3.6.0** (SRS chapter 7) for packet layouts and
variable codings.

It decodes the RBC/RBC handover protocol used between Radio Block Centres:

| ID | Message | Direction |
|----|---------|-----------|
| 201 | Pre-Announcement | RBCHOV → RBCACC |
| 202 | Route Related Information Request | RBCHOV → RBCACC |
| 203 | Announcement | RBCHOV → RBCACC |
| 204 | Cancellation | both |
| 205 | Acknowledgement | both |
| 206 | RRI Confirmation | RBCHOV → RBCACC |
| 207 | Train Data | RBCHOV → RBCACC |
| 208 | Train Running Number | RBCHOV → RBCACC |
| 221 | Route Related Information | RBCACC → RBCHOV |
| 222 | Taking Over Responsibility | RBCACC → RBCHOV |
| 223 | Life Sign | both |
| 224 | Request for RRI Confirmation | RBCACC → RBCHOV |

## Features

- Full bit-level decoding of the 123-bit NRBC message header (`NID_NRBCMESSAGE`, `L_MESSAGE`,
  `NID_C`, `NID_RBC`, `NID_ENGINE`, border `NID_C`/`NID_BG`, `T_RBC`, `M_ACK`) and of all
  message-specific variables. Bits are packed MSB first, as required by SUBSET-026 chapter 7.
- The **Life Sign (223)** uses its own shortened header (message id, length, `NID_C`, `NID_RBC`,
  `T_RBC` — 74 bits, no engine/border identities and no `M_ACK`), as defined in SUBSET-039 v3.2.0.
- Decoding of the SUBSET-026 packets used by NRBC messages: `NID_PACKET`, `Q_DIR`, `L_PACKET`
  (in bits) and `Q_SCALE`, **plus the packet content decoded variable by variable** for all 21
  packet types used by NRBC messages (track-to-train and train-to-track). This includes `N_ITER`
  loops (also nested loops) and qualifier-controlled fields, with enum value names from
  SUBSET-026 chapter 7 where available. Packet 255 (End of Information) and final padding are shown.
- **Direction-aware packet layouts**: packets 2 and 5 exist in both directions with different
  structures (e.g. packet 5 is *Linking* track-to-train in an RRI, but *Train running number*
  train-to-track in message 208). The dissector selects the layout from the message context.
- Repeated packet fields are annotated with their iteration path (e.g. `[iter 0/2]`), and every
  tree field carries its exact bit range, counted from the start of the NRBC message, to make
  comparison with the SUBSET-026 tables easy.
- Consistency and conformance validation: `L_MESSAGE` must match the actual payload length and
  the parsed content (including padding); mandatory/allowed packets per message type and the
  "no duplicate packet type except 65, 66 and 88" rule are checked. Invalid recognized NRBC
  messages are claimed and highlighted with a filterable expert error and raw payload data.
  Unknown, disallowed, duplicate, or undecodable packets inside a recognized message are also
  highlighted and shown with raw hex instead of being passed to other dissectors.
- Filterable fields, e.g. `nrbc.message_id`, `nrbc.nid_rbc`, `nrbc.nid_engine`, `nrbc.t_rbc`,
  `nrbc.d_remaindistance`, `nrbc.n_remainlx`, `nrbc.packet.id`, and all packet content fields
  as `nrbc.pkt.<variable>` (e.g. `nrbc.pkt.nid_operational`, `nrbc.pkt.n_iter`). Expert notices
  are filterable as `nrbc.message.error`, `nrbc.packet.error`, and `nrbc.packet.undecoded`;
  `nrbc.message.raw` contains the raw payload of a fatally invalid message.

## Changes from the SUBSET-039 v2.3.0 version of this script

- New message types **207 (Train Data)** and **208 (Train Running Number)**.
- **Life Sign (223)** now uses the shortened header and can be sent in both directions.
- **Pre-Announcement (201)**: supports `M_MODE = 12` (Limited Supervision) in addition to
  FS/OS/SR/TR/PT/NL; optional train-to-track packets 2 (on-board supported system versions)
  and 5 (train running number) are decoded.
- **RRI Request (202)**: new fields `N_REMAINLX`, `N_REMAINPLATFORM`, `N_REMAINPBD`;
  `Q_REMAINTRACTIONPOWERCHANGE` replaced by `Q_REMAINTRACTIONSYSTEMCHANGE`; new
  `Q_REMAINCURRENT`. The message is now 26 bytes instead of 24.
- **RRI (221)**: optional packets extended with 40, 52, 69 and 88; packet 88 may be repeated
  (like 65/66).
- **M_MODE** value names updated to SUBSET-026 v3.6.0 (12 = Limited Supervision,
  13 = National System, 15 = Passive Shunting).
- Packet 39 renamed *Track Condition Change of traction system*; packet 11 shown as *Train data*.
- **Backward compatibility break**: messages in the old v2.3.0 format (e.g. a 24-byte RRI
  Request or a Life Sign with the full 123-bit header) are no longer recognized. Older system
  version languages are covered by chapter 6 and the annexes of SUBSET-039 v3.2.0 and are not
  decoded by this script.

## Installation and use

Copy `subset039_nrbc.lua` into your personal Lua plugins directory
(e.g. `~/.local/lib/wireshark/plugins/` on Linux, `%APPDATA%\Wireshark\plugins\` on Windows),
or load it with tshark:

```sh
tshark -r capture.pcap -X lua_script:subset039_nrbc.lua
```

The script registers **heuristic dissectors for TCP and UDP**. Known NRBC message identifiers
are claimed even when validation fails so that conformance errors remain visible. An unknown
identifier is claimed only when `L_MESSAGE` matches the payload length and the minimum header
size is plausible; other payloads remain eligible for other dissectors. No port configuration
is needed. If heuristic dissection is disabled in your setup, enable **NRBC** under
*Analyze → Enabled Protocols*.

Preferences (Wireshark → Preferences → Protocols → NRBC):

- **Payload offset (bytes)**: number of bytes to skip at the start of the transport payload.
- **Show bit ranges**: append the bit range of each field to its label (default on).

## Scope and limitations

- Only the **current NRBC message language** (chapter 5 of SUBSET-039 v3.2.0) is decoded.
  The formats for older system versions (chapter 6 and annexes B.1–B.3) are not covered.
- Only the **NRBC message** is decoded. On real RBC/RBC links the NRBC message is carried inside
  the SUBSET-098 RBC-RBC safe communication interface (EN 50159 "black channel"), which has
  since been updated to v4.0.0; SUBSET-098 itself is not decoded. Set the payload offset
  preference to skip those wrapper bytes, or capture at the NRBC interface.
- **Packet contents are decoded variable by variable** using the layouts in
  `tests/packet_layouts.py` (SUBSET-026 chapter 7), which are the single source of truth shared
  with the test suite. The Lua tables inside `subset039_nrbc.lua` are generated from those
  layouts and from `tests/enums.json` (value names extracted from SUBSET-026) with
  `tests/generate_lua_layouts.py`. Packet types without a known layout, or content that does not
  match the layout exactly, are shown as raw hex instead.
- Only the packet types listed in SUBSET-039 v3.2.0 §5.5 are recognized. Messages containing
  other packet types, or violating the SUBSET-039 message rules, are left for other dissectors.
- Other updated references do not affect the decoding: SUBSET-035 (new reference, STM FFFIS)
  is unrelated to NRBC messages; SUBSET-054 and SUBSET-108 are no longer referenced;
  SUBSET-040 dimensioning rules do not change the explicitly specified field lengths.

## Tests

The dissection is verified end-to-end against an independent Python implementation of the
bit layouts. Requirements: Python 3 and tshark with Lua support (tested with TShark 4.4.19).

```sh
cd tests
./run_tests.sh
```

This generates `samples.pcap` with valid samples for all 12 message types over UDP and TCP
(including the 207/208 messages, the shortened Life Sign and maximal M221 messages with all
optional packets) plus invalid messages that must be rejected, and compares every decoded field
and packet against the expected values. The pre-announcement samples include packet 11 variants
with three M_VOLTAGE entries and four NID_NTC entries, in FS, OS and LS modes, including a case
where M_VOLTAGE is zero so that NID_CTRACTION is correctly omitted. An M221 sample also
exercises the nested iteration levels of packet 27: 4 category difference entries, 5 static
speed profile changes, and 2–7 category difference entries per change, covering both Q_DIFF
branches.

The expected decoded fields of every generated packet are computed by an independent Python
reference decoder (`tests/packet_decoder.py`) using the same shared layouts, and `compare.py`
verifies every decoded packet content field, in order, via tshark's PDML output. The Lua layout,
field-bit and enum tables inside `subset039_nrbc.lua` can be regenerated with
`python3 tests/generate_lua_layouts.py` (reading `tests/packet_layouts.py` and
`tests/enums.json`).
