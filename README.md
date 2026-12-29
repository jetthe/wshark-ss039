# SUBSET-039 NRBC Wireshark Lua dissector

`subset039_nrbc.lua` is a Wireshark Lua dissector for the ERTMS/ETCS **NRBC (Neighbour RBC)
messages** defined by ERA **SUBSET-039 v2.3.0, "FIS for the RBC/RBC Handover"**
(<https://www.era.europa.eu/system/files/2023-01/sos1_index012_-_subset-039_v230.pdf>).

It decodes the RBC/RBC handover protocol used between Radio Block Centres:

| ID | Message | Direction |
|----|---------|-----------|
| 201 | Pre-Announcement | RBCHOV → RBCACC |
| 202 | Route Related Information Request | RBCHOV → RBCACC |
| 203 | Announcement | RBCHOV → RBCACC |
| 204 | Cancellation | both |
| 205 | Acknowledgement | both |
| 206 | RRI Confirmation | RBCHOV → RBCACC |
| 221 | Route Related Information | RBCACC → RBCHOV |
| 222 | Taking Over Responsibility | RBCACC → RBCHOV |
| 223 | Life Sign | RBCACC → RBCHOV |
| 224 | Request for RRI Confirmation | RBCACC → RBCHOV |

## Features

- Full bit-level decoding of the 123-bit NRBC message header (`NID_NRBCMESSAGE`, `L_MESSAGE`,
  `NID_C`, `NID_RBC`, `NID_ENGINE`, border `NID_C`/`NID_BG`, `T_RBC`, `M_ACK`) and of all
  message-specific variables (e.g. the RRI Request limits, `M_MODE`, `Q_RRIMACHANGE`,
  `T_RBCACK`/`T_RBCCONF`, ...). Bits are packed MSB first, as required by SUBSET-026 chapter 7.
- Decoding of the SUBSET-026 packets used by NRBC messages (packet 3, 5, 11, 15, 21, 27, 39,
  41, 51, 65, 66, 68, 70, 71, 80): `NID_PACKET`, `Q_DIR`, `L_PACKET` (in bits) and `Q_SCALE`,
  plus the packet content as hex. Packet 255 (End of Information) and final padding are shown.
- Every tree field is annotated with its exact bit range, counted from the start of the NRBC
  message, to make comparison with the SUBSET-039 tables easy.
- Consistency and conformance validation: `L_MESSAGE` must match the actual payload length and
  the parsed content (including padding); mandatory/allowed packets per message type and the
  "no duplicate packet type except 65/66" rule are checked. Messages that violate these rules
  are not dissected, which also keeps heuristic false positives very rare.
- Filterable fields, e.g. `nrbc.message_id`, `nrbc.nid_rbc`, `nrbc.nid_engine`, `nrbc.t_rbc`,
  `nrbc.d_remaindistance`, `nrbc.packet.id`.

## Installation and use

Copy `subset039_nrbc.lua` into your personal Lua plugins directory
(e.g. `~/.local/lib/wireshark/plugins/` on Linux, `%APPDATA%\Wireshark\plugins\` on Windows),
or load it with tshark:

```sh
tshark -r capture.pcap -X lua_script:subset039_nrbc.lua
```

The script registers **heuristic dissectors for TCP and UDP**. NRBC traffic is recognized by
the message identifier plus strict length/structure validation, so no port configuration is
needed. If heuristic dissection is disabled in your setup, enable **NRBC** under
*Analyze → Enabled Protocols*.

Preferences (Wireshark → Preferences → Protocols → NRBC):

- **Payload offset (bytes)**: number of bytes to skip at the start of the transport payload.
- **Show bit ranges**: append the bit range of each field to its label (default on).

## Scope and limitations

- Only the **NRBC message** (SUBSET-039 payload) is decoded. On real RBC/RBC links the NRBC
  message is carried inside the SUBSET-098 RBC-RBC safe communication interface (EN 50159
  "black channel"); SUBSET-098 itself is not decoded. Set the payload offset preference to
  skip those wrapper bytes, or capture at the NRBC interface.
- **Packet contents are not decoded variable by variable**: those layouts are defined in
  SUBSET-026 chapter 7, not in SUBSET-039. The dissector shows each packet's header fields and
  its content as hex (repacked from the exact bit offset).
- Only the packet types listed in SUBSET-039 §6.5 are recognized. Messages containing other
  packet types, or violating the SUBSET-039 message rules, are left for other dissectors.

## Tests

The dissection is verified end-to-end against an independent Python implementation of the
bit layouts. Requirements: Python 3 and tshark with Lua support (tested with TShark 4.4.19).

```sh
cd tests
./run_tests.sh
```

This generates `samples.pcap` (19 frames: all 10 message types over UDP and TCP, plus invalid
messages that must be rejected) and compares every decoded field and packet against the
expected values (231 checks).
