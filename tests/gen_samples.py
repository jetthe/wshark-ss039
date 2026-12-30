#!/usr/bin/env python3
"""Generate synthetic SUBSET-039 v3.2.0 NRBC messages in a pcap plus expected decode values.

Independent implementation of the SUBSET-039 v3.2.0 / SUBSET-026 v3.6.0 bit layouts,
used to verify subset039_nrbc.lua with tshark -X lua_script.
"""
import json
import struct
from pathlib import Path

from packet_decoder import decode_packet

HERE = Path(__file__).resolve().parent


# BitWriter packs integer values MSB first into a list of bits. tobytes()
# pads with zero bits up to the next octet, as required by the ERTMS/ETCS
# packing rules (SUBSET-026 chapter 7).
class BitWriter:
    def __init__(self):
        self.bits = []

    def put(self, value, nbits):
        assert 0 <= value < (1 << nbits), (value, nbits)
        self.bits.extend([(value >> i) & 1 for i in range(nbits - 1, -1, -1)])

    def extend(self, other):
        self.bits.extend(other.bits)

    def __len__(self):
        return len(self.bits)

    def tobytes(self):
        bits = list(self.bits)
        while len(bits) % 8:
            bits.append(0)
        out = bytearray()
        for i in range(0, len(bits), 8):
            byte = 0
            for bit in bits[i:i + 8]:
                byte = (byte << 1) | bit
            out.append(byte)
        return bytes(out)


# Default header field values shared by the sample messages. Individual
# samples override them via the header argument of build_message/add.
HEADER = dict(nid_c_rbc=1, nid_rbc=0x123, nid_engine=0xABCDEF,
              nid_c_bg=2, nid_bg=0x45, t_rbc=123456, m_ack=1)


# Build one NRBC message. Standard messages use the 123-bit header (fields
# 1-9 of SUBSET-039 figure 5); life_sign=True uses the shortened 74-bit
# Life Sign header (section 5.4.3). L_MESSAGE is computed in bytes,
# including the final padding to the octet border.
def build_message(msg_id, body, header=None, l_message_override=None, life_sign=False):
    h = dict(HEADER)
    if header:
        h.update(header)
    header_len = 74 if life_sign else 123
    total_bits = header_len + len(body)
    l_message = (total_bits + 7) // 8
    if l_message_override is not None:
        l_message = l_message_override
    w = BitWriter()
    w.put(msg_id, 8)
    w.put(l_message, 10)
    w.put(h["nid_c_rbc"], 10)
    w.put(h["nid_rbc"], 14)
    if not life_sign:
        w.put(h["nid_engine"], 24)
        w.put(h["nid_c_bg"], 10)
        w.put(h["nid_bg"], 14)
    w.put(h["t_rbc"], 32)
    if not life_sign:
        w.put(h["m_ack"], 1)
    assert len(w) == header_len
    w.extend(body)
    data = w.tobytes()
    assert len(data) == (header_len + len(body) + 7) // 8
    return data, h


# Expected packet names per (packet id, direction context). The contexts
# "track2train" and "train2track" match the Lua dissector, because packet
# numbers can have different meanings per direction (e.g. packet 5).
PACKET_NAMES = {
    (3, "track2train"): "National Values", (5, "track2train"): "Linking",
    (15, "track2train"): "Level 2/3 Movement Authority", (21, "track2train"): "Gradient Profile",
    (27, "track2train"): "International Static Speed Profile",
    (39, "track2train"): "Track Condition Change of traction system",
    (40, "track2train"): "Track Condition Change of allowed current consumption",
    (41, "track2train"): "Level Transition Order", (51, "track2train"): "Axle Load Speed Profile",
    (52, "track2train"): "Permitted Braking Distance Information",
    (65, "track2train"): "Temporary Speed Restriction",
    (66, "track2train"): "Temporary Speed Restriction Revocation",
    (68, "track2train"): "Track Condition", (69, "track2train"): "Track Condition Station Platforms",
    (70, "track2train"): "Route Suitability Data", (71, "track2train"): "Adhesion factor",
    (80, "track2train"): "Mode profile", (88, "track2train"): "Level Crossing information",
    (2, "train2track"): "Onboard supported system versions", (5, "train2track"): "Train running number",
    (11, "train2track"): "Train data",
}


# Repack bits MSB first into hex bytes, zero padding the last byte. This
# mirrors Cursor:hex_field in the Lua dissector.
def bits_to_hex(bits):
    bits = list(bits)
    out = []
    for i in range(0, len(bits), 8):
        chunk = list(bits[i:i + 8])
        while len(chunk) < 8:
            chunk.append(0)
        byte = 0
        for bit in chunk:
            byte = (byte << 1) | bit
        out.append(f"{byte:02X}")
    return " ".join(out)


# Build one packet and attach metadata (meta) that serves as expected
# values in expected.json: L_PACKET in bits including the packet header,
# Q_DIR/Q_SCALE when present, and the repacked content hex.
def build_packet(pid, content, context, with_dir=True, with_scale=True, dir_val=1, scale_val=1,
                 raw=False, name=None):
    w = BitWriter()
    w.put(pid, 8)
    if with_dir:
        w.put(dir_val, 2)
    header_bits = len(w) + 13 + (2 if with_scale else 0)
    total = header_bits + len(content)
    w.put(total, 13)
    if with_scale:
        w.put(scale_val, 2)
    w.extend(content)
    assert len(w) == total
    w.meta = {
        "id": pid,
        "name": name or PACKET_NAMES[(pid, context)],
        "l_packet": total,
        "direction": dir_val if with_dir else None,
        "scale": scale_val if with_scale else None,
        "content_bits": len(content),
        "content_hex": bits_to_hex(content.bits),
        "fields": [],
    }
    if raw:
        w.meta["raw"] = True
        w.meta["message_error"] = True
    else:
        w.meta["fields"] = decode_packet(pid, context, content.bits)
    return w


def raw_copy(packet):
    clone = BitWriter()
    clone.bits = list(packet.bits)
    clone.meta = dict(packet.meta)
    clone.meta["raw"] = True
    clone.meta["message_error"] = True
    clone.meta["fields"] = []
    return clone


def empty_body():
    return BitWriter()


# ---------------------------------------------------------------------------
# Packet builders (SUBSET-026 v3.6.0 chapter 7). Simple builders create
# minimal valid packets; the *_max builders create maximal RRI variants and
# packet27_nested exercises the nested difference iterations.
# ---------------------------------------------------------------------------
def packet15():
    # Packet 15 Level 2/3 Movement Authority, minimal complete content:
    # no MA section iterations and all qualifiers zero (conditional fields omitted).
    c = BitWriter()
    c.put(50, 7)
    c.put(100, 10)
    c.put(0, 5)
    c.put(1000, 15)
    c.put(0, 1)
    c.put(0, 1)
    c.put(0, 1)
    c.put(0, 1)
    return build_packet(15, c, "track2train")


# Packet 21 Gradient Profile (minimal complete content).
def packet21():
    c = BitWriter()
    c.put(200, 15)
    c.put(1, 1)
    c.put(0xA5, 8)
    c.put(0, 5)
    return build_packet(21, c, "track2train")


def packet15_with_trailing_data():
    packet = packet15()
    content = BitWriter()
    content.bits = packet.bits[25:]
    content.put(0, 8)
    return build_packet(15, content, "track2train", raw=True)


def packet_unknown():
    content = BitWriter()
    content.put(0xA5, 8)
    return build_packet(99, content, "track2train", raw=True, name="Unknown/unsupported")


# Packet 27 International Static Speed Profile (minimal complete content).
def packet27():
    c = BitWriter()
    c.put(300, 15)
    c.put(70, 7)
    c.put(1, 1)
    c.put(0, 5)
    c.put(0, 5)
    return build_packet(27, c, "track2train")


# Packet 65 Temporary Speed Restriction (includes V_TSR).
def packet65(nid_tsr=5):
    c = BitWriter()
    c.put(nid_tsr, 8)
    c.put(400, 15)
    c.put(100, 15)
    c.put(1, 1)
    c.put(50, 7)
    return build_packet(65, c, "track2train")


# Packet 66 TSR Revocation (track to train, no Q_SCALE).
def packet66():
    c = BitWriter()
    c.put(5, 8)
    return build_packet(66, c, "track2train", with_scale=False)


# Packet 80 Mode profile (complete v3.6.0 layout).
def packet80():
    c = BitWriter()
    c.put(500, 15)
    c.put(1, 2)
    c.put(60, 7)
    c.put(600, 15)
    c.put(700, 15)
    c.put(1, 1)
    c.put(0, 5)
    return build_packet(80, c, "track2train")


# Packet 11 Train data (train to track), minimal content.
def packet11():
    # Packet 11 Train data (train to track), minimal complete content with both
    # iteration counters zero.
    c = BitWriter()
    c.put(1, 4)
    c.put(100, 15)
    c.put(400, 12)
    c.put(120, 7)
    c.put(2, 8)
    c.put(3, 7)
    c.put(1, 2)
    c.put(4, 10)
    c.put(0, 5)
    c.put(0, 5)
    return build_packet(11, c, "train2track", with_dir=False, with_scale=False)


def packet11_multi(voltages=(1, 2, 3), ntcs=(11, 22, 33, 44)):
    # Packet 11 with a chosen number of M_VOLTAGE(k) entries and NID_NTC(k)
    # entries (SUBSET-026 v3.6.0, 7.4.3.5). NID_CTRACTION(k) is present only
    # when the corresponding M_VOLTAGE(k) is not zero.
    c = BitWriter()
    c.put(1, 4)
    c.put(100, 15)
    c.put(400, 12)
    c.put(120, 7)
    c.put(2, 8)
    c.put(3, 7)
    c.put(1, 2)
    c.put(4, 10)
    c.put(len(voltages), 5)
    for voltage in voltages:
        c.put(voltage, 4)
        if voltage != 0:
            c.put(0x123, 10)
    c.put(len(ntcs), 5)
    for ntc in ntcs:
        c.put(ntc, 8)
    return build_packet(11, c, "train2track", with_dir=False, with_scale=False)


# Packet 2 Onboard supported system versions (train to track).
def packet2_train2track():
    c = BitWriter()
    c.put(32, 7)
    c.put(0, 5)
    return build_packet(2, c, "train2track", with_dir=False, with_scale=False)


# Packet 5 Train running number (train to track).
def packet5_train2track():
    c = BitWriter()
    c.put(0x11223344, 32)
    return build_packet(5, c, "train2track", with_dir=False, with_scale=False)


# Packet 5 Linking (track to train).
def packet5_track2train():
    c = BitWriter()
    c.put(500, 15)
    c.put(0, 1)
    c.put(0x45, 14)
    c.put(1, 1)
    c.put(1, 2)
    c.put(2, 6)
    c.put(0, 5)
    return build_packet(5, c, "track2train")


# Packet 40 Track Condition Change of allowed current consumption.
def packet40():
    c = BitWriter()
    c.put(1000, 15)
    c.put(0x35, 10)
    return build_packet(40, c, "track2train")


# Packet 52 Permitted Braking Distance Information.
def packet52():
    c = BitWriter()
    c.put(0, 1)
    c.put(1000, 15)
    c.put(1, 1)
    c.put(5, 8)
    c.put(1, 1)
    c.put(200, 15)
    c.put(300, 15)
    c.put(0, 5)
    return build_packet(52, c, "track2train")


# Packet 69 Track Condition Station Platforms.
def packet69():
    c = BitWriter()
    c.put(0, 1)
    c.put(600, 15)
    c.put(120, 15)
    c.put(2, 4)
    c.put(1, 2)
    c.put(0, 5)
    return build_packet(69, c, "track2train")


# Packet 88 Level Crossing information with Q_LXSTATUS = 0.
def packet88(nid_lx=7, d_lx=850):
    c = BitWriter()
    c.put(nid_lx, 8)
    c.put(d_lx, 15)
    c.put(60, 15)
    c.put(0, 1)
    return build_packet(88, c, "track2train")


def packet88_stop():
    # Level crossing information with Q_LXSTATUS = 1 and Q_STOPLX = 1, so all
    # conditional fields (V_LX, Q_STOPLX, L_STOPLX) are present.
    c = BitWriter()
    c.put(9, 8)
    c.put(900, 15)
    c.put(70, 15)
    c.put(1, 1)
    c.put(45, 7)
    c.put(1, 1)
    c.put(30, 15)
    return build_packet(88, c, "track2train")


def packet15_max():
    # Level 2/3 Movement Authority used to the maximum in an RRI: 6 MA
    # sections in total (5 iterations + end section, cf. N_REMAINMASECTION
    # maximum 6), with all section/end timers, danger point and overlap
    # fields present.
    c = BitWriter()
    c.put(50, 7)
    c.put(100, 10)
    c.put(5, 5)
    for i in range(5):
        c.put(1000 + i * 100, 15)
        c.put(1, 1)
        c.put(200 + i, 10)
        c.put(5000 + i * 100, 15)
    c.put(6000, 15)
    c.put(1, 1)
    c.put(300, 10)
    c.put(6500, 15)
    c.put(1, 1)
    c.put(400, 10)
    c.put(5500, 15)
    c.put(1, 1)
    c.put(6200, 15)
    c.put(80, 7)
    c.put(1, 1)
    c.put(6300, 15)
    c.put(500, 10)
    c.put(200, 15)
    c.put(70, 7)
    return build_packet(15, c, "track2train")


def packet21_max():
    # Gradient Profile with the maximum of 31 gradient changes
    # (N_REMAINGRADIENTCHANGES maximum 31).
    c = BitWriter()
    c.put(1000, 15)
    c.put(1, 1)
    c.put(5, 8)
    c.put(31, 5)
    for i in range(31):
        c.put(1100 + i * 10, 15)
        c.put(i % 2, 1)
        c.put(3 + (i % 5), 8)
    return build_packet(21, c, "track2train")


def packet27_max():
    # International Static Speed Profile with the maximum of 31 static speed
    # profile changes (N_REMAINSPEEDCHANGE maximum 31). The optional category
    # and per-change difference iterations are zero: maximizing them for
    # every change would exceed the L_PACKET limit of 8191 bits.
    c = BitWriter()
    c.put(2000, 15)
    c.put(120, 7)
    c.put(1, 1)
    c.put(0, 5)
    c.put(31, 5)
    for i in range(31):
        c.put(2100 + i * 10, 15)
        c.put(110 - (i % 10), 7)
        c.put(i % 2, 1)
        c.put(0, 5)
    return build_packet(27, c, "track2train")


def packet27_nested():
    # International Static Speed Profile exercising all three nested iteration
    # levels: 4 category difference entries at the n level, 5 static speed
    # profile changes at the k level, and per change 2..7 category difference
    # entries at the m level (2, 3, 4, 5 and 7 respectively). Q_DIFF cycles
    # through 0, 1 and 2 so both NC_CDDIFF and NC_DIFF branches are covered.
    c = BitWriter()
    c.put(2000, 15)
    c.put(120, 7)
    c.put(1, 1)
    c.put(4, 5)
    for n in range(4):
        q_diff = n % 3
        c.put(q_diff, 2)
        if q_diff == 0:
            c.put(n + 1, 4)
        else:
            c.put(n % 3, 4)
        c.put(10 + n, 7)
    c.put(5, 5)
    m_counts = [2, 3, 4, 5, 7]
    for k in range(5):
        c.put(2100 + k * 100, 15)
        c.put(110 - k, 7)
        c.put(k % 2, 1)
        c.put(m_counts[k], 5)
        for m in range(m_counts[k]):
            q_diff = (k + m) % 3
            c.put(q_diff, 2)
            if q_diff == 0:
                c.put(m + 1, 4)
            else:
                c.put((k + m) % 3, 4)
            c.put(5 + m, 7)
    return build_packet(27, c, "track2train")


# Packet 3 National Values, minimal content (N_ITER = 0).
def packet3_min():
    # Packet 3 National Values, complete content: one additional national area
    # identity (N_ITER = 1) and the full set of national values with
    # Q_NVKINT = 1 and Q_NVKVINTSET = 1; the nested KINT iterations are zero.
    c = BitWriter()
    c.put(5000, 15)
    c.put(1, 10)
    c.put(1, 5)
    c.put(2, 10)
    c.put(50, 7)
    c.put(45, 7)
    c.put(50, 7)
    c.put(50, 7)
    c.put(0, 7)
    c.put(50, 7)
    c.put(1000, 15)
    c.put(1, 1)
    c.put(0, 1)
    c.put(1, 1)
    c.put(0, 1)
    c.put(0, 1)
    c.put(120, 7)
    c.put(100, 7)
    c.put(2000, 15)
    c.put(100, 8)
    c.put(1500, 15)
    c.put(1, 2)
    c.put(50, 8)
    c.put(1, 1)
    c.put(500, 15)
    c.put(1, 1)
    c.put(10, 6)
    c.put(20, 6)
    c.put(30, 6)
    c.put(2, 6)
    c.put(5, 5)
    c.put(3, 4)
    c.put(1, 1)
    c.put(1, 2)
    c.put(5, 6)
    c.put(8, 6)
    c.put(0, 7)
    c.put(3, 7)
    c.put(5, 7)
    c.put(0, 5)
    c.put(0, 5)
    c.put(0, 5)
    c.put(0, 5)
    c.put(2, 5)
    c.put(0, 5)
    c.put(1, 5)
    return build_packet(3, c, "track2train")


# Packet 39 Track Condition Change of traction system (M_VOLTAGE != 0).
def packet39():
    c = BitWriter()
    c.put(3000, 15)
    c.put(1, 4)
    c.put(0x45, 10)
    return build_packet(39, c, "track2train")


# Packet 41 Level Transition Order (M_LEVELTR = 1, so NID_NTC present).
def packet41():
    c = BitWriter()
    c.put(4000, 15)
    c.put(1, 3)
    c.put(2, 8)
    c.put(5000, 15)
    c.put(0, 5)
    return build_packet(41, c, "track2train")


def packet51():
    # Q_TRACKINIT = 0 is mandatory for packet 51 in an RRI (section 5.3.1.4).
    c = BitWriter()
    c.put(0, 1)
    c.put(1500, 15)
    c.put(500, 15)
    c.put(1, 1)
    c.put(0, 5)
    c.put(0, 5)
    return build_packet(51, c, "track2train")


# Packet 68 Track Condition (Q_TRACKINIT = 0, as required in RRI).
def packet68():
    c = BitWriter()
    c.put(0, 1)
    c.put(2500, 15)
    c.put(800, 15)
    c.put(3, 4)
    c.put(0, 5)
    return build_packet(68, c, "track2train")


# Packet 70 Route Suitability Data (traction system suitability).
def packet70():
    c = BitWriter()
    c.put(0, 1)
    c.put(3500, 15)
    c.put(2, 2)
    c.put(1, 4)
    c.put(0x45, 10)
    c.put(0, 5)
    return build_packet(70, c, "track2train")


# Packet 71 Adhesion factor.
def packet71():
    c = BitWriter()
    c.put(4500, 15)
    c.put(900, 15)
    c.put(1, 1)
    return build_packet(71, c, "track2train")


# Build the variable part of the RRI Request (message 202). old_layout=True
# produces the obsolete v2.3.0 layout, used as a negative test.
def rri_request_body(old_layout=False):
    b = BitWriter()
    values = [
        (1000, 15, "nrbc.d_remaindistance"), (3, 5, "nrbc.n_remaineoaintervals"),
        (2, 5, "nrbc.n_remaintsr"), (1, 1, "nrbc.q_addrestrictions"),
        (4, 5, "nrbc.n_remainlinkedbg"), (5, 5, "nrbc.n_remaingradientchanges"),
        (2, 5, "nrbc.n_remainmasegment"), (6, 5, "nrbc.n_remainspeedchange"),
        (7, 5, "nrbc.n_remaintrackcond"), (9, 6, "nrbc.n_remainasp"),
        (1, 5, "nrbc.n_remainmodeprofile"),
    ]
    if not old_layout:
        values += [
            (4, 5, "nrbc.n_remainlx"), (3, 5, "nrbc.n_remainplatform"),
            (2, 5, "nrbc.n_remainpbd"),
        ]
    values += [
        (1, 1, "nrbc.q_remain_axleload"), (0, 1, "nrbc.q_remain_loadinggauge"),
        (1, 1, "nrbc.q_remain_traction"), (0, 1, "nrbc.q_remain_leveltransition"),
    ]
    if old_layout:
        values += [(1, 1, "nrbc.q_remain_tractionpowerchange")]
    else:
        values += [
            (1, 1, "nrbc.q_remain_tractionsystemchange"),
            (1, 1, "nrbc.q_remain_current"),
        ]
    expect = {}
    for value, nbits, field in values:
        b.put(value, nbits)
        expect[field] = value
    assert len(b) == (67 if old_layout else 83), len(b)
    return b, expect


# Create all test samples. add() registers a message with its expected
# decoded fields and packet metadata; add_raw() registers raw input and its
# expected NRBC error/claim behavior.
def build_samples():
    samples = []

    def add(name, msg_id, body, transport="udp", header=None, expect=None,
            l_message_override=None, valid=True, packets=None, life_sign=False):
        data, h = build_message(msg_id, body, header, l_message_override, life_sign)
        fields = {
            "nrbc.message_id": msg_id,
            "nrbc.length": len(data),
            "nrbc.nid_c_rbc": h["nid_c_rbc"],
            "nrbc.nid_rbc": h["nid_rbc"],
            "nrbc.t_rbc": h["t_rbc"],
        }
        if not life_sign:
            fields.update({
                "nrbc.nid_engine": h["nid_engine"],
                "nrbc.nid_c_bg": h["nid_c_bg"],
                "nrbc.nid_bg": h["nid_bg"],
                "nrbc.m_ack": h["m_ack"],
            })
        if expect:
            fields.update(expect)
        samples.append(dict(name=name, data=data, transport=transport,
                            valid=valid, fields=fields,
                            packets=[p.meta for p in (packets or [])]))

    def add_raw(name, data, transport="udp", valid=False, dissect=True, error=True, fatal=True):
        samples.append(dict(name=name, data=data, transport=transport,
                            valid=valid, fields={}, packets=[], dissect=dissect,
                            error=error, fatal=fatal))

    # Header-only messages and the shortened Life Sign header.
    add("announcement", 203, empty_body())
    add("cancellation", 204, empty_body())
    add("taking_over_responsibility", 222, empty_body(), header={"m_ack": 0})
    add("life_sign", 223, empty_body(), transport="tcp", life_sign=True)
    add("life_sign_udp", 223, empty_body(), life_sign=True)

    b = BitWriter()
    b.put(654321, 32)
    # Acknowledgement (205).
    add("acknowledgement", 205, b, expect={"nrbc.t_rbcack": 654321})

    b = BitWriter()
    b.put(777, 32)
    b.put(2, 2)
    # RRI Confirmation (206).
    add("rri_confirmation", 206, b, transport="tcp",
        expect={"nrbc.t_rbccconf": 777, "nrbc.q_rriconfstatus": 2})

    b, expect = rri_request_body()
    # RRI Request (202) with all variables.
    add("rri_request", 202, b, expect=expect)

    p11 = packet11()
    b = BitWriter()
    b.put(0, 4)
    b.extend(p11)
    # Pre-Announcement (201) variants: modes, optional packets and packet 11 contents.
    add("preannouncement_fs_with_packet11", 201, b,
        expect={"nrbc.m_mode": 0}, packets=[p11])

    p11 = packet11()
    p2 = packet2_train2track()
    p5 = packet5_train2track()
    b = BitWriter()
    b.put(12, 4)
    b.extend(p11)
    b.extend(p2)
    b.extend(p5)
    add("preannouncement_ls_with_optional_packets", 201, b, transport="tcp",
        expect={"nrbc.m_mode": 12}, packets=[p11, p2, p5])

    b = BitWriter()
    b.put(11, 4)
    b.put(1, 1)
    b.put(0x123456, 24)
    add("preannouncement_nl_master", 201, b,
        expect={"nrbc.m_mode": 11, "nrbc.q_masterengine": 1,
                "nrbc.nid_engine_leading": 0x123456})

    p2 = packet2_train2track()
    b = BitWriter()
    b.put(11, 4)
    b.put(0, 1)
    b.extend(p2)
    add("preannouncement_nl_optional_packet2", 201, b,
        expect={"nrbc.m_mode": 11, "nrbc.q_masterengine": 0}, packets=[p2])

    p11 = packet11_multi()
    b = BitWriter()
    b.put(0, 4)
    b.extend(p11)
    add("preannouncement_fs_packet11_three_voltage_four_ntc", 201, b,
        expect={"nrbc.m_mode": 0}, packets=[p11])

    p11 = packet11_multi()
    b = BitWriter()
    b.put(1, 4)
    b.extend(p11)
    add("preannouncement_os_packet11_three_voltage_four_ntc", 201, b, transport="tcp",
        expect={"nrbc.m_mode": 1}, packets=[p11])

    p11 = packet11_multi()
    p2 = packet2_train2track()
    p5 = packet5_train2track()
    b = BitWriter()
    b.put(12, 4)
    b.extend(p11)
    b.extend(p2)
    b.extend(p5)
    add("preannouncement_ls_packet11_multi_with_optional", 201, b,
        expect={"nrbc.m_mode": 12}, packets=[p11, p2, p5])

    p11 = packet11_multi(voltages=(0, 2, 0))
    b = BitWriter()
    b.put(0, 4)
    b.extend(p11)
    add("preannouncement_fs_packet11_zero_voltage_conditional", 201, b,
        expect={"nrbc.m_mode": 0}, packets=[p11])

    p11 = packet11()
    b = BitWriter()
    b.extend(p11)
    # Train Data (207) and Train Running Number (208).
    add("train_data", 207, b, expect={}, packets=[p11])

    p5 = packet5_train2track()
    b = BitWriter()
    b.extend(p5)
    add("train_running_number", 208, b, transport="tcp", packets=[p5])

    pkts = [packet15(), packet21(), packet27(), packet65(), packet66(),
            packet88(7, 850), packet88(8, 900)]
    b = BitWriter()
    b.put(0, 2)
    b.put(1, 1)
    b.put(0, 1)
    for p in pkts:
        b.extend(p)
    b.put(255, 8)
    # Route Related Information (221): maximal and nested packet 27 samples.
    add("rri_full_with_end_flag_and_duplicate_lx", 221, b, expect={
        "nrbc.q_rrimachange": 0, "nrbc.q_tdchange": 1, "nrbc.q_matimer": 0},
        packets=pkts)

    pkts = [packet15(), packet21(), packet27(), packet40(), packet52(),
            packet69(), packet5_track2train()]
    b = BitWriter()
    b.put(2, 2)
    b.put(1, 1)
    for p in pkts:
        b.extend(p)
    add("rri_new_packets", 221, b, transport="tcp", expect={
        "nrbc.q_rrimachange": 2, "nrbc.q_matimer": 1}, packets=pkts)

    pkts = [packet15(), packet80()]
    b = BitWriter()
    for p in pkts:
        b.extend(p)
    add("request_rri_confirmation", 224, b, packets=pkts)

    pkts = [packet15_max(), packet21_max(), packet27_max(), packet3_min(),
            packet5_track2train(), packet39(), packet40(), packet41(), packet51(),
            packet52(), packet65(), packet66(), packet68(), packet69(),
            packet70(), packet71(), packet80(), packet88(), packet88_stop()]
    b = BitWriter()
    b.put(0, 2)
    b.put(1, 1)
    b.put(0, 1)
    for p in pkts:
        b.extend(p)
    b.put(255, 8)
    add("rri_maximum_ma_all_optional_packets", 221, b, expect={
        "nrbc.q_rrimachange": 0, "nrbc.q_tdchange": 1, "nrbc.q_matimer": 0},
        packets=pkts)

    pkts = [packet15_max(), packet21_max(), packet27_max(), packet3_min(),
            packet5_track2train(), packet39(), packet40(), packet41(), packet51(),
            packet52(), packet65(), packet66(), packet68(), packet69(),
            packet70(), packet71(), packet80(), packet88(), packet88_stop()]
    b = BitWriter()
    b.put(2, 2)
    b.put(1, 1)
    for p in pkts:
        b.extend(p)
    add("rri_maximum_ma_all_optional_extended", 221, b, transport="tcp", expect={
        "nrbc.q_rrimachange": 2, "nrbc.q_matimer": 1}, packets=pkts)

    pkts = [packet15_max(), packet21_max(), packet27_nested()]
    b = BitWriter()
    b.put(0, 2)
    b.put(1, 1)
    b.put(0, 1)
    for p in pkts:
        b.extend(p)
    add("rri_packet27_nested_category_differences", 221, b, expect={
        "nrbc.q_rrimachange": 0, "nrbc.q_tdchange": 1, "nrbc.q_matimer": 0},
        packets=pkts)

    pkts = [packet15(), packet21(), packet27(), packet_unknown()]
    b = BitWriter()
    b.put(2, 2)
    b.put(1, 1)
    for p in pkts:
        b.extend(p)
    add("rri_unknown_packet_raw", 221, b, valid=False, packets=pkts)

    pkts = [packet15_with_trailing_data(), packet21(), packet27()]
    b = BitWriter()
    b.put(2, 2)
    b.put(1, 1)
    for p in pkts:
        b.extend(p)
    add("rri_packet_content_mismatch_raw", 221, b, valid=False, packets=pkts)

    b = BitWriter()
    # Invalid samples that must produce NRBC error output.
    b.put(3, 4)
    add("preannouncement_invalid_mode", 201, b, valid=False)

    b = BitWriter()
    b.put(0, 4)
    add("preannouncement_missing_packet11", 201, b, valid=False)

    pkts = [packet15(), packet21()]
    b = BitWriter()
    b.put(0, 2)
    b.put(0, 1)
    b.put(1, 1)
    for p in pkts:
        b.extend(p)
    add("rri_missing_mandatory_packet27", 221, b, valid=False)

    pkts = [packet15(), packet21(), packet27()]
    pkts.insert(2, raw_copy(pkts[1]))
    b = BitWriter()
    b.put(0, 2)
    b.put(0, 1)
    b.put(1, 1)
    for p in pkts:
        b.extend(p)
    add("rri_duplicate_packet21_not_allowed", 221, b, valid=False, packets=pkts)

    p5 = packet5_train2track()
    b = BitWriter()
    b.extend(p5)
    add("train_data_wrong_packet", 207, b, valid=False)

    bad = bytearray(build_message(203, empty_body())[0])
    bad[0] = 200
    add_raw("unknown_message_id", bytes(bad))
    add_raw("not_nrbc", b"\x01\x02\x03", dissect=False, error=False, fatal=False)

    data, _ = build_message(203, empty_body(), l_message_override=17)
    add_raw("wrong_l_message", data)

    body, _ = rri_request_body()
    data, _ = build_message(202, body, l_message_override=20)
    add_raw("rri_request_truncated_body", data[:20])

    body, _ = rri_request_body(old_layout=True)
    data, _ = build_message(202, body)
    add_raw("rri_request_old_v230_layout", data)

    data, _ = build_message(223, empty_body(), life_sign=False)
    add_raw("life_sign_old_standard_header", data)

    return samples


# IPv4 header checksum.
def ip_checksum(header):
    if len(header) % 2:
        header += b"\x00"
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) + header[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


# Wrap a payload in Ethernet/IPv4/UDP or TCP frames for the pcap.
def build_frame(payload, transport, src_ip, dst_ip, src_port, dst_port,
                seq=1, ack=1, flags=0x18):
    if transport == "udp":
        protocol = 17
        transport_hdr = struct.pack(">HHHH", src_port, dst_port, 8 + len(payload), 0)
    else:
        protocol = 6
        transport_hdr = struct.pack(">HHIIBBHHH", src_port, dst_port, seq, ack,
                                    5 << 4, flags, 8192, 0, 0)
    total_len = 20 + len(transport_hdr) + len(payload)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, protocol, 0,
                     bytes(src_ip), bytes(dst_ip))
    checksum = ip_checksum(ip)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, protocol,
                     checksum, bytes(src_ip), bytes(dst_ip))
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    return eth + ip + transport_hdr + payload


# Write all samples to a pcap. TCP samples get a three-way handshake first
# so that tshark invokes the TCP heuristic. Returns expected results per frame.
def write_pcap(samples, path):
    out = bytearray()
    out += struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    expected = []
    src_a, dst_a = [10, 0, 0, 1], [10, 0, 0, 2]
    frame_no = 0
    tcp_started = False
    tcp_seq = 1001

    def emit(frame):
        nonlocal frame_no
        frame_no += 1
        out.extend(struct.pack("<IIII", frame_no, 0, len(frame), len(frame)))
        out.extend(frame)
        return frame_no

    for sample in samples:
        if sample["transport"] == "udp":
            frame = build_frame(sample["data"], "udp", src_a, dst_a, 45671, 45672)
            no = emit(frame)
        else:
            if not tcp_started:
                emit(build_frame(b"", "tcp", src_a, dst_a, 45671, 45672,
                                 seq=1000, ack=1, flags=0x02))
                emit(build_frame(b"", "tcp", dst_a, src_a, 45672, 45671,
                                 seq=5000, ack=1001, flags=0x12))
                emit(build_frame(b"", "tcp", src_a, dst_a, 45671, 45672,
                                 seq=1001, ack=5001, flags=0x10))
                tcp_started = True
            frame = build_frame(sample["data"], "tcp", src_a, dst_a, 45671, 45672,
                                seq=tcp_seq, ack=5001, flags=0x18)
            tcp_seq += len(sample["data"])
            no = emit(frame)
        expected.append({
            "frame": no,
            "name": sample["name"],
            "valid": sample["valid"],
            "fields": sample["fields"],
            "packets": sample.get("packets", []),
            "dissect": sample.get("dissect", True),
            "error": sample.get("error", not sample["valid"]),
            "warning": sample.get("warning", False),
            "fatal": sample.get("fatal", not sample["valid"] and not sample.get("packets")),
        })
    Path(path).write_bytes(out)
    return expected


# Generate samples.pcap and expected.json.
def main():
    samples = build_samples()
    expected = write_pcap(samples, HERE / "samples.pcap")
    (HERE / "expected.json").write_text(json.dumps(expected, indent=2))
    print(f"wrote {len(samples)} frames to {HERE / 'samples.pcap'}")
    for e in expected:
        print(f"  frame {e['frame']:2d} {e['name']:45s} valid={e['valid']}")


if __name__ == "__main__":
    main()
