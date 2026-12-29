#!/usr/bin/env python3
"""Generate synthetic SUBSET-039 NRBC messages in a pcap plus expected decode values.

Independent implementation of the SUBSET-039 / SUBSET-026 bit layouts, used to
verify subset039_nrbc.lua with tshark -X lua_script.
"""
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent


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


HEADER = dict(nid_c_rbc=1, nid_rbc=0x123, nid_engine=0xABCDEF,
              nid_c_bg=2, nid_bg=0x45, t_rbc=123456, m_ack=1)


def build_message(msg_id, body, header=None, l_message_override=None):
    h = dict(HEADER)
    if header:
        h.update(header)
    total_bits = 123 + len(body)
    l_message = (total_bits + 7) // 8
    if l_message_override is not None:
        l_message = l_message_override
    w = BitWriter()
    w.put(msg_id, 8)
    w.put(l_message, 10)
    w.put(h["nid_c_rbc"], 10)
    w.put(h["nid_rbc"], 14)
    w.put(h["nid_engine"], 24)
    w.put(h["nid_c_bg"], 10)
    w.put(h["nid_bg"], 14)
    w.put(h["t_rbc"], 32)
    w.put(h["m_ack"], 1)
    assert len(w) == 123
    w.extend(body)
    data = w.tobytes()
    assert len(data) == (123 + len(body) + 7) // 8
    return data, h


PACKET_NAMES = {
    3: "National Values", 5: "Linking", 11: "Validated train data",
    15: "Level 2/3 Movement Authority", 21: "Gradient Profile",
    27: "International Static Speed Profile",
    39: "Track Condition Change of traction power", 41: "Level Transition Order",
    51: "Axle Load Speed Profile", 65: "Temporary Speed Restriction",
    66: "Temporary Speed Restriction Revocation", 68: "Track Condition",
    70: "Route Suitability Data", 71: "Adhesion factor", 80: "Mode profile",
}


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


def build_packet(pid, content, with_dir=True, with_scale=True, dir_val=1, scale_val=1):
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
        "name": PACKET_NAMES[pid],
        "l_packet": total,
        "direction": dir_val if with_dir else None,
        "scale": scale_val if with_scale else None,
        "content_bits": len(content),
        "content_hex": bits_to_hex(content.bits),
    }
    return w


def packet15():
    c = BitWriter()
    c.put(50, 7)
    c.put(100, 10)
    c.put(0, 5)
    return build_packet(15, c)


def packet21():
    c = BitWriter()
    c.put(200, 15)
    c.put(0xA5, 8)
    return build_packet(21, c)


def packet27():
    c = BitWriter()
    c.put(300, 15)
    c.put(70, 7)
    c.put(1, 1)
    return build_packet(27, c)


def packet65():
    c = BitWriter()
    c.put(5, 8)
    c.put(400, 15)
    c.put(100, 15)
    c.put(1, 1)
    return build_packet(65, c)


def packet66():
    c = BitWriter()
    c.put(5, 8)
    return build_packet(66, c, with_scale=False)


def packet80():
    c = BitWriter()
    c.put(500, 15)
    c.put(1, 2)
    c.put(60, 7)
    c.put(600, 15)
    return build_packet(80, c)


def packet11():
    c = BitWriter()
    c.put(0x11223344, 32)
    c.put(100, 15)
    c.put(400, 12)
    return build_packet(11, c, with_dir=False, with_scale=False)


def empty_body():
    return BitWriter()


def rri_request_body():
    b = BitWriter()
    values = [
        (1000, 15, "nrbc.d_remaindistance"), (3, 5, "nrbc.n_remaineoaintervals"),
        (2, 5, "nrbc.n_remaintsr"), (1, 1, "nrbc.q_addrestrictions"),
        (4, 5, "nrbc.n_remainlinkedbg"), (5, 5, "nrbc.n_remaingradientchanges"),
        (2, 5, "nrbc.n_remainmasegment"), (6, 5, "nrbc.n_remainspeedchange"),
        (7, 5, "nrbc.n_remaintrackcond"), (9, 6, "nrbc.n_remainasp"),
        (1, 5, "nrbc.n_remainmodeprofile"), (1, 1, "nrbc.q_remain_axleload"),
        (0, 1, "nrbc.q_remain_loadinggauge"), (1, 1, "nrbc.q_remain_traction"),
        (0, 1, "nrbc.q_remain_leveltransition"), (1, 1, "nrbc.q_remain_tractionpowerchange"),
    ]
    expect = {}
    for value, nbits, field in values:
        b.put(value, nbits)
        expect[field] = value
    assert len(b) == 67
    return b, expect


def build_samples():
    samples = []

    def add(name, msg_id, body, transport="udp", header=None, expect=None,
            l_message_override=None, valid=True, packets=None):
        data, h = build_message(msg_id, body, header, l_message_override)
        fields = {
            "nrbc.message_id": msg_id,
            "nrbc.length": len(data),
            "nrbc.nid_c_rbc": h["nid_c_rbc"],
            "nrbc.nid_rbc": h["nid_rbc"],
            "nrbc.nid_engine": h["nid_engine"],
            "nrbc.nid_c_bg": h["nid_c_bg"],
            "nrbc.nid_bg": h["nid_bg"],
            "nrbc.t_rbc": h["t_rbc"],
            "nrbc.m_ack": h["m_ack"],
        }
        if expect:
            fields.update(expect)
        samples.append(dict(name=name, data=data, transport=transport,
                            valid=valid, fields=fields,
                            packets=[p.meta for p in (packets or [])]))

    add("announcement", 203, empty_body())
    add("cancellation", 204, empty_body())
    add("taking_over_responsibility", 222, empty_body(), header={"m_ack": 0})
    add("life_sign", 223, empty_body(), transport="tcp", header={"m_ack": 0})

    b = BitWriter()
    b.put(654321, 32)
    add("acknowledgement", 205, b, expect={"nrbc.t_rbcack": 654321})

    b = BitWriter()
    b.put(777, 32)
    b.put(2, 2)
    add("rri_confirmation", 206, b, transport="tcp",
        expect={"nrbc.t_rbccconf": 777, "nrbc.q_rriconfstatus": 2})

    b, expect = rri_request_body()
    add("rri_request", 202, b, expect=expect)

    b = BitWriter()
    b.put(0, 4)
    p11 = packet11()
    b.extend(p11)
    add("preannouncement_fs_with_packet11", 201, b,
        expect={"nrbc.m_mode": 0}, packets=[p11])

    b = BitWriter()
    b.put(11, 4)
    b.put(1, 1)
    b.put(0x123456, 24)
    add("preannouncement_nl_master", 201, b, transport="tcp", expect={
        "nrbc.m_mode": 11, "nrbc.q_masterengine": 1,
        "nrbc.nid_engine_leading": 0x123456})

    b = BitWriter()
    b.put(11, 4)
    b.put(0, 1)
    add("preannouncement_nl_no_master", 201, b,
        expect={"nrbc.m_mode": 11, "nrbc.q_masterengine": 0})

    b = BitWriter()
    b.put(3, 4)
    add("preannouncement_invalid_mode", 201, b, valid=False)

    b = BitWriter()
    b.put(0, 4)
    add("preannouncement_missing_packet11", 201, b, valid=False)

    b = BitWriter()
    b.put(0, 2)
    b.put(1, 1)
    b.put(0, 1)
    pkts = [packet15(), packet21(), packet27(), packet65(), packet66()]
    for p in pkts:
        b.extend(p)
    b.put(255, 8)
    add("rri_full_with_end_flag", 221, b, expect={
        "nrbc.q_rrimachange": 0, "nrbc.q_tdchange": 1, "nrbc.q_matimer": 0},
        packets=pkts)

    b = BitWriter()
    b.put(2, 2)
    b.put(1, 1)
    pkts = [packet15(), packet21(), packet27()]
    for p in pkts:
        b.extend(p)
    add("rri_extended_no_end_flag", 221, b, transport="tcp", expect={
        "nrbc.q_rrimachange": 2, "nrbc.q_matimer": 1}, packets=pkts)

    b = BitWriter()
    b.put(0, 2)
    b.put(0, 1)
    b.put(1, 1)
    b.extend(packet15())
    b.extend(packet21())
    add("rri_missing_mandatory_packet27", 221, b, valid=False)

    b = BitWriter()
    pkts = [packet15(), packet80()]
    for p in pkts:
        b.extend(p)
    add("request_rri_confirmation", 224, b, expect={}, packets=pkts)

    bad = bytearray(build_message(203, empty_body())[0])
    bad[0] = 200
    samples.append(dict(name="unknown_message_id", data=bytes(bad), transport="udp",
                        valid=False, fields={}))

    data, _ = build_message(203, empty_body(), l_message_override=17)
    samples.append(dict(name="wrong_l_message", data=data, transport="udp",
                        valid=False, fields={}))

    body, _ = rri_request_body()
    data, _ = build_message(202, body, l_message_override=20)
    samples.append(dict(name="rri_request_truncated_body", data=data[:20], transport="udp",
                        valid=False, fields={}))

    return samples


def ip_checksum(header):
    if len(header) % 2:
        header += b"\x00"
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) + header[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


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
        })
    Path(path).write_bytes(out)
    return expected


def main():
    samples = build_samples()
    expected = write_pcap(samples, HERE / "samples.pcap")
    (HERE / "expected.json").write_text(json.dumps(expected, indent=2))
    print(f"wrote {len(samples)} frames to {HERE / 'samples.pcap'}")
    for e in expected:
        print(f"  frame {e['frame']:2d} {e['name']:38s} valid={e['valid']}")


if __name__ == "__main__":
    main()
