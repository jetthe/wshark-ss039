#!/usr/bin/env python3
"""Run tshark with subset039_nrbc.lua on samples.pcap and compare with expected.json.

Checks, for every frame:
- NRBC message fields, conformance errors, and raw message fallback
- packet headers, expected raw packet fallback, and packet expert notices
- every decoded packet content field, in order, via PDML output
"""
import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
LUA = HERE.parent / "subset039_nrbc.lua"
PACKET_FIELDS = ["nrbc.packet.id", "nrbc.packet.length", "nrbc.packet.direction",
                 "nrbc.packet.scale", "nrbc.packet.content"]
ERROR_FIELDS = ["nrbc.message.raw"]


def run_tshark(args):
    result = subprocess.run(["tshark"] + args, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr)
        sys.exit(1)
    return result.stdout


def load_pdml_packets():
    """Return packet fields and NRBC-owned expert messages from PDML."""
    output = run_tshark(["-r", str(HERE / "samples.pcap"), "-X", f"lua_script:{LUA}",
                         "-T", "pdml"])
    root = ET.fromstring(output)
    frames = {}
    message_experts = {}
    for packet in root.findall("packet"):
        frame_no = None
        for f in packet.findall(".//proto[@name='frame']/field[@name='frame.number']"):
            frame_no = int(f.get("show"))
            break
        if frame_no is None:
            continue
        for proto in packet.findall(".//proto[@name='nrbc']"):
            for f in proto.findall("./field"):
                if f.get("name") != "_ws.expert":
                    continue
                for child in f.findall("./field"):
                    if child.get("name") == "_ws.expert.message":
                        message_experts.setdefault(frame_no, []).append(child.get("show"))
        packets = []
        for proto in packet.findall(".//proto[@name='nrbc_packet']"):
            pid = None
            content = []
            experts = []
            for f in proto.findall(".//field"):
                name = f.get("name")
                if name == "nrbc.packet.id":
                    pid = int(f.get("show"))
                elif name and name.startswith("nrbc.pkt."):
                    content.append((name, f.get("show")))
            for f in proto.findall("./field"):
                if f.get("name") == "_ws.expert":
                    for child in f.findall("./field"):
                        if child.get("name") == "_ws.expert.message":
                            experts.append(child.get("show"))
            packets.append({"id": pid, "fields": content, "experts": experts})
        frames[frame_no] = packets
    return frames, message_experts


def main():
    expected = json.loads((HERE / "expected.json").read_text())
    fields = sorted({k for e in expected for k in e["fields"]} | set(ERROR_FIELDS))
    cmd = ["-r", str(HERE / "samples.pcap"), "-X", f"lua_script:{LUA}",
           "-T", "fields", "-E", "separator=|", "-E", "occurrence=a",
           "-E", "aggregator=,", "-e", "frame.number"]
    for field in fields + PACKET_FIELDS:
        cmd += ["-e", field]
    result = run_tshark(cmd)
    rows = {}
    for line in result.splitlines():
        parts = line.split("|")
        rows[int(parts[0])] = dict(zip(fields + PACKET_FIELDS, parts[1:]))

    pdml_packets, message_experts = load_pdml_packets()

    failures = []
    checks = 0

    def check(frame, name, what, want, got):
        nonlocal checks
        checks += 1
        if want != got:
            failures.append(f"frame {frame} ({name}): {what}: expected {want!r}, got {got!r}")

    for e in expected:
        frame, name = e["frame"], e["name"]
        row = rows.get(frame, {})
        if not e.get("dissect", True):
            check(frame, name, "not claimed as NRBC", "", row.get("nrbc.message_id", ""))
            check(frame, name, "no raw NRBC message", "", row.get("nrbc.message.raw", ""))
            check(frame, name, "no NRBC message expert", [], message_experts.get(frame, []))
            continue
        if e.get("fatal", not e["valid"]):
            check(frame, name, "raw message data present", True,
                  row.get("nrbc.message.raw", "") != "")
            check(frame, name, "message error expert present", True,
                  bool(message_experts.get(frame, [])))
            if "nrbc.message_id" in e["fields"]:
                check(frame, name, "error message id", str(e["fields"]["nrbc.message_id"]),
                      row.get("nrbc.message_id", ""))
            continue
        for field, want in e["fields"].items():
            got = row.get(field, "")
            if got in ("True", "False"):
                want_s = "True" if want in (1, True) else "False"
            else:
                want_s = str(want)
            check(frame, name, field, want_s, got)
        packets = e.get("packets", [])

        def occurrences(field):
            return [x for x in row.get(field, "").split(",") if x != ""]

        check(frame, name, "packet count", len(packets),
              len(occurrences("nrbc.packet.id")))
        check(frame, name, "packet ids", [str(p["id"]) for p in packets],
              occurrences("nrbc.packet.id"))
        check(frame, name, "packet lengths (bits)", [str(p["l_packet"]) for p in packets],
              occurrences("nrbc.packet.length"))
        check(frame, name, "packet Q_DIR", [str(p["direction"]) for p in packets
                                            if p["direction"] is not None],
              occurrences("nrbc.packet.direction"))
        check(frame, name, "packet Q_SCALE", [str(p["scale"]) for p in packets
                                              if p["scale"] is not None],
              occurrences("nrbc.packet.scale"))
        check(frame, name, "raw packet content fallback",
              [p["content_hex"] for p in packets if p.get("raw")],
              occurrences("nrbc.packet.content"))

        # Verify every decoded packet content field via PDML.
        actual_packets = pdml_packets.get(frame, [])
        check(frame, name, "decoded packet count (PDML)", len(packets), len(actual_packets))
        for idx, p in enumerate(packets):
            if idx >= len(actual_packets):
                check(frame, name, f"packet {idx} decoded", True, False)
                continue
            actual = actual_packets[idx]
            check(frame, name, f"packet {idx} id (PDML)", p["id"], actual["id"])
            check(frame, name, f"packet {idx} expert notice (PDML)",
                  bool(p.get("raw")), bool(actual.get("experts")))
            want_fields = [("nrbc.pkt." + f["name"].lower(), str(f["value"]))
                           for f in p.get("fields", [])]
            got_fields = actual["fields"]
            checks += 1
            if want_fields != got_fields:
                msg = (f"frame {frame} ({name}): packet {p['id']} decoded fields differ "
                       f"(expected {len(want_fields)}, got {len(got_fields)})")
                for i, (want, got) in enumerate(zip(want_fields, got_fields)):
                    if want != got:
                        msg += f"; first diff at field {i}: expected {want}, got {got}"
                        break
                failures.append(msg)

        if e.get("error"):
            check(frame, name, "message error expert present", True,
                  bool(message_experts.get(frame, [])))
        else:
            check(frame, name, "no message error expert", [], message_experts.get(frame, []))
        check(frame, name, "no whole-message raw fallback", "", row.get("nrbc.message.raw", ""))
        if e.get("warning"):
            check(frame, name, "packet warning expert present", True,
                  any(p.get("experts") for p in actual_packets))

    if failures:
        print(f"FAILED: {len(failures)} of {checks} checks failed")
        for failure in failures:
            print("  " + failure)
        sys.exit(1)
    print(f"PASS: all {checks} checks passed across {len(expected)} frames")


if __name__ == "__main__":
    main()
