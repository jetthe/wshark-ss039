#!/usr/bin/env python3
"""Run tshark with subset039_nrbc.lua on samples.pcap and compare with expected.json."""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LUA = HERE.parent / "subset039_nrbc.lua"
PACKET_FIELDS = ["nrbc.packet.id", "nrbc.packet.length", "nrbc.packet.direction",
                 "nrbc.packet.scale", "nrbc.packet.content"]


def main():
    expected = json.loads((HERE / "expected.json").read_text())
    fields = sorted({k for e in expected for k in e["fields"]})
    cmd = ["tshark", "-r", str(HERE / "samples.pcap"), "-X", f"lua_script:{LUA}",
           "-T", "fields", "-E", "separator=|", "-E", "occurrence=a",
           "-E", "aggregator=,", "-e", "frame.number"]
    for field in fields + PACKET_FIELDS:
        cmd += ["-e", field]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr)
        sys.exit(1)
    rows = {}
    for line in result.stdout.splitlines():
        parts = line.split("|")
        rows[int(parts[0])] = dict(zip(fields + PACKET_FIELDS, parts[1:]))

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
        if not e["valid"]:
            check(frame, name, "must not be dissected", "", row.get("nrbc.message_id", ""))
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
        check(frame, name, "packet content hex", [p["content_hex"] for p in packets],
              occurrences("nrbc.packet.content"))

    if failures:
        print(f"FAILED: {len(failures)} of {checks} checks failed")
        for failure in failures:
            print("  " + failure)
        sys.exit(1)
    print(f"PASS: all {checks} checks passed across {len(expected)} frames")


if __name__ == "__main__":
    main()
