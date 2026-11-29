#!/usr/bin/env python3
"""Decode local/device_optimizer_stats into a client inventory.

Schema inferred from three frames (3332 / 1970 / 2761 bytes), no vendor .proto:
  .1        string   gateway MAC
  .2        message  per-radio block {1:?, 2:?, 3:epoch-ms, 4:client rows, 6:0}
  .4 / .5   message  station blocks {1:?, 2:epoch-ms, 3:client records, 4:flags}
  .5.3.x    message  client record {1:MAC, 2:hostname, 3:?, 4:?, 5:?, 8:varint, 9:stats}
  .5.3.9.x  message  stats {1..6 counters, 9/10 fixed64 byte counters, 11:flags}
  .7        message  radio block {1:epoch-ms, 2:{1:?, 2:{...16:['wl0.1','wl1.1','wl2.1']}}}
"""
import json
import sys


def varint(b, i):
    r = s = 0
    while True:
        x = b[i]
        i += 1
        r |= (x & 0x7F) << s
        s += 7
        if not x & 0x80:
            return r, i


def parse(b):
    out, i = [], 0
    while i < len(b):
        key, i = varint(b, i)
        f, w = key >> 3, key & 7
        if w == 0:
            v, i = varint(b, i)
            out.append((f, "V", v))
        elif w == 2:
            n, i = varint(b, i)
            out.append((f, "B", b[i:i + n]))
            i += n
        elif w == 5:
            out.append((f, "I32", b[i:i + 4]))
            i += 4
        elif w == 1:
            out.append((f, "I64", b[i:i + 8]))
            i += 8
        else:
            raise ValueError(f"wire type {w}")
    return out


def text(v):
    try:
        s = v.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return s if all(32 <= ord(c) < 127 for c in s) else ""


def children(b):
    try:
        sub = parse(b)
    except Exception:
        return None
    return sub if sub and all(t in ("V", "B", "I32", "I64") for _, t, _ in sub) else None


def clients(frame):
    top = parse(frame)
    mac = next((text(v) for f, t, v in top if f == 1 and t == "B"), "")
    rows = []
    for f, t, v in top:
        if f not in (4, 5) or t != "B":
            continue
        for f2, t2, v2 in children(v) or []:
            if f2 != 3 or t2 != "B":
                continue
            rec = children(v2) or []
            fields = {n: val for n, tt, val in rec}
            rows.append({
                "mac": text(fields.get(1, b"")),
                "host": text(fields.get(2, b"")),
                "stats": fields.get(9),
            })
    return mac, rows


def main(path):
    data = json.load(open(path))
    for entry in data:
        if entry["topic"] != "local/device_optimizer_stats":
            continue
        frame = bytes.fromhex(entry["payload_hex"])
        mac, rows = clients(frame)
        print(f"== {entry['t']} {len(frame)}B gw={mac} clients={len(rows)}")
        for r in rows:
            print(f"   {r['mac']:<18} {r['host'][:24]:<24} stats={'yes' if r['stats'] else 'no'}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "evidence/mqtt_capture.json")