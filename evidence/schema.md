# `local/device_optimizer_stats` — inferred schema

Three frames captured at 60 s intervals (3332 / 1970 / 2761 B), no vendor `.proto`.
Field numbers and wire types are stable across all three; semantics are inferred from
values and cross-checked against the LAN's known MACs.

```
.1        string   gateway MAC               "50BB9F5A8B0C"
.2        message  radio block
  .2.1    varint   radio index / band      0, 1, 4
  .2.2    varint   channel count / mode     0, 1
  .2.3    varint   epoch ms                 1795945904016
  .2.4    message  per-client row
    .2.4.1 varint  radio                     1, 11, 197, 36
    .2.4.2 varint  channel                  38..47
    .2.4.5 varint  13..22
    .2.4.6 varint  1..4
    .2.4.7 varint  10..19
    .2.4.9 varint  109609, 119609 (x1000-scaled)
    .2.4.11 varint signed -95..-97 (two's complement)
  .2.6    varint   0
.4 / .5   message  station block
  .4.1    varint   0 / 1
  .4.3    varint   epoch ms
  .4.4    message  client record
    .4.4.1 string  MAC                       "14:C0:3E:.."
    .4.4.2 string  hostname / SSID fallback  "DankWifi"
    .4.4.3 varint  1, 10, 11, 12
    .4.4.5 varint  1, 2, 5
    .4.4.6 varint  1, 11, 36, 40
  .5.3    message  client record (same shape as .4.4)
  .5.3.9  message  per-client counters
    .5.3.9.1..6 varint
    .5.3.9.9/10 fixed64  byte counters (0x5240 = 21056, 0x1a8e40 = 1744448)
    .5.3.9.11 varint
.7        message  radio block
  .7.1    varint   epoch ms
  .7.2.2.16 string  interface names  "wl0.1", "wl1.1", "wl2.1"
  .7.2.2.15.* varint mostly-zero counter array (31+ slots)
```

## Client inventory (frame 02:52:41)

| MAC | Hostname |
|---|---|
| 54:EF:FE:09:E7:74 | DankWifi |
| 40:2F:86:C9:A2:56 | DankWifi |
| 38:64:07:F0:48:56 | DankWifi |
| BA:C9:DD:DB:95:65 | DankWifi |
| AC:F2:3C:07:48:13 | DankWifi |
| EE:68:E8:2B:C2:36 | DankWifi |

`38:64:07:F0:48:56` and `AC:F2:3C:07:48:13` are exactly the two entries in the host's
`awrawr_nat` `trusted_lan_macs` set — the same stations, seen from the other side.

## Reproduce

```
python3 scripts/mqtt_clients.py evidence/mqtt_capture.json
python3 scripts/mqtt_decode.py evidence/mqtt_capture.json   # raw field walk
```