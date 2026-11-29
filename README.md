# xb10 — CGM601TCOM (Vantiva, RDK-B) forensic recon

Honne over tatemae: every line below cites a command that ran or a file in `evidence/`.
Anything unverified is labelled DARK. Nothing here is inferred from a plausible-sounding
constant.

## Device

| Fact | Value | Source |
|---|---|---|
| LAN IP | 10.0.0.1 | `ip route` |
| MAC (LAN side) | 50:bb:9f:5a:8b:0f | `ip neigh` |
| MAC (telemetry) | 50BB9F5A8B0C | MQTT `local/device_optimizer_stats` f1 |
| Vendor | Vantiva USA | nmap MAC decode |
| eMTA/DOCSIS sw | `Prod_25.1_PD & SMC-BL: 7.0.0` | `software.jst:498` |
| Web UI | RDK-B `jst` front end, SPA shell on every unknown path | body hash `24e5440511fcf1d3` |
| TLS | CN=myrouter.io, Sectigo OV, exp 2027-02-27, no ALPN/h2 | `openssl s_client` |

## DOCSIS state (live, authenticated)

`network_setup.jst` is the only page that renders the DOCSIS tables. 10 downstream,
8 upstream, all Locked.

Downstream: ch 17–24 at 957–999 MHz, 256-QAM, SNR 46.1–46.7 dB, 2.8–3.2 dBmV;
ch 193 OFDM 774 MHz, SNR 45.7 dB, −2.5 dBmV; ch 194 OFDM 1086 MHz, SNR 48.3 dB, +4.1 dBmV.

Upstream: ch 1–4 ATDMA 16/22/29/35 MHz, 5120 sym/s, 44.5 dBmV;
ch 41/50/51/52 OFDMA 36/105/200/297 MHz, 38.2–43.0 dBmV.

Codewords (downstream): uncorrectable 0 on every SC-QAM; ch 193 OFDM carries
11008–11025 uncorrectable out of ~747.9M (~1.5e-5) against ~642M correctable.
Three samples 90 s apart: 11008 → 11025 (+17) → 11025 (+0). Bursty, not monotonic:
the OFDM channel takes uncorrectable bursts and then goes quiet.

## Ports

| Port | Verdict |
|---|---|
| 53/udp | dnsmasq 2.83, AXFR refused |
| 80/tcp | SPA + `.jst` app, `Server: Xfinity Broadband Router Server` |
| 443/tcp | same app over TLS, no h2 |
| 1883/tcp | mosquitto 2.0.14, anonymous in **and** out, one device topic |
| 8181/tcp | duplicate TLS vhost of 443 (same cert, same body hash) |
| 21515/tcp | same app, **zero routes** — 404 on 27 paths × 3 Host headers; DARK |

## MQTT

`local/device_optimizer_stats`, 60 s period, 2113–2904 B protobuf, MAC-keyed.
Decoded shape: `f1` MAC, `f2` repeated radio blocks `{f3 epoch-ms, f4 repeated client
rows {f1 radio, f2 channel, f5, f7, f9, f11 signed −95…−97}}`. No DOCSIS topic exists
on this broker across 150 s of `#`.

## Auth contract (from upstream, not guessed)

`POST /check.jst` with `username`/`password`/`locale` → `DUKSID` cookie
(`rdkcentral/webui` `source/Styles/xb3/jst/check.jst`).
Lockout counters are server-side and persisted (`Device.UserInterface.PasswordLockout*`),
so this repo does **one** attempt per path and records it.
Session proof is the `home_loggedout.jst` marker, not HTTP status; `csrfp_token` comes
from `troubleshooting_logs.jst`.
`timef` is case-sensitive (`Today`/`Yesterday`/`Last week`/`Last month`/`Last 90 days`);
lowercase leaves `$mintime` undefined and the handler returns 500.

## Claims from the prior script, adjudicated

| Claim | Verdict |
|---|---|
| `bun -i` is invalid | FALSE — Bun 1.4.4 canary accepts `-i` and runs the file |
| SoC `BCM33941UD` | DARK — `hardware.jst` renders empty Model/Serial, no SoC string anywhere |
| DOCSIS 4.0 FDX+ESD | DARK — no page states it; OFDM/OFDMA prove 3.1 features only |
| MASQUE /24 blocked | OBSERVED — 162.159.198.1/.199.1 return 000 while 1.1.1.1 returns 301; attribution (gateway vs upstream) unproven |
| DSC-REQ / xpf #1885 | NOT APPLICABLE — DOCSIS-3.0 CMTS signalling, unrelated to this CPE |
| "hidden" `/network_setup.jst` | TRUE — 7 DOCSIS keyword hits, tables render server-side |

## DARK

- 21515 has no discoverable route.
- No DOCSIS event buffer: 228/228 event rows are OneWifi, zero T3/T4/ranging
  (`log_lines_seen: 0`, same condition lag-lens documents).
- SNMP has no daemon: two GetRequests on the wire, zero replies, `161/udp open|filtered`.
- SoC and DOCSIS generation unverified.

## Run

```
bun run scripts/harvester.ts            # SNMP sweep + authenticated log pull
bun run scripts/orthogonal_recon.ts     # DOCSIS tables + surface probe
```