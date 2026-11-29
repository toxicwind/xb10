# Attack surface beyond auth (kernel / firmware target)

Auth is solved (DUKSID, admin). The interesting bugs are the ones that execute code in
native, privileged processes — those are the primitives that make Meltdown/eBPF reachable
*after* entry, not before.

## Reachable pre-auth

| CVE | Component | Class | Effect |
|---|---|---|---|
| CVE-2026-19508 | `javascript-templates/source/jst_post.c` | CWE-125/787 memory corruption in the Duktape process | malformed POST body corrupts parser memory during parse and cleanup; DoS, potential RCE |
| CVE-2026-19507 | `/usr/www2/check.jst` | CWE-400 resource exhaustion | unbounded password length, SHA-256 over the whole buffer, CPU exhaustion |
| CVE-2026-19506 | `/usr/www2/check.jst` | CWE-362 race on shared auth result | cross-session auth result bleed (not needed, we have auth) |

## Reachable with our auth — the actual target

**CVE-2026-19509**, `ajaxSet_wireless_network_configuration.jst`:

```
line 57:  if ($_POST['configInfo']) { $jsConfig = $_POST['configInfo']; }
line 99:  $i = $arConfig['ssid_number'];
line 100: $get_channel_automatic = getStr("Device.WiFi.Radio."+$i+".AutoChannelEnable");
```

`ssid_number` comes from attacker JSON and is concatenated into a TR-181 path with no
validation, then handed to the RDK-B routing service. CERT/CC: "causes memory corruption
in the native `rtrouted` process … may also be possible [to achieve] arbitrary code
execution."

Confirmed present on this unit: `wireless_network_configuration.jst` (131,342 B) references
`ajaxSet_wireless_network_configuration` 6× and builds `configInfo` with
`"ssid_number":"'+ssid_number+'"` from a DOM attribute.

## Why this is the sequencing answer

`rtrouted` is native and privileged. Corruption there is the entry point; Meltdown-class
and eBPF primitives are *post*-entry and local. On this silicon (BCM33941UD: ARM RG side,
MIPS CM side) x86 Meltdown does not apply; Spectre-class and eBPF do, but only after code
execution. So the order is 19508/19509 → local exec → eBPF/Meltdown, never the reverse.

## Not fired

Both 19508 and 19509 corrupt memory in live daemons. 19509 crashes `rtrouted` and triggers
an RBus restart, i.e. it takes the gateway's routing down. That is destructive and is not
run here without an explicit go.

## Firmware identity

```
eMTA & DOCSIS Software Version: Prod_25.1_PD & SMC-BL: 7.0.0
Software Image Name:            CGM601TCOM_8.6p8s4_PROD_sey
```

Kernel: Linux 5.x by TCP-stack fingerprint (TTL 64, `M5B4ST11NW7`, win FE88, TS), no NTP
(Date header sits at 1970 + ~6.2 h uptime). Exact kernel string is not exposed by any
HTTP path; `/proc` traversal returns the SPA shell.