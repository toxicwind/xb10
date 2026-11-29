# Kernel-level state (host side, 2026-11-29)

## Link / driver

```
driver: r8169   firmware-version: rtl8125b-2_0.0.2 07/13/20
qdisc fq_codel 0: root refcnt 2 limit 10240p flows 1024 quantum 1514
```

NIC counters: `tx_errors 0`, `rx_errors 0`, `align_errors 0`, `tx_underrun 0`,
`rx_missed 9839` — the ring overflowed ~9.8k times, no framing errors.

`dmesg` shows only promiscuous-mode transitions on enp12s0 (tcpdump runs), no link flaps.

## BPF surface

`bpftool prog list`: an LSM program (`restrict_filesystems`) and a `handle_exec`
tracepoint. `bpftool net show`: **no XDP, no tc, no flow_dissector**. Nothing in the
datapath is programmable on this host.

## Syscall-level proof of the SNMP path

`bpftrace -e 'kprobe:udp_sendmsg { @[comm, pid] = count(); }'` while running one
`snmpget` against 10.0.0.1:

```
snmpget,1918091 : 2
tailscaled,687882 : 798
usque,164278 : 2779
warp-minimal.ex,1072279 : 1
```

Two `udp_sendmsg` calls from snmpget — the request leaves the kernel exactly once per
retry, matching the two GetRequests in the earlier tcpdump. `UdpInErrors 0`,
`UdpSndErrs 0`.

## TCP health

```
TcpOutSegs        98,259,984
TcpRetransSegs        75,294   (0.077%)
TcpExtTCPLostRetransmit 20,515
TcpExtTCPRetransFail        11
```

## The MASQUE block has a local author

`warp-minimal.exe start` (pid 1072279) is running, alongside `usque` and a
`warptest` binary. That is the Cloudflare WARP client. The 000 responses from
162.159.198.1 / 162.159.199.1 while 1.1.1.1 returns 301 are therefore explained by a
local WARP policy, not by the XB10 and not by upstream routing.

## Reproduce

```
ethtool -i enp12s0; ethtool -S enp12s0 | grep -iE 'err|drop|miss'
sudo bpftool prog list; sudo bpftool net show
sudo bpftrace -e 'kprobe:udp_sendmsg { @[comm, pid] = count(); } interval:s:5 { print(@); }'
nstat -az | grep -E 'TcpRetrans|TcpExtTCPLost|UdpInErrors'
```