# `warp-minimal.exe` — the local MASQUE owner (Go symbol recovery)

The 000 from `162.159.198.1` is not the XB10 and not upstream. It is this binary's own
pool address, recovered from its read-only data and symbol table.

## Identity

```
PE32+ executable for MS Windows 10.00 (console), x86-64, 16 sections
go1.27.3
path github.com/Deury08/warp-minimal/cmd/warp-minimal
mod  github.com/Deury08/warp-minimal (devel)
dep  github.com/Diniboy1123/connect-ip-go v0.0.0-20260613064811-66cba32d7d33
```

Source path baked into the binary: `C:/Users/snackyslaptop/bin/warp-minimal-src/internal/warp/masque.go`.

## Recovered symbols (not stripped)

```
internal/warp.(*masquePoolEgress).Acquire
internal/warp.(*masquePoolEgress).AcquirePrefer
internal/warp.(*masquePoolEgress).Fail
internal/warp.(*masquePoolEgress).Release
internal/warp.NewMasqueTunnel
internal/warp.buildMasqueStack
```

Types present: `*stack.MasqueradeTarget`, `*warp.masquePoolEgress`.

## Pool addresses in rodata

```
162.159.198.1
162.159.193.10
```

`162.159.198.1` is the exact address that returned HTTP 000 while `1.1.1.1` returned 301.
The binary carries it as MASQUE pool infrastructure, so the block is self-inflicted local
policy, now proven from the artifact rather than inferred from a failed curl.

## Reproduce

```
go version -m /home/toxic/go/bin/warp-minimal.exe
go tool nm /home/toxic/go/bin/warp-minimal.exe | grep -i masque
strings -n 4 /home/toxic/go/bin/warp-minimal.exe | grep -oE '162\.159\.[0-9]+\.[0-9]+' | sort -u
```