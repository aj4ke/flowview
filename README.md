# flowView
XDP flow classifier for an OpenWrt router's WAN port. An eBPF program in C counts every inbound IPv4 and IPv6 flow in a per-CPU kernel map.

A Go agent manages the program and reads the map every second for per-flow rates. It also feeds the live packet view on [centresystems.info](https://centresystems.info).

## Technologies
- C, eBPF, XDP in native mode (Intel igc)
- Go with cilium/ebpf and bpf2go
- clang/LLVM and libbpf headers in Docker
- OpenWrt 25.12 on Linux 6.12, custom kernel build with AF_XDP