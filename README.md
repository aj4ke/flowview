# flowView
XDP flow classifier for an OpenWrt router's WAN port. An eBPF program in C counts every inbound IPv4 and IPv6 flow in a per-CPU kernel map.

## Technologies
- C, eBPF, XDP in native mode (Intel igc)
- Go with cilium/ebpf and bpf2go
- clang/LLVM and libbpf headers in Docker
- OpenWrt 25.12 on Linux 6.12, custom kernel build with AF_XDP