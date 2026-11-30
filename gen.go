package main

//go:generate go tool bpf2go -tags linux -target bpfel -type flow_key -type flow_val bpf flow.c
