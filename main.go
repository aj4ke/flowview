//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func main() {
	iface := flag.String("iface", "eth0", "interface to attach the XDP program to")
	dryRun := flag.Bool("dry-run", false, "load the program through the verifier, attach nothing, exit")
	topView := flag.Bool("top", false, "show the running agent's flow table")
	pushURL := flag.String("push", "", "POST stats to this URL every second")
	flag.Parse()

	if *topView {
		top(snapshotPath)
		return
	}
	if err := run(*iface, *dryRun, *pushURL); err != nil {
		log.Fatal(err)
	}
}

func run(iface string, dryRun bool, pushURL string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("interface %s: %w", iface, err)
	}

	var objs bpfObjects
	if err := loadBpfObjects(&objs, nil); err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			return fmt.Errorf("verifier: %+v", verr)
		}
		return fmt.Errorf("load: %w", err)
	}
	defer objs.Close()

	if dryRun {
		log.Print("dry run: loaded and verified, nothing attached")
		return nil
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.FlowXdp,
		Interface: ifc.Index,
		Flags:     link.XDPDriverMode,
	})
	if err != nil {
		return fmt.Errorf("attach XDP to %s: %w", iface, err)
	}
	defer l.Close()
	log.Printf("attached to %s in driver mode", iface)

	var bodies chan pushBody
	if pushURL != "" {
		bodies = make(chan pushBody, 1)
		go pusher(ctx, pushURL, bodies)
		log.Printf("pushing stats to %s", pushURL)
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	prev, last := map[flowKey]flowTotals{}, time.Now()
	for {
		select {
		case <-ctx.Done():
			log.Print("stopping, detaching")
			return nil
		case now := <-tick.C:
			cur, err := readFlows(objs.Flows, time.Minute)
			if err != nil {
				log.Print(err)
				continue
			}
			snap := newSnapshot(now, cur, prev, now.Sub(last))
			prev, last = cur, now
			if err := writeSnapshot(snapshotPath, snap); err != nil {
				log.Print(err)
			}
			if bodies != nil {
				select {
				case bodies <- newPushBody(snap):
				default: // pusher still busy, drop this one
				}
			}
		}
	}
}

// Sums each flow's per-CPU values and deletes idle flows
func readFlows(m *ebpf.Map, idle time.Duration) (map[flowKey]flowTotals, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return nil, err
	}
	now := uint64(ts.Nano())

	flows := make(map[flowKey]flowTotals)
	var stale []bpfFlowKey
	var key bpfFlowKey
	var vals []bpfFlowVal
	iter := m.Iterate()
	for iter.Next(&key, &vals) {
		var t flowTotals
		var lastNs uint64
		for _, v := range vals {
			t.Pkts += v.Pkts
			t.Bytes += v.Bytes
			lastNs = max(lastNs, v.LastNs)
		}
		if lastNs+uint64(idle) < now {
			stale = append(stale, key)
			continue
		}
		flows[newFlowKey(key)] = t
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("read flows: %w", err)
	}
	for _, k := range stale {
		m.Delete(k)
	}
	return flows, nil
}

func newFlowKey(k bpfFlowKey) flowKey {
	src, dst := netip.AddrFrom16(k.Src), netip.AddrFrom16(k.Dst)
	if k.Family == 4 {
		src = netip.AddrFrom4([4]byte(k.Src[:4]))
		dst = netip.AddrFrom4([4]byte(k.Dst[:4]))
	}
	return flowKey{Proto: k.Proto, Src: netip.AddrPortFrom(src, k.Sport), Dst: netip.AddrPortFrom(dst, k.Dport)}
}
