package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

const snapshotPath = "/tmp/flowview.json"

type flowKey struct {
	Proto uint8          `json:"proto"`
	Src   netip.AddrPort `json:"src"`
	Dst   netip.AddrPort `json:"dst"`
}

type flowTotals struct {
	Pkts  uint64
	Bytes uint64
}

type flowStat struct {
	flowKey
	Pkts  uint64  `json:"pkts"`
	Bytes uint64  `json:"bytes"`
	PPS   float64 `json:"pps"`
	BPS   float64 `json:"bps"`
}

type snapshot struct {
	Time  time.Time  `json:"time"`
	Flows int        `json:"flows"`
	PPS   float64    `json:"pps"`
	BPS   float64    `json:"bps"`
	Top   []flowStat `json:"top"`
}

func newSnapshot(now time.Time, cur, prev map[flowKey]flowTotals, dt time.Duration) snapshot {
	s := snapshot{Time: now, Flows: len(cur)}
	all := make([]flowStat, 0, len(cur))
	for k, t := range cur {
		p := prev[k]
		if t.Pkts < p.Pkts || t.Bytes < p.Bytes {
			p = flowTotals{}
		}
		f := flowStat{
			flowKey: k,
			Pkts:    t.Pkts,
			Bytes:   t.Bytes,
			PPS:     float64(t.Pkts-p.Pkts) / dt.Seconds(),
			BPS:     float64(t.Bytes-p.Bytes) * 8 / dt.Seconds(),
		}
		s.PPS += f.PPS
		s.BPS += f.BPS
		all = append(all, f)
	}
	slices.SortFunc(all, func(a, b flowStat) int {
		return cmp.Or(cmp.Compare(b.BPS, a.BPS), cmp.Compare(b.Bytes, a.Bytes))
	})
	s.Top = all[:min(len(all), 50)]
	return s
}

func writeSnapshot(path string, s snapshot) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func top(path string) {
	for {
		fmt.Print("\033[H\033[2J" + render(path))
		time.Sleep(time.Second)
	}
}

func render(path string) string {
	var s snapshot
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err != nil || time.Since(s.Time) > 3*time.Second {
		return "flowview agent isn't running\n"
	}

	var out strings.Builder
	fmt.Fprintf(&out, "%s  %d flows  %sbit/s  %spkt/s\n\n", s.Time.Format(time.TimeOnly), s.Flows, si(s.BPS), si(s.PPS))
	w := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PROTO\tREMOTE\tLOCAL\tBIT/S\tPKT/S\tBYTES")
	for _, f := range s.Top[:min(len(s.Top), 20)] {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", protoName(f.Proto), f.Src, f.Dst, si(f.BPS), si(f.PPS), si(float64(f.Bytes)))
	}
	w.Flush()
	return out.String()
}

func si(v float64) string {
	for _, unit := range []string{"", "k", "M", "G"} {
		if v < 1000 {
			return fmt.Sprintf("%.1f%s", v, unit)
		}
		v /= 1000
	}
	return fmt.Sprintf("%.1fT", v)
}

func protoName(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 47:
		return "gre"
	case 50:
		return "esp"
	case 58:
		return "icmp6"
	}
	return strconv.Itoa(int(p))
}
