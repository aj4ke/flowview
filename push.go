package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/netip"
	"time"
)

type pushBody struct {
	PPS   int64      `json:"pps"`
	BPS   float64    `json:"bps"`
	Flows []pushFlow `json:"flows"`
}

type pushFlow struct {
	Proto string       `json:"proto"`
	Src   netip.Prefix `json:"src"`
	Sport uint16       `json:"sport"`
	Dst   netip.Prefix `json:"dst"`
	Dport uint16       `json:"dport"`
	BPS   float64      `json:"bps"`
}

func newPushBody(s snapshot) pushBody {
	b := pushBody{
		PPS:   int64(math.Round(s.PPS)),
		BPS:   s.BPS,
		Flows: make([]pushFlow, 0, 10),
	}
	for _, f := range s.Top[:min(len(s.Top), 10)] {
		if f.BPS == 0 {
			break
		}
		b.Flows = append(b.Flows, pushFlow{
			Proto: protoName(f.Proto),
			Src:   mask(f.Src.Addr()),
			Sport: f.Src.Port(),
			Dst:   mask(f.Dst.Addr()),
			Dport: f.Dst.Port(),
			BPS:   f.BPS,
		})
	}
	return b
}

func mask(a netip.Addr) netip.Prefix {
	bits := 24
	if a.Is6() {
		bits = 32
	}
	p, _ := a.Prefix(bits)
	return p
}

func pusher(ctx context.Context, url string, bodies <-chan pushBody) {
	client := &http.Client{Timeout: time.Second}
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-bodies:
			err := post(client, url, b)
			switch {
			case err != nil && !failing:
				log.Printf("push: %v", err)
			case err == nil && failing:
				log.Print("push: ok again")
			}
			failing = err != nil
		}
	}
}

func post(client *http.Client, url string, b pushBody) error {
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("POST %s: %s", url, resp.Status)
	}
	return nil
}
