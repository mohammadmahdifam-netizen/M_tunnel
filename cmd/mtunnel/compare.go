package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
)

type sample struct {
	Name string     `json:"name"`
	RX   *uint64    `json:"ir_rx_bytes"`
	TX   *uint64    `json:"ir_tx_bytes"`
	RTT  []*float64 `json:"rtt_ms"`
}

type report struct {
	Name     string   `json:"name"`
	Bytes    uint64   `json:"ir_total_bytes"`
	Loss     float64  `json:"loss_percent"`
	P95      *float64 `json:"p95_ms"`
	Eligible bool     `json:"eligible"`
}

func compare(in io.Reader, out io.Writer) error {
	var input struct {
		Budget *uint64  `json:"max_ir_bytes"`
		Loss   *float64 `json:"max_loss_percent"`
		Routes []sample `json:"routes"`
	}
	d := json.NewDecoder(in)
	d.DisallowUnknownFields()
	if err := d.Decode(&input); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF || input.Budget == nil || input.Loss == nil ||
		*input.Loss < 0 || *input.Loss > 100 || len(input.Routes) == 0 {
		return errors.New("expected one document with a byte budget, loss threshold (0..100) and routes")
	}
	seen := map[string]bool{}
	var results []report
	for _, r := range input.Routes {
		if seen[r.Name] || r.Name == "" || r.RX == nil || r.TX == nil ||
			*r.RX > math.MaxUint64-*r.TX || len(r.RTT) < 20 {
			return fmt.Errorf("invalid route %q: require unique name, valid counters and at least 20 attempts", r.Name)
		}
		seen[r.Name] = true
		var ok []float64
		for _, t := range r.RTT {
			if t != nil {
				if *t < 0 {
					return fmt.Errorf("negative RTT for %q", r.Name)
				}
				ok = append(ok, *t)
			}
		}
		x := report{Name: r.Name, Bytes: *r.RX + *r.TX}
		x.Loss = 100 * float64(len(r.RTT)-len(ok)) / float64(len(r.RTT))
		if len(ok) > 0 {
			sort.Float64s(ok)
			x.P95 = &ok[len(ok)-1-len(ok)/20]
			x.Eligible = x.Bytes <= *input.Budget && x.Loss <= *input.Loss
		}
		results = append(results, x)
	}
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.Eligible != b.Eligible {
			return a.Eligible
		}
		if !a.Eligible {
			return false
		}
		if *a.P95 != *b.P95 {
			return *a.P95 < *b.P95
		}
		if a.Loss != b.Loss {
			return a.Loss < b.Loss
		}
		return a.Bytes < b.Bytes
	})
	var best *string
	if results[0].Eligible {
		best = &results[0].Name
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"recommended": best, "routes": results})
}
