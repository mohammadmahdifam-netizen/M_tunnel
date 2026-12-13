package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"strconv"
)

func savings(path string, out io.Writer) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("expected a regular sample file")
	}
	return estimate(file, out)
}

// Estimate independent blocks. Keep only the byte counts, never write sample data.
func estimate(in io.Reader, out io.Writer) error {
	block := make([]byte, 256*1024)
	var buf bytes.Buffer
	z, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return err
	}
	var raw, best, skipped uint64
	for {
		n, readErr := io.ReadFull(in, block)
		if readErr == io.EOF {
			break
		}
		if readErr != nil && readErr != io.ErrUnexpectedEOF {
			return readErr
		}
		buf.Reset()
		z.Reset(&buf)
		if _, err := z.Write(block[:n]); err != nil {
			return err
		}
		if err := z.Close(); err != nil {
			return err
		}
		raw += uint64(n)
		if buf.Len() < n {
			best += uint64(buf.Len())
		} else {
			best += uint64(n)
			skipped++
		}
		if readErr == io.ErrUnexpectedEOF {
			break
		}
	}
	if raw == 0 {
		return errors.New("empty sample")
	}
	ratio := float64(best) / float64(raw)
	return json.NewEncoder(out).Encode(map[string]any{
		"sample_bytes": raw, "estimated_payload_bytes": best, "unchanged_blocks": skipped,
		"saved_percent": 100 * (1 - ratio), "projected_gb_per_100_gb": 100 * ratio,
		"at_most_30_gb_per_100_gb": best <= (raw/10)*3+(raw%10)*3/10,
	})
}

// Forecast assumes identical hourly usage and linear pricing in decimal GB.
func forecast(a []string, out io.Writer) error {
	rx, e1 := strconv.ParseUint(a[0], 10, 64)
	tx, e2 := strconv.ParseUint(a[1], 10, 64)
	hours, e3 := strconv.ParseFloat(a[2], 64)
	price, e4 := strconv.ParseFloat(a[3], 64)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || hours <= 0 || price < 0 ||
		math.IsNaN(hours) || math.IsNaN(price) || math.IsInf(hours, 0) || math.IsInf(price, 0) {
		return errors.New("expected nonnegative byte counts, positive hours and nonnegative price per GB")
	}
	factor := 720 / hours / 1e9
	return json.NewEncoder(out).Encode(map[string]float64{
		"projected_rx_gb_30d": float64(rx) * factor,
		"projected_tx_gb_30d": float64(tx) * factor,
		"cost_30d_tx_only":    float64(tx) * factor * price,
		"cost_30d_rx_plus_tx": (float64(rx) + float64(tx)) * factor * price,
	})
}
