package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestReport(t *testing.T) {
	root := fstest.MapFS{
		"lo/statistics/rx_bytes": {Data: []byte("10")},
		"lo/statistics/tx_bytes": {Data: []byte("9")},
	}
	var out bytes.Buffer
	clock := time.Unix(0, 0)
	now := func() time.Time { return clock }
	wait := func(d time.Duration) {
		clock = clock.Add(d)
		root["lo/statistics/rx_bytes"].Data = []byte("35")
	}
	if err := writeSnapshot([]string{"ir", "lo", "2"}, &out, root, now, wait); err != nil {
		t.Fatal(err)
	}
	var s snapshot
	if err := json.Unmarshal(out.Bytes(), &s); err != nil || len(s.Samples) != 2 ||
		s.Samples[0].RX != 25 || s.Samples[1].RX != 0 || s.Samples[1].MS != 1000 {
		t.Fatal(err, out.String())
	}
	for _, a := range [][]string{{"<x>", "lo", "1"}, {"x", "lo", "0"}, {"x", "lo", "3601"}, {"x", "no", "1"}} {
		if writeSnapshot(a, &out, root, now, wait) == nil {
			t.Fatal(a)
		}
	}
	out.Reset()
	if run([]string{"dashboard"}, &out) != nil || !strings.Contains(out.String(), "<!doctype html>") {
		t.Fatal("missing embedded dashboard")
	}
}
