package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"strings"
	"testing"
)

func TestSamples(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want string
	}{
		{1, `"projected_gb_per_100_gb":100`},
		{262144, `"at_most_30_gb_per_100_gb":true`},
		{262145, `"unchanged_blocks":1`},
	} {
		var out bytes.Buffer
		if err := estimate(bytes.NewReader(make([]byte, tc.n)), &out); err != nil || !strings.Contains(out.String(), tc.want) {
			t.Fatal(err, out.String())
		}
	}
	if estimate(strings.NewReader(""), io.Discard) == nil {
		t.Fatal("empty sample accepted")
	}
}

func TestForecast(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"forecast", "1000000000", "2000000000", "24", "2"}, &out); err != nil {
		t.Fatal(err)
	}
	var got map[string]float64
	if json.Unmarshal(out.Bytes(), &got) != nil || math.Abs(got["cost_30d_rx_plus_tx"]-180) > 1e-8 || math.Abs(got["cost_30d_tx_only"]-120) > 1e-8 {
		t.Fatal(out.String())
	}
	for _, bad := range []string{"0", "-1", "Inf", "NaN", "x"} {
		if forecast([]string{"1", "2", bad, "1"}, io.Discard) == nil {
			t.Fatal(bad)
		}
	}
}
