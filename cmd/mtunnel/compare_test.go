package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"compare", "../../configs/compare.json"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"recommended": "DE2-demo"`) {
		t.Fatal(out.String())
	}
	const start = `{"max_ir_bytes":0,"max_loss_percent":5,"routes":[{"name":"a","ir_rx_bytes":0,"ir_tx_bytes":0,"rtt_ms":[`
	for _, tc := range []struct {
		values string
		want   string
	}{
		{strings.Repeat("null,", 19) + "null", `"recommended": null`},
		{strings.Repeat("1,", 18) + "null,null", `"recommended": null`},
		{strings.Repeat("1,", 19) + "null", `"recommended": "a"`},
		{strings.Repeat("1,", 19) + "100", `"p95_ms": 1,`},
	} {
		out.Reset()
		err := compare(strings.NewReader(start+tc.values+"]}]}"), &out)
		if err != nil || !strings.Contains(out.String(), tc.want) {
			t.Fatal(err, out.String())
		}
	}
	for _, values := range []string{"1", strings.Repeat("1,", 19) + "-2"} {
		if compare(strings.NewReader(start+values+"]}]}"), &out) == nil {
			t.Fatal("invalid samples accepted")
		}
	}
}
