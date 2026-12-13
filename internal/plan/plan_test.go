package plan

import (
	"strings"
	"testing"
)

func TestPlan(t *testing.T) {
	const input = `{"engine":"backhaul","listener":"ir","initiator":"se","data_path":"full","upload_mib":100,"download_mib":900}`
	c, err := Read(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	got := c.Compare()
	for i, want := range []uint64{1000, 100, 0} {
		if got[i].RX != want || got[i].TX != want {
			t.Fatal(got)
		}
	}
	for _, bad := range []string{
		input + "{}",
		input + "x",
		"{}",
		strings.Replace(input, "100", "null", 1),
		strings.Replace(input, "100", "-1", 1),
		strings.Replace(input, "100", "18446744073709551615", 1),
		strings.Replace(input, "full", "unknown", 1),
		strings.Replace(input, "upload_mib", "typo", 1),
		strings.Replace(input, "se\"", "ir\"", 1),
	} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Fatal(bad)
		}
	}
}
