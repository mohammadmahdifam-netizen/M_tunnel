package meter

import (
	"testing"
	"testing/fstest"
)

func TestCounters(t *testing.T) {
	root := fstest.MapFS{
		"eth0/statistics/rx_bytes": {Data: []byte("123\n")},
		"eth0/statistics/tx_bytes": {Data: []byte("456\n")},
	}
	c, err := Read(root, "eth0")
	if err != nil {
		t.Fatal(err)
	}
	diff, err := c.Since(Counters{23, 56})
	if err != nil || diff != (Counters{100, 400}) {
		t.Fatal(diff, err)
	}
	if _, err := c.Since(Counters{124, 56}); err == nil {
		t.Fatal("counter reset missed")
	}
	for _, name := range []string{"../eth0", "unknown", ".", ""} {
		if _, err := Read(root, name); err == nil {
			t.Fatal(name)
		}
	}
}
