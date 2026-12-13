package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/fstest"
)

type changeReader struct {
	file *fstest.MapFile
}

func (r *changeReader) Read(p []byte) (int, error) {
	if r.file == nil {
		return 0, io.EOF
	}
	r.file.Data = []byte("524288")
	r.file = nil
	return copy(p, "limit 1\nreset\nlimit -1\nq\n"), nil
}

func TestPanel(t *testing.T) {
	counter := &fstest.MapFile{Data: []byte("0")}
	root := fstest.MapFS{
		"eth0/statistics/rx_bytes": counter,
		"eth0/statistics/tx_bytes": counter,
	}
	var out bytes.Buffer
	if err := panel(&changeReader{counter}, &out, root); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.Count(s, " ALERT") != 1 || !strings.Contains(s, "Invalid command") ||
		!strings.Contains(s, "0.500 / 0.500 ALERT") {
		t.Fatal(s)
	}
}

func TestInvalidArgs(t *testing.T) {
	for _, a := range [][]string{nil, {"measure", "lo", "-1s"}, {"measure", "lo", "25h"}, {"plan", "missing.json"}} {
		if run(a, io.Discard) == nil {
			t.Fatal(a)
		}
	}
}
