package archive

import (
	"bytes"
	"io"
	"math/rand"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	random := make([]byte, block)
	rand.New(rand.NewSource(42)).Read(random)
	mixed := bytes.Join([][]byte{random, make([]byte, block), random, []byte("tail")}, nil)
	for _, dense := range []bool{false, true} {
		for _, data := range [][]byte{nil, {42}, random, mixed, bytes.Repeat([]byte("abc"), 15000)} {
			var a, out bytes.Buffer
			stats, err := Pack(bytes.NewReader(data), &a, uint64(len(data)), dense)
			if err != nil {
				t.Fatal(err)
			}
			if len(data) == len(mixed) && stats.Duplicate != 1 {
				t.Fatal(stats)
			}
			if err := Unpack(&a, &out, uint64(len(data))); err != nil || !bytes.Equal(out.Bytes(), data) {
				t.Fatal(dense, len(data), err)
			}
		}
	}
}

func TestReject(t *testing.T) {
	var a bytes.Buffer
	if _, err := Pack(bytes.NewReader([]byte("abc")), &a, 3, true); err != nil {
		t.Fatal(err)
	}
	b := a.Bytes()
	if Unpack(bytes.NewReader(b), io.Discard, 2) == nil {
		t.Fatal("limit ignored")
	}
	for i := range b {
		c := bytes.Clone(b)
		c[i] ^= 128
		for _, bad := range [][]byte{c, b[:i]} {
			if Unpack(bytes.NewReader(bad), io.Discard, 10) == nil {
				t.Fatal(i)
			}
		}
	}
	if Unpack(bytes.NewReader(append(b, 1)), io.Discard, 10) == nil {
		t.Fatal("trailing data")
	}
}
