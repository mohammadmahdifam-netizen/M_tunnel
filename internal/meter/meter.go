// Package meter reads Linux network interface byte counters.
package meter

import (
	"errors"
	"io/fs"
	"strconv"
	"strings"
)

type Counters struct {
	RX uint64 `json:"rx_bytes"`
	TX uint64 `json:"tx_bytes"`
}

func Read(root fs.FS, device string) (Counters, error) {
	if !fs.ValidPath(device) || device == "." || strings.ContainsAny(device, "/\\:") {
		return Counters{}, errors.New("invalid interface name")
	}
	read := func(name string) (uint64, error) {
		b, err := fs.ReadFile(root, device+"/statistics/"+name+"_bytes")
		if err != nil {
			return 0, err
		}
		return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	rx, err := read("rx")
	if err != nil {
		return Counters{}, err
	}
	tx, err := read("tx")
	return Counters{rx, tx}, err
}

func (c Counters) Since(start Counters) (Counters, error) {
	if c.RX < start.RX || c.TX < start.TX {
		return Counters{}, errors.New("interface counters decreased, repeat measurement")
	}
	return Counters{c.RX - start.RX, c.TX - start.TX}, nil
}
