// Package plan models payload volumes without making network connections.
package plan

import (
	"encoding/json"
	"errors"
	"io"
)

type Config struct {
	Engine    string  `json:"engine"`
	Listener  string  `json:"listener"`
	Initiator string  `json:"initiator"`
	Path      string  `json:"data_path"`
	Upload    *uint64 `json:"upload_mib"`
	Download  *uint64 `json:"download_mib"`
}

type Estimate struct {
	Path string `json:"data_path"`
	RX   uint64 `json:"ir_rx_mib"`
	TX   uint64 `json:"ir_tx_mib"`
}

func Read(r io.Reader) (Config, error) {
	var c Config
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if d.Decode(new(any)) != io.EOF {
		return c, errors.New("expected a single JSON document")
	}
	if c.Engine != "backhaul" || c.Listener != "ir" || (c.Initiator != "de" && c.Initiator != "se") {
		return c, errors.New("expected backhaul with ir listener and de or se initiator")
	}
	if c.Upload == nil || c.Download == nil || *c.Upload > ^uint64(0)-*c.Download {
		return c, errors.New("missing or overflowing payload volumes")
	}
	switch c.Path {
	case "full", "split", "direct":
		return c, nil
	default:
		return c, errors.New("data_path must be full, split or direct")
	}
}

// Compare counts each forwarded byte once per interface direction.
// Control traffic, headers, retries and acknowledgement packets are excluded.
func (c Config) Compare() []Estimate {
	u, d := *c.Upload, *c.Download
	return []Estimate{
		{"full", u + d, u + d},
		{"split", u, u},
		{"direct", 0, 0},
	}
}
