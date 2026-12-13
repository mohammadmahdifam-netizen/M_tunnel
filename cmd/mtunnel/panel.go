package main

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"

	"github.com/mohammadmahdifam-netizen/M_tunnel/internal/meter"
)

// A baseline is local to the panel. No kernel counters are modified.
func panel(in io.Reader, out io.Writer, root fs.FS) error {
	sc := bufio.NewScanner(in)
	base := make(map[string]meter.Counters)
	var limit uint64
	for {
		entries, err := fs.ReadDir(root, ".")
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "\nM_tunnel | local traffic | alert at %d MiB RX+TX (0 = off)\n", limit)
		fmt.Fprintln(out, "Interface    Total RX / TX (bytes)    Since baseline RX / TX (MiB)")
		seen := make(map[string]bool)
		for _, entry := range entries {
			name := entry.Name()
			current, err := meter.Read(root, name)
			if err != nil {
				fmt.Fprintf(out, "%q unavailable\n", name)
				continue
			}
			seen[name] = true
			start, ok := base[name]
			d, err := current.Since(start)
			if !ok || err != nil {
				if err != nil {
					fmt.Fprintf(out, "%q counters decreased, new baseline\n", name)
				}
				base[name] = current
				d = meter.Counters{}
			}
			const unit = 1 << 20
			msg := ""
			if limit > 0 && d.RX/unit+d.TX/unit+(d.RX%unit+d.TX%unit)/unit >= limit {
				msg = " ALERT"
			}
			fmt.Fprintf(out, "%-12q %d / %d    %.3f / %.3f%s\n", name, current.RX, current.TX,
				float64(d.RX)/unit, float64(d.TX)/unit, msg)
		}
		for name := range base {
			if !seen[name] {
				delete(base, name)
			}
		}
		fmt.Fprint(out, "[Enter] refresh | limit MiB | reset baseline | q quit > ")
		if !sc.Scan() {
			return sc.Err()
		}
		cmd := strings.TrimSpace(sc.Text())
		switch cmd {
		case "q":
			return nil
		case "":
		case "reset":
			clear(base)
		default:
			if s, ok := strings.CutPrefix(cmd, "limit "); ok {
				if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
					limit = n
					continue
				}
			}
			fmt.Fprintln(out, "Invalid command. Example: limit 500")
		}
	}
}
