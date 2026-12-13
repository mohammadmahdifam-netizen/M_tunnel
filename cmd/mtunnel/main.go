package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/mohammadmahdifam-netizen/M_tunnel/internal/meter"
	"github.com/mohammadmahdifam-netizen/M_tunnel/internal/plan"
)

func run(args []string, out io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "init-monitor", "serve", "agent":
			return monitor(args)
		}
	}
	if len(args) == 1 && args[0] == "dashboard" {
		_, err := io.WriteString(out, dashboard)
		return err
	}
	if len(args) == 4 && args[0] == "report" {
		return writeSnapshot(args[1:], out, os.DirFS("/sys/class/net"), time.Now, time.Sleep)
	}
	if len(args) == 1 && args[0] == "panel" {
		return panel(os.Stdin, out, os.DirFS("/sys/class/net"))
	}
	if len(args) == 2 && args[0] == "compare" {
		file, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer file.Close()
		return compare(file, out)
	}
	if len(args) == 2 && args[0] == "savings" {
		return savings(args[1], out)
	}
	if len(args) == 5 && args[0] == "forecast" {
		return forecast(args[1:], out)
	}
	if len(args) > 0 && (args[0] == "pack" || args[0] == "unpack") {
		return archiveCommand(args, out)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if len(args) == 2 && args[0] == "plan" {
		f, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer f.Close()
		c, err := plan.Read(f)
		if err != nil {
			return err
		}
		return enc.Encode(map[string]any{"selected": c, "payload_only": c.Compare()})
	}
	if len(args) == 3 && args[0] == "measure" {
		d, err := time.ParseDuration(args[2])
		if err != nil || d < time.Second || d > 24*time.Hour {
			return errors.New("duration must be between 1s and 24h")
		}
		root := os.DirFS("/sys/class/net")
		start, err := meter.Read(root, args[1])
		if err != nil {
			return err
		}
		time.Sleep(d)
		end, err := meter.Read(root, args[1])
		if err != nil {
			return err
		}
		diff, err := end.Since(start)
		if err != nil {
			return err
		}
		return enc.Encode(diff)
	}
	return errors.New("usage: mtunnel init-monitor DIR NAME... | mtunnel serve ADDR CERT KEY DIR | mtunnel agent HTTPS_URL DEVICE TOKEN_FILE | mtunnel dashboard | mtunnel report NAME INTERFACE SECONDS | mtunnel pack INPUT OUTPUT [fast|dense] | mtunnel unpack INPUT OUTPUT [maxBytes] | mtunnel savings FILE | mtunnel forecast RX_BYTES TX_BYTES HOURS PRICE_PER_GB | mtunnel panel | mtunnel compare FILE | mtunnel plan FILE | mtunnel measure INTERFACE DURATION")
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
