package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"time"

	"github.com/mohammadmahdifam-netizen/M_tunnel/internal/meter"
)

//go:embed dashboard.html
var dashboard string

type interval struct {
	meter.Counters
	MS int64 `json:"ms"`
}

type snapshot struct {
	Version int        `json:"version"`
	Name    string     `json:"name"`
	Device  string     `json:"device"`
	Start   time.Time  `json:"start"`
	Samples []interval `json:"samples"`
}

var label = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,48}$`)

func writeSnapshot(a []string, out io.Writer, root fs.FS, now func() time.Time, wait func(time.Duration)) error {
	count, err := strconv.Atoi(a[2])
	if err != nil || count < 1 || count > 3600 || !label.MatchString(a[0]) || !label.MatchString(a[1]) {
		return errors.New("use report NAME INTERFACE SECONDS (1..3600), ASCII names up to 48 characters")
	}
	prev, err := meter.Read(root, a[1])
	if err != nil {
		return err
	}
	last := now()
	s := snapshot{Version: 1, Name: a[0], Device: a[1], Start: last.UTC()}
	for i := 0; i < count; i++ {
		wait(time.Second)
		next, err := meter.Read(root, a[1])
		if err != nil {
			return err
		}
		t := now()
		diff, err := next.Since(prev)
		if err != nil {
			return err
		}
		s.Samples = append(s.Samples, interval{diff, t.Sub(last).Milliseconds()})
		prev, last = next, t
	}
	return json.NewEncoder(out).Encode(s)
}
