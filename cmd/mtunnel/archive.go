package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/mohammadmahdifam-netizen/M_tunnel/internal/archive"
)

func archiveCommand(args []string, out io.Writer) error {
	if len(args) < 3 || len(args) > 4 {
		return errors.New("pack INPUT OUTPUT [fast|dense] or unpack INPUT OUTPUT [maxBytes]")
	}
	limit := uint64(8 << 30)
	mode := "dense"
	if len(args) == 4 {
		if args[0] == "pack" {
			mode = args[3]
			if mode != "fast" && mode != "dense" {
				return errors.New("expected fast or dense")
			}
		} else {
			n, err := strconv.ParseUint(args[3], 10, 64)
			if err != nil || n == 0 {
				return errors.New("expected positive extraction limit in bytes")
			}
			limit = n
		}
	}
	src, err := os.Open(args[1])
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("input must be a regular file")
	}
	if _, err := os.Lstat(args[2]); !os.IsNotExist(err) {
		return errors.New("output already exists or is inaccessible")
	}
	tmp, err := os.CreateTemp(filepath.Dir(args[2]), ".mt-archive-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	start := time.Now()
	var stats archive.Stats
	if args[0] == "pack" {
		stats, err = archive.Pack(src, tmp, uint64(info.Size()), mode == "dense")
	} else {
		err = archive.Unpack(src, tmp, limit)
	}
	if err != nil {
		return err
	}
	size, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), args[2]); err != nil {
		return err
	}
	sec := time.Since(start).Seconds()
	report := map[string]any{"input_bytes": info.Size(), "output_bytes": size, "seconds": sec}
	if sec > 0 {
		report["input_mib_per_second"] = float64(info.Size()) / (1 << 20) / sec
	}
	if args[0] == "pack" {
		report["blocks"] = stats
		if info.Size() > 0 {
			report["saved_percent"] = 100 * (1 - float64(size)/float64(info.Size()))
		}
	}
	return json.NewEncoder(out).Encode(report)
}
