// Package archive implements a single-file local archive. It has no network operations.
package archive

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
)

const (
	block = 256 << 10
	slots = 64
	magic = "MTA1"
)

var invalid = errors.New("invalid or damaged MTA1 archive")
var order = binary.BigEndian

type Stats struct {
	Raw, LZ4, Zstd, Duplicate int
}

func eof(r io.Reader) bool {
	var b [1]byte
	_, err := io.ReadFull(r, b[:])
	return err == io.EOF
}

// Pack compares complete encoded blocks and retains the shortest representation.
func Pack(r io.Reader, w io.Writer, size uint64, dense bool) (Stats, error) {
	var stats Stats
	level := zstd.SpeedFastest
	if dense {
		level = zstd.SpeedBetterCompression
	}
	z, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(level), zstd.WithWindowSize(block))
	if err != nil {
		return stats, err
	}
	defer z.Close()
	var header [12]byte
	copy(header[:], magic)
	order.PutUint64(header[4:], size)
	if _, err := w.Write(header[:]); err != nil {
		return stats, err
	}
	h := sha256.New()
	var cache [slots][]byte
	buf := make([]byte, block)
	lbuf := make([]byte, lz4.CompressBlockBound(block))
	zbuf := make([]byte, 0, block)
	var l lz4.Compressor
	done := make(chan []byte, 1)
	for i := 0; size > 0; i = (i + 1) % slots {
		raw := buf[:min(size, block)]
		if _, err := io.ReadFull(r, raw); err != nil {
			return stats, err
		}
		h.Write(raw)
		size -= uint64(len(raw))
		var tag byte
		data := raw
		for j, prev := range cache {
			if bytes.Equal(prev, raw) {
				tag, data = 3, []byte{byte(j)}
				break
			}
		}
		if tag == 0 {
			if dense {
				go func() { done <- z.EncodeAll(raw, zbuf[:0]) }()
			}
			n, err := l.CompressBlock(raw, lbuf)
			if dense {
				zbuf = <-done
			}
			if err != nil {
				return stats, err
			}
			if n > 0 && n < len(data) {
				tag, data = 1, lbuf[:n]
			}
			if !dense && tag == 1 {
				zbuf = z.EncodeAll(raw, zbuf[:0])
			}
			if (dense || tag == 1) && len(zbuf) < len(data) {
				tag, data = 2, zbuf
			}
		}
		switch tag {
		case 0:
			stats.Raw++
		case 1:
			stats.LZ4++
		case 2:
			stats.Zstd++
		case 3:
			stats.Duplicate++
		}
		cache[i] = append(cache[i][:0], raw...)
		var meta [5]byte
		meta[0] = tag
		order.PutUint32(meta[1:], uint32(len(data)))
		if _, err := w.Write(meta[:]); err != nil {
			return stats, err
		}
		if _, err := w.Write(data); err != nil {
			return stats, err
		}
	}
	if !eof(r) {
		return stats, errors.New("input size changed or read failed")
	}
	_, err = w.Write(h.Sum(nil))
	return stats, err
}

// Unpack checks the extraction limit before decoding. The caller stages output
// privately until the final digest is verified.
func Unpack(r io.Reader, w io.Writer, limit uint64) error {
	var header [12]byte
	if _, err := io.ReadFull(r, header[:]); err != nil || string(header[:4]) != magic {
		return invalid
	}
	left := order.Uint64(header[4:])
	if left > limit {
		return errors.New("archive exceeds extraction limit")
	}
	z, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(block), zstd.WithDecoderMaxWindow(block), zstd.WithDecodeAllCapLimit(true))
	if err != nil {
		return err
	}
	defer z.Close()
	h := sha256.New()
	var cache [slots][]byte
	buf := make([]byte, block)
	out := make([]byte, block)
	for i := 0; left > 0; i = (i + 1) % slots {
		want := int(min(left, block))
		var meta [5]byte
		if _, err := io.ReadFull(r, meta[:]); err != nil {
			return invalid
		}
		n := order.Uint32(meta[1:])
		if n == 0 || n > uint32(want) {
			return invalid
		}
		data := buf[:n]
		if _, err := io.ReadFull(r, data); err != nil {
			return invalid
		}
		var raw []byte
		switch meta[0] {
		case 0:
			raw = data
		case 1:
			got, err := lz4.UncompressBlock(data, out[:want])
			if err != nil || got != want {
				return invalid
			}
			raw = out[:want]
		case 2:
			raw, err = z.DecodeAll(data, out[:0:want])
			if err != nil {
				return invalid
			}
		case 3:
			if n != 1 || data[0] >= slots {
				return invalid
			}
			raw = cache[data[0]]
		default:
			return invalid
		}
		if len(raw) != want {
			return invalid
		}
		cache[i] = append(cache[i][:0], raw...)
		h.Write(raw)
		if _, err := w.Write(raw); err != nil {
			return err
		}
		left -= uint64(want)
	}
	var digest [32]byte
	if _, err := io.ReadFull(r, digest[:]); err != nil || !bytes.Equal(h.Sum(nil), digest[:]) || !eof(r) {
		return invalid
	}
	return nil
}
