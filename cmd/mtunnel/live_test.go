package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mohammadmahdifam-netizen/M_tunnel/internal/meter"
)

func TestLive(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hub")
	if initMonitor(dir, []string{"a", "a"}) == nil || initMonitor(dir, []string{"viewer"}) == nil {
		t.Fatal("duplicate or reserved name")
	}
	if err := initMonitor(dir, []string{"DE", "SE"}); err != nil {
		t.Fatal(err)
	}
	h, err := loadHub(dir)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(h)
	defer ts.Close()
	c := ts.Client()
	if sendReading(c, ts.URL+"/metrics", h.pass, "eth0", meter.Counters{}) == nil {
		t.Fatal("viewer can submit")
	}
	if err := sendReading(c, ts.URL+"/metrics", h.keys["DE"], "eth0", meter.Counters{}); err != nil {
		t.Fatal(err)
	}
	if sendReading(c, ts.URL+"/metrics", h.keys["DE"], "eth0", meter.Counters{}) == nil {
		t.Fatal("rapid duplicate accepted")
	}
	h.mu.Lock()
	start := h.nodes["DE"].last
	h.mu.Unlock()
	var rx, tx uint64 = 1000000000, 1000000
	s := reading{"eth0", &rx, &tx}
	if h.record("DE", s, start.Add(5*time.Second)) != 204 {
		t.Fatal("missing update")
	}
	list := h.snapshot(start.Add(26*time.Second))
	if list[0].Status != "stale" || list[0].RX != rx || list[1].Status != "waiting" {
		t.Fatal(list)
	}
	for _, key := range []string{"", h.keys["DE"], h.pass} {
		req, _ := http.NewRequest("GET", ts.URL+"/?gb=1", nil)
		req.SetBasicAuth("viewer", key)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if key != h.pass && resp.StatusCode != 401 {
			t.Fatal("unauthorized read")
		}
		if key == h.pass && (resp.StatusCode != 200 || !strings.Contains(string(b), "class=\"warn\"") || !strings.Contains(string(b), "</html>")) {
			t.Fatal("dashboard rendering")
		}
	}
	rx = 0
	h.record("DE", s, start.Add(30*time.Second))
	if h.snapshot(start.Add(31*time.Second))[0].Resets != 1 {
		t.Fatal("missed reset")
	}
	if err := os.Chmod(filepath.Join(dir, "DE.token"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadHub(dir); err == nil {
		t.Fatal("public key file accepted")
	}
	if monitor([]string{"agent", "http://example.org", "lo", "missing"}) == nil {
		t.Fatal("plain HTTP accepted")
	}
}
