package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"math"
	"strconv"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mohammadmahdifam-netizen/M_tunnel/internal/meter"
)

//go:embed live.html
var livePage string

var view = template.Must(template.New("live").Parse(livePage))

func initMonitor(dir string, names []string) error {
	if len(names) == 0 || len(names) > 64 {
		return errors.New("expected 1..64 distinct agent names")
	}
	seen := map[string]bool{"viewer": true}
	for _, name := range names {
		if !label.MatchString(name) || seen[name] || name == "." || name == ".." {
			return errors.New("invalid or duplicate name (viewer is reserved)")
		}
		seen[name] = true
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for name := range seen {
		if err := os.WriteFile(filepath.Join(dir, name+".token"), []byte(rand.Text()+"\n"), 0600); err != nil {
			return err
		}
	}
	return nil
}

func readToken(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 128 {
		return "", errors.New("expected a private token file (chmod 600)")
	}
	b, err := os.ReadFile(path)
	key := strings.TrimSpace(string(b))
	if err != nil || len(key) < 26 || !label.MatchString(key) {
		return "", errors.New("invalid token file")
	}
	return key, nil
}

type reading struct {
	Device string  `json:"device"`
	RX     *uint64 `json:"rx_bytes"`
	TX     *uint64 `json:"tx_bytes"`
}

type node struct {
	Name, Device string
	last         time.Time
	prev         meter.Counters
	RX, TX       uint64
	Down, Up     float64
	Status       string
	Age          int
	Resets       int
	GB           float64
}

type hub struct {
	pass   string
	keys   map[string]string
	mu     sync.Mutex
	nodes  map[string]node
}

func loadHub(dir string) (*hub, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	h := &hub{nodes: make(map[string]node), keys: make(map[string]string)}
	seen := map[string]bool{}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".token")
		if !ok {
			continue
		}
		key, err := readToken(filepath.Join(dir, e.Name()))
		if err != nil || seen[key] || !label.MatchString(name) {
			return nil, errors.New("check token permissions, names and uniqueness")
		}
		seen[key] = true
		if name == "viewer" {
			h.pass = key
		} else {
			h.keys[name] = key
			h.nodes[name] = node{Name: name, Device: "—"}
		}
	}
	if h.pass == "" || len(h.keys) == 0 || len(h.keys) > 64 {
		return nil, errors.New("expected viewer and 1..64 agent tokens")
	}
	return h, nil
}

func equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (h *hub) record(name string, s reading, now time.Time) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := h.nodes[name]
	elapsed := now.Sub(n.last).Seconds()
	if !n.last.IsZero() && elapsed < 1 {
		return http.StatusTooManyRequests
	}
	cur := meter.Counters{RX: *s.RX, TX: *s.TX}
	if !n.last.IsZero() {
		diff, err := cur.Since(n.prev)
		if err != nil || n.Device != s.Device {
			n.Resets++
			n.Down, n.Up = 0, 0
		} else {
			if diff.RX > ^uint64(0)-n.RX || diff.TX > ^uint64(0)-n.TX {
				return http.StatusBadRequest
			}
			n.RX += diff.RX
			n.TX += diff.TX
			n.Down = float64(diff.RX) * 8e-6 / elapsed
			n.Up = float64(diff.TX) * 8e-6 / elapsed
		}
	}
	n.Device, n.prev, n.last = s.Device, cur, now
	h.nodes[name] = n
	return http.StatusNoContent
}

func (h *hub) snapshot(now time.Time) []node {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := make([]node, 0, len(h.nodes))
	for _, n := range h.nodes {
		switch {
		case n.last.IsZero():
			n.Status = "waiting"
		case now.Sub(n.last) >= 20*time.Second:
			n.Status = "stale"
			n.Down, n.Up = 0, 0
		default:
			n.Status = "online"
		}
		if !n.last.IsZero() {
			n.Age = max(0, int(now.Sub(n.last).Seconds()))
		}
		n.GB = (float64(n.RX) + float64(n.TX)) / 1e9
		list = append(list, n)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}

func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	if r.URL.Path == "/metrics" && r.Method == http.MethodPost {
		var name string
		for k, key := range h.keys {
			if equal(r.Header.Get("Authorization"), "Bearer "+key) {
				name = k
			}
		}
		if name == "" {
			w.WriteHeader(401)
			return
		}
		var s reading
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
		d.DisallowUnknownFields()
		if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || !label.MatchString(s.Device) || s.RX == nil || s.TX == nil {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(h.record(name, s, time.Now()))
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	user, pass, ok := r.BasicAuth()
	if !ok || user != "viewer" || !equal(pass, h.pass) {
		w.Header().Set("WWW-Authenticate", `Basic realm="M_tunnel"`)
		w.WriteHeader(401)
		return
	}
	limit, err := strconv.ParseFloat(r.URL.Query().Get("gb"), 64)
	if err != nil || math.IsInf(limit, 0) || math.IsNaN(limit) || limit < 0 {
		limit = 0
	}
	list := h.snapshot(time.Now())
	data := struct {
		Nodes []node
		Online int
		RX, TX, Limit float64
		Alert bool
	}{Nodes: list, Limit: limit}
	for _, n := range list {
		if n.Status == "online" {
			data.Online++
		}
		data.RX += float64(n.RX) / 1e9
		data.TX += float64(n.TX) / 1e9
	}
	data.Alert = limit > 0 && data.RX+data.TX >= limit
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = view.Execute(w, data)
}

func sendReading(c *http.Client, endpoint, key, device string, counters meter.Counters) error {
	buf, err := json.Marshal(reading{device, &counters.RX, &counters.TX})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 {
		return fmt.Errorf("monitor HTTP status %d", resp.StatusCode)
	}
	return nil
}

func monitor(a []string) error {
	switch {
	case a[0] == "init-monitor" && len(a) >= 3:
		return initMonitor(a[1], a[2:])
	case a[0] == "serve" && len(a) == 5:
		h, err := loadHub(a[4])
		if err != nil {
			return err
		}
		s := &http.Server{
			Addr: a[1], Handler: h, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
			ReadTimeout: 8*time.Second, WriteTimeout: 10*time.Second, IdleTimeout: 20*time.Second, MaxHeaderBytes: 8192,
		}
		return s.ListenAndServeTLS(a[2], a[3])
	case a[0] == "agent" && len(a) == 4:
		u, err := url.Parse(a[1])
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || !label.MatchString(a[2]) {
			return errors.New("expected HTTPS origin and interface name")
		}
		u.Path = "/metrics"
		key, err := readToken(a[3])
		if err != nil {
			return err
		}
		c := &http.Client{Timeout: 8*time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		root := os.DirFS("/sys/class/net")
		for {
			n, err := meter.Read(root, a[2])
			if err != nil {
				return err
			}
			if err := sendReading(c, u.String(), key, a[2], n); err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
			time.Sleep(5 * time.Second)
		}
	}
	return errors.New("init-monitor DIR NAME... | serve ADDR CERT KEY DIR | agent HTTPS_URL DEVICE TOKEN_FILE")
}
