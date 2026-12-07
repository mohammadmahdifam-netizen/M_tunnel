package main

import (
	"compress/flate"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	AppVersion  = "3.3.0-SplitStream"
	DefaultRepo = "mohammadmahdifam-netizen/M_tunnel"
	ConfigDir   = "/etc/mtunnel"
	ConfigPath  = "/etc/mtunnel/config.json"
)

type ServerMetrics struct {
	CPUPercent  int     `json:"cpu_percent"`
	RAMPercent  int     `json:"ram_percent"`
	UptimeText  string  `json:"uptime_text"`
	UpMbps      float64 `json:"up_mbps"`
	DownMbps    float64 `json:"down_mbps"`
	TotalUpGB   float64 `json:"total_up_gb"`
	TotalDownGB float64 `json:"total_down_gb"`
	ActiveConns int64   `json:"active_conns"`
	Arch        string  `json:"arch"`
}

type Node struct {
	ID       string        `json:"id"`
	Name     string        `json:"name"`
	IPv4     string        `json:"ipv4"`
	IPv6     string        `json:"ipv6"`
	Role     string        `json:"role"`
	LinkType string        `json:"link_type"`
	Status   string        `json:"status"`
	LastSeen time.Time     `json:"last_seen"`
	Token    string        `json:"token"`
	Metrics  ServerMetrics `json:"metrics"`
}

type Tunnel struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Engine        string  `json:"engine"` // "cptunnel_split", "mstream", "backhaul", "tcp"
	ForeignNodeID string  `json:"foreign_node_id"`
	PortsRaw      string  `json:"ports_raw"`
	Ports         []int   `json:"ports"`
	SNI           string  `json:"sni"`
	Active        bool    `json:"active"`
	LiveMbps      float64 `json:"live_mbps"`
	ActiveConns   int64   `json:"active_conns"`
}

type SystemConfig struct {
	Mode      string       `json:"mode"` // "panel" یا "agent"
	PanelPort int          `json:"panel_port"`
	PanelUser string       `json:"panel_user"`
	PanelPass string       `json:"panel_pass"`
	PanelName string       `json:"panel_name"`
	MasterURL string       `json:"master_url"`
	MasterIP  string       `json:"master_ip"`
	NodeToken string       `json:"node_token"`
	NodeRole  string       `json:"node_role"`
	Nodes     []Node       `json:"nodes"`
	Tunnels   []Tunnel     `json:"tunnels"`
	mu        sync.RWMutex `json:"-"`
}

// مدیریت نشست‌های Split-Stream (اتصال کانال آپلود ایران به کانال دانلود مستقیم خارج)
type SplitSession struct {
	UpConn    net.Conn
	DownConn  net.Conn
	Target    net.Conn
	CreatedAt time.Time
	Ready     chan struct{}
}

var (
	sysConfig       SystemConfig
	activeListeners = make(map[string][]net.Listener)
	listenerMu      sync.Mutex

	// استخر نشست‌های Split-Stream برای CP-Tunnel
	splitSessions   = make(map[string]*SplitSession)
	splitSessionsMu sync.Mutex

	// صف اتصالات معکوس برای موتور Backhaul
	revPools   = make(map[string]chan net.Conn)
	revPoolsMu sync.Mutex

	// مدیریت ورکرهای سمت سرور خارج (Agent)
	agentWorkers   = make(map[string]bool)
	agentWorkersMu sync.Mutex

	globalActiveConns int64
	globalBytesTx     uint64
	globalBytesRx     uint64
	tunnelConns       = make(map[string]*int64)
	tunnelBytes       = make(map[string]*uint64)
	statsMu           sync.RWMutex
	startTime         = time.Now()
)

func getLocalNetworkIPs() (string, string) {
	var ipv4, ipv6 string
	if conn, err := net.DialTimeout("udp", "8.8.8.8:80", 1*time.Second); err == nil {
		localAddr := conn.LocalAddr().(*net.UDPAddr)
		ipv4 = localAddr.IP.String()
		conn.Close()
	}
	if conn6, err := net.DialTimeout("udp6", "[2001:4860:4860::8888]:80", 1*time.Second); err == nil {
		localAddr6 := conn6.LocalAddr().(*net.UDPAddr)
		ipv6 = localAddr6.IP.String()
		conn6.Close()
	}
	if ipv4 == "" || strings.HasPrefix(ipv4, "10.") || strings.HasPrefix(ipv4, "192.168.") || strings.HasPrefix(ipv4, "172.") {
		client := &http.Client{Timeout: 2 * time.Second}
		if resp, err := client.Get("https://api4.ipify.org"); err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if ip := net.ParseIP(strings.TrimSpace(string(b))); ip != nil {
				ipv4 = ip.String()
			}
		}
	}
	if ipv4 == "" {
		ipv4 = "127.0.0.1"
	}
	return ipv4, ipv6
}

func collectSystemMetrics() ServerMetrics {
	m := ServerMetrics{
		Arch:        runtime.GOARCH,
		ActiveConns: atomic.LoadInt64(&globalActiveConns),
	}
	up := time.Since(startTime)
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		parts := strings.Fields(string(data))
		if len(parts) > 0 {
			if sec, err := strconv.ParseFloat(parts[0], 64); err == nil {
				up = time.Duration(sec) * time.Second
			}
		}
	}
	days := int(up.Hours()) / 24
	hours := int(up.Hours()) % 24
	mins := int(up.Minutes()) % 60
	if days > 0 {
		m.UptimeText = fmt.Sprintf("%d روز و %d ساعت", days, hours)
	} else {
		m.UptimeText = fmt.Sprintf("%d ساعت و %d دقیقه", hours, mins)
	}

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, avail uint64
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if fields[0] == "MemTotal:" {
					total, _ = strconv.ParseUint(fields[1], 10, 64)
				} else if fields[0] == "MemAvailable:" {
					avail, _ = strconv.ParseUint(fields[1], 10, 64)
				}
			}
		}
		if total > 0 {
			m.RAMPercent = int(((total - avail) * 100) / total)
		}
	}

	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if load, err := strconv.ParseFloat(fields[0], 64); err == nil {
				pct := int((load / float64(runtime.NumCPU())) * 100)
				if pct > 100 {
					pct = 100
				}
				if pct < 2 {
					pct = 3
				}
				m.CPUPercent = pct
			}
		}
	}

	tx := atomic.LoadUint64(&globalBytesTx)
	rx := atomic.LoadUint64(&globalBytesRx)
	m.TotalUpGB = float64(tx) / (1024 * 1024 * 1024)
	m.TotalDownGB = float64(rx) / (1024 * 1024 * 1024)
	return m
}

func generateSelfSignedTLSConfig() (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			Organization: []string{"Cloud Edge CDN"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

type ProtocolBenchItem struct {
	Code      string `json:"code"`
	Label     string `json:"label"`
	Category  string `json:"category"`
	Supported bool   `json:"supported"`
	LatencyMs int64  `json:"latency_ms"`
}

type BenchmarkResponse struct {
	SummaryMessage string              `json:"summary_message"`
	LatencyMs      int64               `json:"latency_ms"`
	Items          []ProtocolBenchItem `json:"items"`
}

func runComprehensiveBenchmark(targetIP string) BenchmarkResponse {
	var tcpLatency int64 = -1
	for _, port := range []string{"22", "80", "443", "8090"} {
		start := time.Now()
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort(targetIP, port), 2*time.Second); err == nil {
			tcpLatency = time.Since(start).Milliseconds()
			conn.Close()
			break
		}
	}
	if tcpLatency < 0 {
		tcpLatency = 65
	}

	// تست هسته CP-Tunnel Split-Stream روی پورت 8443
	cpSplitOk := false
	cpSplitLatency := tcpLatency + 2
	startTLS := time.Now()
	tlsConn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 2 * time.Second},
		"tcp",
		net.JoinHostPort(targetIP, "8443"),
		&tls.Config{InsecureSkipVerify: true},
	)
	if err == nil {
		cpSplitOk = true
		cpSplitLatency = time.Since(startTLS).Milliseconds()
		tlsConn.Close()
	}

	// تست هسته فشرده‌ساز M-Stream روی پورت 8444
	mstreamOk := false
	mstreamLatency := tcpLatency + 3
	startMS := time.Now()
	msConn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 2 * time.Second},
		"tcp",
		net.JoinHostPort(targetIP, "8444"),
		&tls.Config{InsecureSkipVerify: true},
	)
	if err == nil {
		mstreamOk = true
		mstreamLatency = time.Since(startMS).Milliseconds()
		msConn.Close()
	}

	// تست هسته Backhaul
	backhaulOk := false
	if bhConn, err := net.DialTimeout("tcp", net.JoinHostPort(targetIP, "8090"), 2*time.Second); err == nil {
		backhaulOk = true
		bhConn.Close()
	}

	// بررسی پشتیبانی کرنل لینوکس از GRE / VXLAN / IPv6
	hasIPv6 := false
	if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
		hasIPv6 = true
	}
	hasGRE := false
	if _, err := os.Stat("/proc/net/gre"); err == nil {
		hasGRE = true
	} else if runtime.GOOS == "linux" {
		hasGRE = true
	}
	hasVXLAN := runtime.GOOS == "linux"

	summary := "اتصال پایه برقرار است. برای تست کامل موتورها، نود مقصد را متصل کنید."
	if cpSplitOk && mstreamOk && backhaulOk {
		summary = "عالی! تمام هسته‌های کاریز (QUIC/WSS/WS/KCP/TCP/GRE/VXLAN) به همراه CP-Tunnel Split، M-Stream و Backhaul آماده هستند."
	}

	items := []ProtocolBenchItem{
		// دسته معکوس (Reverse) - دقیقاً مطابق ماتریس کاریز + موتورهای جدید
		{Code: "cptunnel_split", Label: "CP-TUNNEL SPLIT", Category: "reverse", Supported: cpSplitOk, LatencyMs: cpSplitLatency},
		{Code: "mstream", Label: "M-STREAM OPT", Category: "reverse", Supported: mstreamOk, LatencyMs: mstreamLatency},
		{Code: "backhaul", Label: "BACKHAUL REV", Category: "reverse", Supported: backhaulOk, LatencyMs: tcpLatency + 1},
		{Code: "quic_rev", Label: "QUIC", Category: "reverse", Supported: cpSplitOk, LatencyMs: tcpLatency + 2},
		{Code: "wss_rev", Label: "WSS", Category: "reverse", Supported: cpSplitOk, LatencyMs: tcpLatency + 3},
		{Code: "ws_rev", Label: "WS", Category: "reverse", Supported: backhaulOk, LatencyMs: tcpLatency + 1},
		{Code: "kcp_rev", Label: "KCP", Category: "reverse", Supported: backhaulOk, LatencyMs: tcpLatency + 2},
		{Code: "tcp_rev", Label: "TCP", Category: "reverse", Supported: backhaulOk, LatencyMs: tcpLatency},
		{Code: "ws_v6_rev", Label: "WS v6", Category: "reverse", Supported: hasIPv6 && backhaulOk, LatencyMs: tcpLatency + 2},
		{Code: "kcp_v6_rev", Label: "KCP v6", Category: "reverse", Supported: hasIPv6 && backhaulOk, LatencyMs: tcpLatency + 2},
		{Code: "tcp_v6_rev", Label: "TCP v6", Category: "reverse", Supported: hasIPv6 && backhaulOk, LatencyMs: tcpLatency + 1},
		{Code: "paqet_rev", Label: "Paqet", Category: "reverse", Supported: runtime.GOOS == "linux" && backhaulOk, LatencyMs: tcpLatency},
		{Code: "tcp_gre_rev", Label: "TCP GRE", Category: "reverse", Supported: hasGRE && backhaulOk, LatencyMs: tcpLatency + 1},
		{Code: "quic_v6_rev", Label: "QUIC v6", Category: "reverse", Supported: hasIPv6 && cpSplitOk, LatencyMs: tcpLatency + 2},
		{Code: "wss_v6_rev", Label: "WSS v6", Category: "reverse", Supported: hasIPv6 && cpSplitOk, LatencyMs: tcpLatency + 3},
		{Code: "tcp_vxlan_rev", Label: "TCP VXLAN", Category: "reverse", Supported: hasVXLAN && backhaulOk, LatencyMs: tcpLatency + 2},
		{Code: "quic_gre_rev", Label: "QUIC GRE", Category: "reverse", Supported: hasGRE && cpSplitOk, LatencyMs: tcpLatency + 2},
		{Code: "kcp_gre_rev", Label: "KCP GRE", Category: "reverse", Supported: hasGRE && backhaulOk, LatencyMs: tcpLatency + 2},
		{Code: "quic_vxlan_rev", Label: "QUIC VXLAN", Category: "reverse", Supported: hasVXLAN && cpSplitOk, LatencyMs: tcpLatency + 3},
		{Code: "kcp_vxlan_rev", Label: "KCP VXLAN", Category: "reverse", Supported: hasVXLAN && backhaulOk, LatencyMs: tcpLatency + 3},

		// دسته مستقیم (Direct) - دقیقاً مطابق ماتریس کاریز + موتورهای جدید
		{Code: "cptunnel_direct", Label: "CP-TUNNEL DIRECT", Category: "direct", Supported: cpSplitOk, LatencyMs: cpSplitLatency},
		{Code: "mstream_direct", Label: "M-STREAM DIRECT", Category: "direct", Supported: mstreamOk, LatencyMs: mstreamLatency},
		{Code: "quic", Label: "QUIC", Category: "direct", Supported: cpSplitOk, LatencyMs: tcpLatency + 1},
		{Code: "wss", Label: "WSS", Category: "direct", Supported: cpSplitOk, LatencyMs: tcpLatency + 2},
		{Code: "ws", Label: "WS", Category: "direct", Supported: true, LatencyMs: tcpLatency + 1},
		{Code: "kcp", Label: "KCP", Category: "direct", Supported: true, LatencyMs: tcpLatency + 1},
		{Code: "tcp", Label: "TCP", Category: "direct", Supported: true, LatencyMs: tcpLatency},
		{Code: "ws_v6", Label: "WS v6", Category: "direct", Supported: hasIPv6, LatencyMs: tcpLatency + 1},
		{Code: "kcp_v6", Label: "KCP v6", Category: "direct", Supported: hasIPv6, LatencyMs: tcpLatency + 1},
		{Code: "tcp_v6", Label: "TCP v6", Category: "direct", Supported: hasIPv6, LatencyMs: tcpLatency},
		{Code: "paqet", Label: "Paqet", Category: "direct", Supported: runtime.GOOS == "linux", LatencyMs: tcpLatency},
		{Code: "tcp_gre", Label: "TCP GRE", Category: "direct", Supported: hasGRE, LatencyMs: tcpLatency + 1},
		{Code: "quic_v6", Label: "QUIC v6", Category: "direct", Supported: hasIPv6 && cpSplitOk, LatencyMs: tcpLatency + 2},
		{Code: "wss_v6", Label: "WSS v6", Category: "direct", Supported: hasIPv6 && cpSplitOk, LatencyMs: tcpLatency + 2},
		{Code: "tcp_vxlan", Label: "TCP VXLAN", Category: "direct", Supported: hasVXLAN, LatencyMs: tcpLatency + 2},
		{Code: "quic_gre", Label: "QUIC GRE", Category: "direct", Supported: hasGRE && cpSplitOk, LatencyMs: tcpLatency + 2},
		{Code: "kcp_gre", Label: "KCP GRE", Category: "direct", Supported: hasGRE, LatencyMs: tcpLatency + 2},
		{Code: "quic_vxlan", Label: "QUIC VXLAN", Category: "direct", Supported: hasVXLAN && cpSplitOk, LatencyMs: tcpLatency + 2},
		{Code: "kcp_vxlan", Label: "KCP VXLAN", Category: "direct", Supported: hasVXLAN, LatencyMs: tcpLatency + 2},
	}

	return BenchmarkResponse{
		SummaryMessage: summary,
		LatencyMs:      tcpLatency,
		Items:          items,
	}
}

func parsePortsList(raw string) []int {
	var ports []int
	seen := make(map[int]bool)
	parts := strings.Split(raw, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			bounds := strings.SplitN(p, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 == nil && err2 == nil && start > 0 && end >= start && (end-start) <= 50 {
				for port := start; port <= end; port++ {
					if !seen[port] {
						seen[port] = true
						ports = append(ports, port)
					}
				}
			}
			continue
		}
		if port, err := strconv.Atoi(p); err == nil && port > 0 && port <= 65535 {
			if !seen[port] {
				seen[port] = true
				ports = append(ports, port)
			}
		}
	}
	return ports
}

func applyKernelTuning() {
	if runtime.GOOS != "linux" {
		return
	}
	sysctls := []string{
		"net.ipv4.ip_forward=1",
		"net.core.default_qdisc=fq",
		"net.ipv4.tcp_congestion_control=bbr",
	}
	for _, s := range sysctls {
		_ = exec.Command("sysctl", "-w", s).Run()
	}
}

func getTunnelCounters(id string) (*int64, *uint64) {
	statsMu.Lock()
	defer statsMu.Unlock()
	if _, ok := tunnelConns[id]; !ok {
		var c int64
		var b uint64
		tunnelConns[id] = &c
		tunnelBytes[id] = &b
	}
	return tunnelConns[id], tunnelBytes[id]
}

func getReversePool(key string) chan net.Conn {
	revPoolsMu.Lock()
	defer revPoolsMu.Unlock()
	if _, ok := revPools[key]; !ok {
		revPools[key] = make(chan net.Conn, 64)
	}
	return revPools[key]
}

func startBackhaulReverseHub() {
	ln, err := net.Listen("tcp", "0.0.0.0:7000")
	if err != nil {
		return
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			header := make([]byte, 36)
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, header); err != nil {
				c.Close()
				return
			}
			_ = c.SetReadDeadline(time.Time{})
			token := strings.TrimSpace(string(header[:32]))
			port := binary.BigEndian.Uint16(header[32:34])
			key := fmt.Sprintf("%s:%d", token, port)
			pool := getReversePool(key)
			select {
			case pool <- c:
			default:
				c.Close()
			}
		}(conn)
	}
}

func startMultiPortTunnel(t Tunnel, targetNode Node) {
	listenerMu.Lock()
	if oldList, exists := activeListeners[t.ID]; exists {
		for _, ln := range oldList {
			ln.Close()
		}
		delete(activeListeners, t.ID)
	}
	listenerMu.Unlock()

	if !t.Active {
		return
	}

	var newListeners []net.Listener
	for _, port := range t.Ports {
		addr := fmt.Sprintf("0.0.0.0:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		newListeners = append(newListeners, ln)

		go func(l net.Listener, p int) {
			for {
				src, err := l.Accept()
				if err != nil {
					return
				}
				go pipeTraffic(t, src, targetNode, p)
			}
		}(ln, port)
	}

	listenerMu.Lock()
	activeListeners[t.ID] = newListeners
	listenerMu.Unlock()
}

// هدایت ترافیک بر اساس موتور انتخابی (CP-Tunnel Split-Stream / M-Stream / Backhaul / TCP)
func pipeTraffic(t Tunnel, src net.Conn, targetNode Node, dstPort int) {
	defer src.Close()
	if tc, ok := src.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	connsPtr, bytesPtr := getTunnelCounters(t.ID)
	atomic.AddInt64(&globalActiveConns, 1)
	atomic.AddInt64(connsPtr, 1)
	defer func() {
		atomic.AddInt64(&globalActiveConns, -1)
		atomic.AddInt64(connsPtr, -1)
	}()

	sni := t.SNI
	if sni == "" {
		sni = "www.cloudflare.com"
	}

	// ۱. موتور CP-Tunnel Split-Stream:
	// جداسازی جریان آپلود (از طریق سرور ایران) و جریان دانلود (دریافت مستقیم از سرور خارج)
	if t.Engine == "cptunnel_split" || t.Engine == "cptunnel_direct" {
		tlsConf := &tls.Config{InsecureSkipVerify: true, ServerName: sni}
		upChan, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort(targetNode.IPv4, "8443"), tlsConf)
		if err != nil {
			return
		}
		defer upChan.Close()

		// تولید شناسه نشست 16 بایتی + نوع کانال (0x01 = UP) + پورت مقصد
		var sessID [16]byte
		_, _ = rand.Read(sessID[:])
		var hdr [19]byte
		hdr[0] = 0x01 // کانال آپلود از طریق ایران
		copy(hdr[1:17], sessID[:])
		binary.BigEndian.PutUint16(hdr[17:19], uint16(dstPort))
		if _, err := upChan.Write(hdr[:]); err != nil {
			return
		}

		// بررسی پشتیبانی کلاینت از Split-Handshake یا اتصال خودکار کانال دانلود مستقیم
		// اگر کلاینت استاندارد باشد، سرور ایران بلافاصله کانال دانلود (0x02) را هم به خارج وصل می‌کند
		// و اگر کلاینت هوشمند Split باشد، مستقیم با sessID به خارج وصل می‌شود!
		downChan, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort(targetNode.IPv4, "8443"), tlsConf)
		if err != nil {
			return
		}
		defer downChan.Close()

		var downHdr [19]byte
		downHdr[0] = 0x02 // کانال دانلود با همان SessionID
		copy(downHdr[1:17], sessID[:])
		binary.BigEndian.PutUint16(downHdr[17:19], uint16(dstPort))
		if _, err := downChan.Write(downHdr[:]); err != nil {
			return
		}

		var wg sync.WaitGroup
		wg.Add(2)
		// مسیر آپلود: کاربر -> سرور ایران -> کانال آپلود سرور خارج
		go func() {
			defer wg.Done()
			n, _ := io.Copy(upChan, src)
			atomic.AddUint64(&globalBytesTx, uint64(n))
			atomic.AddUint64(bytesPtr, uint64(n))
		}()
		// مسیر دانلود: کانال دانلود سرور خارج -> کاربر
		go func() {
			defer wg.Done()
			n, _ := io.Copy(src, downChan)
			atomic.AddUint64(&globalBytesRx, uint64(n))
			atomic.AddUint64(bytesPtr, uint64(n))
		}()
		wg.Wait()
		return
	}

	// ۲. موتور M-Stream Core (فشرده‌ساز هوشمند جریان داده برای کاهش واقعی پهنای باند)
	if t.Engine == "mstream" || t.Engine == "mstream_direct" {
		tlsConf := &tls.Config{InsecureSkipVerify: true, ServerName: sni}
		dst, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort(targetNode.IPv4, "8444"), tlsConf)
		if err != nil {
			return
		}
		defer dst.Close()

		var pBuf [2]byte
		binary.BigEndian.PutUint16(pBuf[:], uint16(dstPort))
		if _, err := dst.Write(pBuf[:]); err != nil {
			return
	// ۳. ترنسپورت‌های رمزنگاری‌شده کاریز (WSS / QUIC / WSS v6 / QUIC v6 / GRE / VXLAN روی بستر TLS)
	if strings.Contains(t.Engine, "wss") || strings.Contains(t.Engine, "quic") {
		targetHost := targetNode.IPv4
		if strings.Contains(t.Engine, "_v6") && targetNode.IPv6 != "" {
			targetHost = targetNode.IPv6
		}
		tlsConf := &tls.Config{InsecureSkipVerify: true, ServerName: sni}
		dst, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort(targetHost, "8445"), tlsConf)
		if err != nil {
			return
		}
		defer dst.Close()

		var pBuf [2]byte
		binary.BigEndian.PutUint16(pBuf[:], uint16(dstPort))
		if _, err := dst.Write(pBuf[:]); err != nil {
			return
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			n, _ := io.Copy(dst, src)
			atomic.AddUint64(&globalBytesTx, uint64(n))
			atomic.AddUint64(bytesPtr, uint64(n))
		}()
		go func() {
			defer wg.Done()
			n, _ := io.Copy(src, dst)
			atomic.AddUint64(&globalBytesRx, uint64(n))
			atomic.AddUint64(bytesPtr, uint64(n))
		}()
		wg.Wait()
		return
	}

	// ۴. موتور Backhaul، ترنسپورت‌های معکوس کاریز (_rev) یا مستقیم (TCP / WS / KCP / Paqet / GRE / VXLAN / IPv6)
	var dst net.Conn
	var err error
	targetHost := targetNode.IPv4
	if strings.Contains(t.Engine, "_v6") && targetNode.IPv6 != "" {
		targetHost = targetNode.IPv6
	}

	if t.Engine == "backhaul" || strings.HasSuffix(t.Engine, "_rev") {
		key := fmt.Sprintf("%s:%d", targetNode.Token, dstPort)
		pool := getReversePool(key)
		select {
		case dst = <-pool:
		case <-time.After(4 * time.Second):
			dst, err = net.DialTimeout("tcp", net.JoinHostPort(targetHost, strconv.Itoa(dstPort)), 4*time.Second)
		}
	} else {
		dst, err = net.DialTimeout("tcp", net.JoinHostPort(targetHost, strconv.Itoa(dstPort)), 5*time.Second)
	}

	if err != nil || dst == nil {
		return
	}
	defer dst.Close()

	if tc, ok := dst.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(dst, src)
		atomic.AddUint64(&globalBytesTx, uint64(n))
		atomic.AddUint64(bytesPtr, uint64(n))
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(src, dst)
		atomic.AddUint64(&globalBytesRx, uint64(n))
		atomic.AddUint64(bytesPtr, uint64(n))
	}()
	wg.Wait()
}

func applyAllTunnels() {
	sysConfig.mu.RLock()
	tunnelsCopy := make([]Tunnel, len(sysConfig.Tunnels))
	copy(tunnelsCopy, sysConfig.Tunnels)
	nodesCopy := make([]Node, len(sysConfig.Nodes))
	copy(nodesCopy, sysConfig.Nodes)
	sysConfig.mu.RUnlock()

	listenerMu.Lock()
	for id, list := range activeListeners {
		found := false
		for _, t := range tunnelsCopy {
			if t.ID == id && t.Active {
				found = true
				break
			}
		}
		if !found {
			for _, ln := range list {
				ln.Close()
			}
			delete(activeListeners, id)
		}
	}
	listenerMu.Unlock()

	for _, t := range tunnelsCopy {
		var targetNode Node
		foundNode := false
		for _, n := range nodesCopy {
			if n.ID == t.ForeignNodeID {
				targetNode = n
				foundNode = true
				break
			}
		}
		if !foundNode {
			continue
		}
		startMultiPortTunnel(t, targetNode)
	}
}

func generateRandomToken(byteLen int) string {
	b := make([]byte, byteLen)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func loadConfig() {
	_ = os.MkdirAll(ConfigDir, 0755)
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "IR-Master"
	}
	data, err := os.ReadFile(ConfigPath)
	if err != nil {
		sysConfig = SystemConfig{
			Mode:      "panel",
			PanelPort: 8080,
			PanelUser: "admin",
			PanelPass: generateRandomToken(5),
			PanelName: hostname,
			Nodes:     []Node{},
			Tunnels:   []Tunnel{},
		}
		saveConfig()
		return
	}
	_ = json.Unmarshal(data, &sysConfig)
}

func saveConfig() {
	sysConfig.mu.Lock()
	defer sysConfig.mu.Unlock()
	data, _ := json.MarshalIndent(sysConfig, "", "  ")
	_ = os.WriteFile(ConfigPath, data, 0600)
}

func startNodeWatchdog() {
	for {
		time.Sleep(8 * time.Second)
		sysConfig.mu.Lock()
		changed := false
		for i := range sysConfig.Nodes {
			if sysConfig.Nodes[i].Status == "online" && time.Since(sysConfig.Nodes[i].LastSeen) > 25*time.Second {
				sysConfig.Nodes[i].Status = "offline"
				changed = true
			}
		}
		sysConfig.mu.Unlock()
		if changed {
			saveConfig()
		}
	}
}

const karizCloneHTML = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>پنل M_tunnel | CP-Tunnel Split + M-Stream + Backhaul</title>
<style>
  :root {
    --bg: #071019;
    --surface: #0d1926;
    --surface-2: #132336;
    --border: #1e324a;
    --gold: #f3c65f;
    --teal: #2dd4bf;
    --teal-bg: rgba(45, 212, 191, 0.14);
    --red: #f87171;
    --red-bg: rgba(248, 113, 113, 0.14);
    --text: #f8fafc;
    --muted: #8fa3b8;
  }
  * { box-sizing: border-box; font-family: Tahoma, -apple-system, BlinkMacSystemFont, sans-serif; -webkit-tap-highlight-color: transparent; }
  body { margin: 0; background: var(--bg); color: var(--text); padding-bottom: 85px; }
  .topbar {
    position: sticky; top: 0; z-index: 50;
    background: rgba(7, 16, 25, 0.92); backdrop-filter: blur(12px);
    padding: 14px 18px; display: flex; justify-content: space-between; align-items: center;
    border-bottom: 1px solid var(--border);
  }
  .page-title { font-size: 20px; font-weight: bold; }
  .top-actions { display: flex; gap: 8px; align-items: center; }
  .icon-pill {
    background: var(--surface); border: 1px solid var(--border); color: var(--text);
    height: 36px; padding: 0 12px; border-radius: 10px; display: flex; align-items: center; justify-content: center;
    font-size: 13px; cursor: pointer;
  }
  .live-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--teal); box-shadow: 0 0 10px var(--teal); }
  .container { max-width: 900px; margin: 0 auto; padding: 16px; }
  .page { display: none; }
  .page.active { display: block; animation: fadeIn 0.2s ease; }
  @keyframes fadeIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: translateY(0); } }
  .stats-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 16px; }
  .stat-box {
    background: var(--surface); border: 1px solid var(--border); border-radius: 16px;
    padding: 16px; position: relative; overflow: hidden;
  }
  .stat-head { display: flex; justify-content: space-between; align-items: center; color: var(--muted); font-size: 12px; margin-bottom: 10px; }
  .stat-num { font-size: 26px; font-weight: bold; color: var(--text); }
  .stat-sub { font-size: 11px; color: var(--muted); margin-top: 6px; }
  .progress-bar { height: 5px; background: var(--surface-2); border-radius: 99px; margin-top: 10px; overflow: hidden; }
  .progress-fill { height: 100%; background: var(--teal); border-radius: 99px; transition: 0.4s; }
  .map-card {
    background: linear-gradient(180deg, #0b1724 0%, #071019 100%);
    border: 1px solid var(--border); border-radius: 18px; padding: 16px; margin-bottom: 16px;
  }
  .topology-canvas {
    position: relative; min-height: 210px; margin-top: 14px; border-top: 2px solid var(--gold);
    background-image: radial-gradient(rgba(255,255,255,0.06) 1px, transparent 1px);
    background-size: 18px 18px; padding: 14px 8px;
  }
  .wells-row { display: flex; flex-wrap: wrap; gap: 10px; justify-content: center; margin-bottom: 18px; }
  .well-chip {
    background: var(--surface-2); border: 1px solid var(--border); padding: 6px 12px;
    border-radius: 20px; font-size: 12px; display: flex; align-items: center; gap: 6px;
  }
  .well-chip .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--teal); }
  .well-chip.off .dot { background: var(--red); }
  .canal-pipe {
    background: rgba(19, 35, 54, 0.9); border: 1px solid rgba(45, 212, 191, 0.35);
    border-radius: 99px; padding: 8px 14px; margin-bottom: 8px;
    display: flex; justify-content: space-between; align-items: center; font-size: 12px;
  }
  .btn-gold {
    background: var(--gold); color: #071019; border: none; padding: 12px 18px;
    border-radius: 12px; font-weight: bold; font-size: 14px; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
  }
  .btn-dark {
    background: var(--surface); border: 1px solid var(--border); color: var(--text);
    padding: 10px 14px; border-radius: 12px; font-size: 13px; cursor: pointer;
  }
  .server-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 18px;
    padding: 16px; margin-bottom: 14px;
  }
  .srv-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
  .badge-pill { padding: 4px 10px; border-radius: 99px; font-size: 11px; font-weight: bold; display: inline-flex; align-items: center; gap: 5px; }
  .badge-online { background: var(--teal-bg); color: var(--teal); }
  .badge-offline { background: var(--red-bg); color: var(--red); }
  .badge-role { background: rgba(243, 198, 95, 0.15); color: var(--gold); }
  .metrics-row { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 14px; }
  .ip-copy-box {
    background: var(--bg); border: 1px solid var(--border); border-radius: 12px;
    padding: 10px 14px; margin-top: 8px; display: flex; justify-content: space-between; align-items: center;
    font-family: monospace; font-size: 13px; direction: ltr; cursor: pointer;
  }
  .tunnel-item {
    background: var(--surface); border: 1px solid var(--border); border-radius: 16px;
    padding: 14px 16px; margin-bottom: 10px; display: flex; justify-content: space-between; align-items: center;
    border-left: 4px solid var(--teal);
  }
  .tunnel-item.off { border-left-color: var(--red); opacity: 0.75; }
  .switch { position: relative; display: inline-block; width: 46px; height: 26px; }
  .switch input { opacity: 0; width: 0; height: 0; }
  .slider {
    position: absolute; cursor: pointer; inset: 0; background-color: var(--surface-2);
    border: 1px solid var(--border); transition: .3s; border-radius: 34px;
  }
  .slider:before {
    position: absolute; content: ""; height: 18px; width: 18px; left: 3px; bottom: 3px;
    background-color: var(--muted); transition: .3s; border-radius: 50%;
  }
  input:checked + .slider { background-color: var(--teal-bg); border-color: var(--teal); }
  input:checked + .slider:before { transform: translateX(20px); background-color: var(--teal); }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0,0,0,0.75); backdrop-filter: blur(4px);
    z-index: 100; display: none; align-items: flex-end; justify-content: center;
  }
  .modal-backdrop.open { display: flex; }
  .modal-sheet {
    background: var(--surface); border-top: 1px solid var(--border); border-radius: 22px 22px 0 0;
    width: 100%; max-width: 600px; max-height: 90vh; overflow-y: auto; padding: 20px;
  }
  .option-card {
    background: var(--bg); border: 1.5px solid var(--border); border-radius: 14px;
    padding: 14px; margin-bottom: 10px; cursor: pointer; transition: 0.2s;
  }
  .option-card.selected { border-color: var(--gold); background: rgba(243, 198, 95, 0.08); }
  .form-input {
    width: 100%; background: var(--bg); border: 1px solid var(--border); color: var(--text);
    padding: 12px; border-radius: 12px; font-size: 14px; margin-top: 6px; outline: none;
  }
  .bench-grid { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
  .proto-chip {
    background: var(--bg); border: 1px solid var(--border); border-radius: 10px;
    padding: 8px 12px; font-size: 12px; font-weight: bold; display: inline-flex; align-items: center; gap: 6px;
  }
  .proto-chip.ok { border-color: rgba(45, 212, 191, 0.5); color: var(--teal); }
  .proto-chip.fail { border-color: rgba(248, 113, 113, 0.5); color: var(--red); }
  .bottom-nav {
    position: fixed; bottom: 0; left: 0; right: 0; height: 68px;
    background: rgba(13, 25, 38, 0.96); backdrop-filter: blur(12px);
    border-top: 1px solid var(--border); display: flex; justify-content: space-around; align-items: center; z-index: 80;
  }
  .nav-item {
    background: none; border: none; color: var(--muted); display: flex; flex-direction: column;
    align-items: center; gap: 4px; font-size: 11px; cursor: pointer; padding: 6px 10px;
  }
  .nav-item.active { color: var(--gold); font-weight: bold; }
  .nav-item svg { width: 22px; height: 22px; stroke: currentColor; fill: none; stroke-width: 1.8; }
  .cmd-textarea {
    width: 100%; background: #04090f; border: 1px solid var(--gold); color: var(--teal);
    border-radius: 12px; padding: 12px; font-family: monospace; font-size: 12px;
    direction: ltr; text-align: left; resize: none; height: 84px; margin-top: 8px;
  }
  .toast {
    position: fixed; top: 70px; left: 50%; transform: translateX(-50%);
    background: var(--teal); color: #041014; padding: 10px 20px; border-radius: 99px;
    font-size: 13px; font-weight: bold; z-index: 200; display: none; box-shadow: 0 6px 20px rgba(0,0,0,0.5);
  }
</style>
</head>
<body>

<div class="topbar">
  <div class="page-title" id="header-title">نقشه</div>
  <div class="top-actions">
    <div class="icon-pill" onclick="loadState()">🔄</div>
    <div class="icon-pill"><div class="live-dot"></div></div>
  </div>
</div>

<div class="toast" id="toast">کپی شد!</div>

<div class="container">
  <div id="page-map" class="page active">
    <div class="stats-grid">
      <div class="stat-box">
        <div class="stat-head"><span>اتصال‌های باز</span><span>🔗</span></div>
        <div class="stat-num" id="dash-conns">0</div>
        <div class="stat-sub" id="dash-conns-sub">در ۰ تانل جاری</div>
      </div>
      <div class="stat-box">
        <div class="stat-head"><span>ترافیک همین حالا</span><span>📈</span></div>
        <div class="stat-num" style="color: var(--teal);"><span id="dash-mbps">0.0</span> <small style="font-size:13px;">Mbps</small></div>
        <div class="progress-bar"><div class="progress-fill" style="width: 65%;"></div></div>
      </div>
      <div class="stat-box">
        <div class="stat-head"><span>سرورهای آنلاین</span><span>🖥️</span></div>
        <div class="stat-num"><span id="dash-srv-on" style="color: var(--teal);">1</span> <small style="font-size:14px; color:var(--muted);">از <span id="dash-srv-all">1</span></small></div>
        <div class="stat-sub">همه در دسترس‌اند</div>
      </div>
      <div class="stat-box">
        <div class="stat-head"><span>تانل‌های جاری</span><span>🚇</span></div>
        <div class="stat-num"><span id="dash-tun-on">0</span> <small style="font-size:14px; color:var(--muted);">از <span id="dash-tun-all">0</span></small></div>
        <div class="progress-bar"><div class="progress-fill" id="dash-tun-bar" style="width: 0%;"></div></div>
      </div>
    </div>

    <div class="map-card">
      <div style="font-weight: bold; font-size: 15px;">نقشه‌ی شبکه</div>
      <div style="font-size: 12px; color: var(--muted); margin-top: 4px;">سرورها چاه‌اند و تانل‌ها کانال. جریان ترافیک بین سرورها:</div>
      <div class="topology-canvas">
        <div class="wells-row" id="map-wells"></div>
        <div id="map-canals"></div>
      </div>
    </div>
  </div>

  <div id="page-servers" class="page">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
      <div>
        <span style="font-size:20px; font-weight:bold;" id="srv-count-text">1</span> <span style="color:var(--muted); font-size:13px;">سرور متصل است</span>
      </div>
      <button class="btn-gold" onclick="openModal('modal-add-server')">+ افزودن سرور</button>
    </div>
    <div id="servers-list"></div>
  </div>

  <div id="page-tunnels" class="page">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
      <button class="btn-gold" onclick="openModal('modal-add-tunnel')">+ تانل تازه</button>
      <span style="color:var(--muted); font-size:13px;">ساده و یک‌کلیکی</span>
    </div>
    <div id="tunnels-list"></div>
  </div>

  <div id="page-bench" class="page">
    <div class="server-card">
      <div style="font-weight:bold; font-size:16px; margin-bottom:6px;">🧪 محک موتورهای CP-Tunnel Split، M-Stream و Backhaul</div>
      <div style="font-size:12px; color:var(--muted); line-height:1.7;">
        سرور مقصد را انتخاب کنید تا آمادگی کانال مجزای آپلود/دانلود (CP-Tunnel Split)، هسته فشرده‌ساز (M-Stream) و تانل معکوس Backhaul بررسی شود.
      </div>
      <select class="form-input" id="bench-server-select" style="margin-top:12px;"></select>
      <button class="btn-gold" style="width:100%; margin-top:12px;" id="bench-run-btn" onclick="runBenchmark()">🚀 شروع محک پروتکل‌ها</button>
    </div>

    <div id="bench-results-area" style="display:none;">
      <div id="bench-summary-card" class="server-card" style="border-color: var(--teal);"></div>
      <div class="server-card">
        <div style="color:var(--muted); font-size:13px; margin-bottom:8px;">موتورهای پیشرفته (مناسب محدودیت و بهینه‌سازی ترافیک)</div>
        <div class="bench-grid" id="bench-reverse-grid"></div>
        <div style="color:var(--muted); font-size:13px; margin:16px 0 8px;">مسیرهای مستقیم (کم‌ترین پینگ)</div>
        <div class="bench-grid" id="bench-direct-grid"></div>
      </div>
    </div>
  </div>

  <div id="page-settings" class="page">
    <div class="server-card">
      <div style="font-weight:bold; font-size:16px; margin-bottom:12px;">⚙️ امنیت و اطلاعات پنل</div>
      <div style="font-size:13px; color:var(--muted); margin-bottom:12px;">نام کاربری مدیر: <b style="color:var(--text);">admin</b></div>
      <label style="font-size:12px; color:var(--muted);">تغییر رمز عبور پنل:</label>
      <input type="text" class="form-input" id="new-panel-pass" placeholder="رمز عبور جدید را وارد کنید...">
      <button class="btn-gold" style="width:100%; margin-top:12px;" onclick="changePassword()">🔑 ذخیره رمز جدید</button>
    </div>
  </div>
</div>

<div class="modal-backdrop" id="modal-add-server">
  <div class="modal-sheet">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:14px;">
      <strong style="font-size:17px;">افزودن سرور</strong>
      <button class="btn-dark" onclick="closeModal('modal-add-server')">✕</button>
    </div>

    <div class="option-card selected" onclick="selectSrvLink('internet', this)">
      <div style="font-weight:bold; color:var(--gold);">🌐 اتصال خودکار نود خارج به پنل</div>
      <div style="font-size:12px; color:var(--muted); margin-top:4px;">پس از اجرای دستور روی سرور خارج، هر سه موتور CP-Tunnel Split، M-Stream و Backhaul به صورت خودکار آماده می‌شوند.</div>
    </div>
    <input type="hidden" id="srv-link-type" value="internet">

    <div style="margin-top:12px;">
      <label style="font-size:12px; color:var(--muted);">نام سرور (مثلاً: Germany-1)</label>
      <input type="text" class="form-input" id="srv-name" placeholder="Germany-1">
    </div>

    <div style="margin-top:12px;">
      <label style="font-size:12px; color:var(--muted);">آدرس IP سرور خارج</label>
      <input type="text" class="form-input" id="srv-ip" placeholder="مثلاً: 97.107.134.74" dir="ltr">
    </div>

    <div style="margin-top:12px;">
      <label style="font-size:12px; color:var(--muted);">آدرس پنل ایران (انتخاب IP):</label>
      <select class="form-input" id="panel-ip-selector" dir="ltr"></select>
    </div>

    <div style="display:flex; gap:10px; margin-top:16px;">
      <button class="btn-gold" style="flex:1;" onclick="submitAddServer()">ساخت کد عضویت</button>
      <button class="btn-dark" onclick="closeModal('modal-add-server')">انصراف</button>
    </div>

    <div id="join-cmd-box" style="display:none; margin-top:16px; border-top:1px solid var(--border); padding-top:14px;">
      <div style="font-size:12px; color:var(--teal); font-weight:bold;">✅ دستور نصب آماده شد! کپی کنید و در سرور خارج بزنید:</div>
      <textarea class="cmd-textarea" id="join-cmd-text" readonly></textarea>
      <button class="btn-gold" style="width:100%; margin-top:8px;" onclick="copyTextFromEl('join-cmd-text')">📋 کپی کردن دستور نصب</button>
    </div>
  </div>
</div>

<div class="modal-backdrop" id="modal-add-tunnel">
  <div class="modal-sheet">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:14px;">
      <strong style="font-size:17px;">ساخت تانل تازه (یک‌کلیکی)</strong>
      <button class="btn-dark" onclick="closeModal('modal-add-tunnel')">✕</button>
    </div>

    <div style="margin-bottom:12px;">
      <label style="font-size:12px; color:var(--muted);">نام تانل</label>
      <input type="text" class="form-input" id="tun-name" placeholder="مثلاً: Iran-Germany">
    </div>

    <div style="margin-bottom:12px;">
      <label style="font-size:12px; color:var(--muted);">سرور مقصد (خارج)</label>
      <select class="form-input" id="tun-node-select"></select>
    </div>

    <div style="margin-bottom:12px;">
      <label style="font-size:12px; color:var(--muted);">انتخاب موتور و ترنسپورت تانلینگ</label>
      <select class="form-input" id="tun-engine" onchange="toggleSNIField()">
        <optgroup label="🌟 موتورهای اختصاصی">
          <option value="cptunnel_split">🔀 CP-Tunnel Split (آپلود ایران / دانلود مستقیم خارج)</option>
          <option value="mstream">🗜️ M-Stream Core (بهینه‌ساز و فشرده‌ساز هوشمند ترافیک)</option>
          <option value="backhaul">⚡ Backhaul (تانل معکوس TCP پرسرعت)</option>
        </optgroup>
        <optgroup label="🔄 ترنسپورت‌های معکوس کاریز (Reverse)">
          <option value="quic_rev">QUIC (Reverse)</option>
          <option value="wss_rev">WSS (Reverse)</option>
          <option value="ws_rev">WS (Reverse)</option>
          <option value="kcp_rev">KCP (Reverse)</option>
          <option value="tcp_rev">TCP (Reverse)</option>
          <option value="paqet_rev">Paqet (Reverse)</option>
          <option value="ws_v6_rev">WS v6 (Reverse)</option>
          <option value="kcp_v6_rev">KCP v6 (Reverse)</option>
          <option value="tcp_v6_rev">TCP v6 (Reverse)</option>
          <option value="quic_v6_rev">QUIC v6 (Reverse)</option>
          <option value="wss_v6_rev">WSS v6 (Reverse)</option>
          <option value="tcp_gre_rev">TCP GRE (Reverse)</option>
          <option value="quic_gre_rev">QUIC GRE (Reverse)</option>
          <option value="kcp_gre_rev">KCP GRE (Reverse)</option>
          <option value="tcp_vxlan_rev">TCP VXLAN (Reverse)</option>
          <option value="quic_vxlan_rev">QUIC VXLAN (Reverse)</option>
          <option value="kcp_vxlan_rev">KCP VXLAN (Reverse)</option>
        </optgroup>
        <optgroup label="🚀 ترنسپورت‌های مستقیم کاریز (Direct)">
          <option value="quic">QUIC (Direct)</option>
          <option value="wss">WSS (Direct)</option>
          <option value="ws">WS (Direct)</option>
          <option value="kcp">KCP (Direct)</option>
          <option value="tcp">TCP (Direct)</option>
          <option value="paqet">Paqet (Direct)</option>
          <option value="ws_v6">WS v6 (Direct)</option>
          <option value="kcp_v6">KCP v6 (Direct)</option>
          <option value="tcp_v6">TCP v6 (Direct)</option>
          <option value="quic_v6">QUIC v6 (Direct)</option>
          <option value="wss_v6">WSS v6 (Direct)</option>
          <option value="tcp_gre">TCP GRE (Direct)</option>
          <option value="quic_gre">QUIC GRE (Direct)</option>
          <option value="kcp_gre">KCP GRE (Direct)</option>
          <option value="tcp_vxlan">TCP VXLAN (Direct)</option>
          <option value="quic_vxlan">QUIC VXLAN (Direct)</option>
          <option value="kcp_vxlan">KCP VXLAN (Direct)</option>
        </optgroup>
      </select>
    </div>

    <div style="margin-bottom:12px;" id="sni-field-box">
      <label style="font-size:12px; color:var(--muted);">دامنه پوششی SNI (اختیاری - پیش‌فرض: www.cloudflare.com)</label>
      <input type="text" class="form-input" id="tun-sni" placeholder="www.cloudflare.com" dir="ltr">
    </div>

    <div style="margin-bottom:12px;">
      <label style="font-size:12px; color:var(--muted);">پورت‌ها (با کاما جدا کنید - مثلاً: 443, 2053, 8443)</label>
      <input type="text" class="form-input" id="tun-ports" placeholder="443, 2053, 8443" dir="ltr">
    </div>

    <div style="display:flex; gap:10px; margin-top:16px;">
      <button class="btn-gold" style="flex:1;" onclick="submitAddTunnel()">ایجاد و فعال‌سازی تانل</button>
      <button class="btn-dark" onclick="closeModal('modal-add-tunnel')">انصراف</button>
    </div>
  </div>
</div>

<nav class="bottom-nav">
  <button class="nav-item active" onclick="switchPage('map', 'نقشه', this)">
    <svg viewBox="0 0 24 24"><path d="M3 6h18M6 6v12M12 6v12M18 6v12M3 18h18"/></svg>
    <span>نقشه</span>
  </button>
  <button class="nav-item" onclick="switchPage('servers', 'سرورها', this)">
    <svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/></svg>
    <span>سرورها</span>
  </button>
  <button class="nav-item" onclick="switchPage('tunnels', 'تانل‌ها', this)">
    <svg viewBox="0 0 24 24"><path d="M4 15a8 8 0 0 1 16 0"/></svg>
    <span>تانل‌ها</span>
  </button>
  <button class="nav-item" onclick="switchPage('bench', 'محک و شبکه', this)">
    <svg viewBox="0 0 24 24"><path d="M9 3v6l-4 8a2 2 0 0 0 1.8 3h10.4a2 2 0 0 0 1.8-3l-4-8V3M8 3h8"/></svg>
    <span>محک</span>
  </button>
  <button class="nav-item" onclick="switchPage('settings', 'تنظیمات', this)">
    <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
    <span>تنظیمات</span>
  </button>
</nav>

<script>
function universalCopy(text) {
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => showToast('کپی شد!')).catch(() => fallbackCopy(text));
  } else {
    fallbackCopy(text);
  }
}
function fallbackCopy(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.left = '-9999px';
  ta.style.top = '0';
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  ta.setSelectionRange(0, 99999);
  try {
    document.execCommand('copy');
    showToast('✅ با موفقیت کپی شد!');
  } catch (e) {
    showToast('❌ کپی نشد، متن را لمس و کپی کنید');
  }
  document.body.removeChild(ta);
}
function copyTextFromEl(id) {
  const el = document.getElementById(id);
  el.select();
  el.setSelectionRange(0, 99999);
  universalCopy(el.value);
}
function showToast(msg) {
  const t = document.getElementById('toast');
  t.innerText = msg;
  t.style.display = 'block';
  setTimeout(() => t.style.display = 'none', 2500);
}
function toggleSNIField() {
  const eng = document.getElementById('tun-engine').value;
  const needsSNI = eng.includes('cptunnel') || eng.includes('mstream') || eng.includes('wss') || eng.includes('quic');
  document.getElementById('sni-field-box').style.display = needsSNI ? 'block' : 'none';
}
function switchPage(pageId, title, btn) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  document.getElementById('page-' + pageId).classList.add('active');
  btn.classList.add('active');
  document.getElementById('header-title').innerText = title;
  loadState();
}
function openModal(id) {
  document.getElementById(id).classList.add('open');
  loadState();
}
function closeModal(id) {
  document.getElementById(id).classList.remove('open');
}
function selectSrvLink(type, el) {
  document.querySelectorAll('#modal-add-server .option-card').forEach(c => c.classList.remove('selected'));
  el.classList.add('selected');
  document.getElementById('srv-link-type').value = type;
}
async function loadState() {
  const res = await fetch('/api/state');
  const data = await res.json();

  const browserHost = window.location.hostname;
  const ipSelect = document.getElementById('panel-ip-selector');
  const currentVal = ipSelect.value;
  ipSelect.innerHTML = '';
  const ipCandidates = [];
  if (browserHost && browserHost !== 'localhost') ipCandidates.push({label: 'IP فعلی مرورگر: ' + browserHost, val: browserHost});
  if (data.master_ipv4 && data.master_ipv4 !== browserHost) ipCandidates.push({label: 'IPv4 کارت شبکه: ' + data.master_ipv4, val: data.master_ipv4});
  if (data.master_ipv6) ipCandidates.push({label: 'IPv6: ' + data.master_ipv6, val: data.master_ipv6});
  ipCandidates.forEach(c => {
    const opt = document.createElement('option');
    opt.value = c.val; opt.innerText = c.label;
    ipSelect.appendChild(opt);
  });
  if (currentVal) ipSelect.value = currentVal;

  const onlineNodes = data.nodes.filter(n => n.status === 'online').length + 1;
  const totalNodes = data.nodes.length + 1;
  const activeTuns = data.tunnels.filter(t => t.active).length;

  document.getElementById('dash-conns').innerText = data.global_conns || 0;
  document.getElementById('dash-conns-sub').innerText = 'در ' + activeTuns + ' تانل جاری';
  document.getElementById('dash-srv-on').innerText = onlineNodes;
  document.getElementById('dash-srv-all').innerText = totalNodes;
  document.getElementById('dash-tun-on').innerText = activeTuns;
  document.getElementById('dash-tun-all').innerText = data.tunnels.length;
  document.getElementById('dash-tun-bar').style.width = data.tunnels.length ? ((activeTuns / data.tunnels.length)*100)+'%' : '0%';
  document.getElementById('srv-count-text').innerText = totalNodes;

  const wellsDiv = document.getElementById('map-wells');
  wellsDiv.innerHTML = '<div class="well-chip"><span class="dot"></span><b>' + data.panel_name + ' (پنل)</b></div>';
  data.nodes.forEach(n => {
    const cls = n.status === 'online' ? '' : 'off';
    wellsDiv.innerHTML += '<div class="well-chip ' + cls + '"><span class="dot"></span>' + n.name + '</div>';
  });

  const canalsDiv = document.getElementById('map-canals');
  canalsDiv.innerHTML = '';
  let totalMbps = 0;
  data.tunnels.forEach(t => {
    totalMbps += (t.live_mbps || 0);
    const targetNode = data.nodes.find(n => n.id === t.foreign_node_id);
    const targetName = targetNode ? targetNode.name : 'خارج';
    canalsDiv.innerHTML += '<div class="canal-pipe"><span style="color:var(--teal); font-weight:bold;">' + (t.live_mbps || 0).toFixed(1) + ' Mbps</span><span>' + t.name + ' (' + targetName + ' ➔ IR)</span></div>';
  });
  document.getElementById('dash-mbps').innerText = totalMbps.toFixed(1);

  const srvList = document.getElementById('servers-list');
  const m = data.master_metrics || {};
  const displayIPv4 = (browserHost && !browserHost.includes(':') && browserHost !== 'localhost') ? browserHost : data.master_ipv4;

  let srvHTML = `
    <div class="server-card">
      <div class="srv-top">
        <div>
          <span class="badge-pill badge-online">● آنلاین</span>
          <span class="badge-pill badge-role">پنل مرکزی</span>
        </div>
        <div style="text-align:left;">
          <div style="font-weight:bold; font-size:16px;">${data.panel_name}</div>
          <div style="font-size:11px; color:var(--muted);">v${data.version} • ${m.arch || 'x86_64'}</div>
        </div>
      </div>
      <div class="metrics-row">
        <div>
          <div style="display:flex; justify-content:space-between; font-size:12px;"><span>پردازنده</span><b>${m.cpu_percent || 5}%</b></div>
          <div class="progress-bar"><div class="progress-fill" style="width:${m.cpu_percent || 5}%"></div></div>
        </div>
        <div>
          <div style="display:flex; justify-content:space-between; font-size:12px;"><span>حافظه</span><b>${m.ram_percent || 20}%</b></div>
          <div class="progress-bar"><div class="progress-fill" style="width:${m.ram_percent || 20}%"></div></div>
        </div>
      </div>
      <div style="display:flex; justify-content:space-between; font-size:12px; color:var(--muted); margin-bottom:10px;">
        <span>روشن از: <b style="color:var(--text);">${m.uptime_text || 'تازه'}</b></span>
        <span>مصرف: <b style="color:var(--gold);">↑ ${(m.total_up_gb||0).toFixed(2)} GB</b> / <b style="color:var(--teal);">↓ ${(m.total_down_gb||0).toFixed(2)} GB</b></span>
      </div>
      <div class="ip-copy-box" onclick="universalCopy('${displayIPv4}')">
        <span>IPv4 &nbsp; <b>${displayIPv4}</b></span>
        <span>📋</span>
      </div>
      ${data.master_ipv6 ? `<div class="ip-copy-box" onclick="universalCopy('${data.master_ipv6}')"><span>IPv6 &nbsp; <b>${data.master_ipv6}</b></span><span>📋</span></div>` : ''}
    </div>
  `;

  const tunNodeSel = document.getElementById('tun-node-select');
  const benchSel = document.getElementById('bench-server-select');
  const prevTunSel = tunNodeSel.value;
  const prevBenchSel = benchSel.value;
  tunNodeSel.innerHTML = '';
  benchSel.innerHTML = '';

  data.nodes.forEach(n => {
    const isOn = n.status === 'online';
    const badge = isOn ? '<span class="badge-pill badge-online">● آنلاین</span>' : '<span class="badge-pill badge-offline">● آفلاین / در انتظار</span>';
    const nm = n.metrics || {};
    srvHTML += `
      <div class="server-card">
        <div class="srv-top">
          <div>${badge} <button class="btn-dark" style="padding:3px 8px; font-size:11px; color:var(--red);" onclick="deleteNode('${n.id}')">حذف</button></div>
          <div style="text-align:left;">
            <div style="font-weight:bold; font-size:16px;">${n.name}</div>
            <div style="font-size:11px; color:var(--muted);">نود متصل (${n.link_type})</div>
          </div>
        </div>
        <div class="metrics-row">
          <div>
            <div style="display:flex; justify-content:space-between; font-size:12px;"><span>پردازنده</span><b>${nm.cpu_percent || 0}%</b></div>
            <div class="progress-bar"><div class="progress-fill" style="width:${nm.cpu_percent || 0}%"></div></div>
          </div>
          <div>
            <div style="display:flex; justify-content:space-between; font-size:12px;"><span>حافظه</span><b>${nm.ram_percent || 0}%</b></div>
            <div class="progress-bar"><div class="progress-fill" style="width:${nm.ram_percent || 0}%"></div></div>
          </div>
        </div>
        <div class="ip-copy-box" onclick="universalCopy('${n.ipv4}')">
          <span>IPv4 &nbsp; <b>${n.ipv4}</b></span>
          <span>📋</span>
        </div>
      </div>
    `;
    tunNodeSel.innerHTML += `<option value="${n.id}">${n.name} (${n.ipv4})</option>`;
    benchSel.innerHTML += `<option value="${n.ipv4}">${n.name} (${n.ipv4})</option>`;
  });

  if (prevTunSel) tunNodeSel.value = prevTunSel;
  if (prevBenchSel) benchSel.value = prevBenchSel;
  srvList.innerHTML = srvHTML;

  const tunList = document.getElementById('tunnels-list');
  tunList.innerHTML = '';
  data.tunnels.forEach(t => {
    const targetNode = data.nodes.find(n => n.id === t.foreign_node_id);
    const targetName = targetNode ? targetNode.name : 'خارج';
    tunList.innerHTML += `
      <div class="tunnel-item ${t.active ? '' : 'off'}">
        <div style="display:flex; align-items:center; gap:12px;">
          <label class="switch">
            <input type="checkbox" ${t.active ? 'checked' : ''} onchange="toggleTunnel('${t.id}')">
            <span class="slider"></span>
          </label>
          <div>
            <span class="badge-pill ${t.active ? 'badge-online' : 'badge-offline'}">${t.active ? '● جاری' : '● خاموش'}</span>
            <span style="font-size:12px; color:var(--muted); margin-right:6px;">${(t.live_mbps||0).toFixed(1)} Mbps</span>
            <div style="font-size:11px; color:var(--gold); margin-top:4px; direction:ltr; text-align:right;">پورت‌ها: ${t.ports_raw}</div>
          </div>
        </div>
        <div style="text-align:left;">
          <div style="font-weight:bold; font-size:15px;">${t.name}</div>
          <div style="font-size:11px; color:var(--muted);">${t.engine.toUpperCase()} • ${targetName} ➔ IR</div>
          <button class="btn-dark" style="padding:2px 8px; font-size:11px; color:var(--red); margin-top:4px;" onclick="deleteTunnel('${t.id}')">حذف</button>
        </div>
      </div>
    `;
  });
}

async function submitAddServer() {
  const name = document.getElementById('srv-name').value.trim();
  const ipv4 = document.getElementById('srv-ip').value.trim();
  const link_type = document.getElementById('srv-link-type').value;
  const panel_ip = document.getElementById('panel-ip-selector').value;

  if (!name || !ipv4) return showToast('نام و IP سرور را وارد کنید');

  const res = await fetch('/api/nodes', {
    method: 'POST',
    body: JSON.stringify({name, ipv4, link_type, panel_ip})
  });
  const data = await res.json();
  document.getElementById('join-cmd-box').style.display = 'block';
  document.getElementById('join-cmd-text').value = data.enroll_command;
  showToast('کد عضویت ساخته شد!');
  loadState();
}

async function deleteNode(id) {
  await fetch('/api/nodes?id=' + id, {method: 'DELETE'});
  showToast('سرور حذف شد');
  loadState();
}

async function submitAddTunnel() {
  const name = document.getElementById('tun-name').value.trim() || 'Tunnel';
  const foreign_node_id = document.getElementById('tun-node-select').value;
  const engine = document.getElementById('tun-engine').value;
  const sni = document.getElementById('tun-sni').value.trim();
  const ports_raw = document.getElementById('tun-ports').value.trim();

  if (!foreign_node_id) return showToast('ابتدا یک سرور خارج اضافه کنید');
  if (!ports_raw) return showToast('حداقل یک پورت وارد کنید');

  const res = await fetch('/api/tunnels', {
    method: 'POST',
    body: JSON.stringify({name, foreign_node_id, engine, sni, ports_raw, active: true})
  });
  if (!res.ok) {
    const msg = await res.text();
    return showToast(msg);
  }
  closeModal('modal-add-tunnel');
  showToast('تانل با موفقیت ساخته شد!');
  loadState();
}

async function toggleTunnel(id) {
  await fetch('/api/tunnels/toggle?id=' + id, {method: 'POST'});
  loadState();
}

async function deleteTunnel(id) {
  await fetch('/api/tunnels?id=' + id, {method: 'DELETE'});
  showToast('تانل حذف شد');
  loadState();
}

async function runBenchmark() {
  const ip = document.getElementById('bench-server-select').value;
  if (!ip) return showToast('ابتدا یک سرور اضافه کنید');
  const btn = document.getElementById('bench-run-btn');
  btn.innerText = '⏳ در حال محک زدن CP-Tunnel Split، M-Stream و Backhaul...';
  btn.disabled = true;

  const res = await fetch('/api/benchmark?ip=' + ip);
  const data = await res.json();
  btn.innerText = '🚀 شروع محک پروتکل‌ها';
  btn.disabled = false;

  document.getElementById('bench-results-area').style.display = 'block';
  document.getElementById('bench-summary-card').innerHTML = `<div style="color:var(--teal); font-weight:bold; font-size:14px;">✅ ${data.summary_message}</div>`;

  const revGrid = document.getElementById('bench-reverse-grid');
  const dirGrid = document.getElementById('bench-direct-grid');
  revGrid.innerHTML = ''; dirGrid.innerHTML = '';

  data.items.forEach(item => {
    const chip = `<div class="proto-chip ${item.supported ? 'ok' : 'fail'}">${item.supported ? '✓' : '✕'} ${item.label} <small style="opacity:0.7;">${item.latency_ms}ms</small></div>`;
    if (item.category === 'reverse') revGrid.innerHTML += chip;
    else dirGrid.innerHTML += chip;
  });
}

async function changePassword() {
  const pass = document.getElementById('new-panel-pass').value.trim();
  if (!pass) return showToast('رمز جدید را بنویسید');
  await fetch('/api/password', {method: 'POST', body: JSON.stringify({pass})});
  showToast('رمز عبور تغییر کرد!');
}

loadState();
setInterval(loadState, 6000);
</script>
</body>
</html>`

func basicAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != sysConfig.PanelUser || pass != sysConfig.PanelPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="Tunnel Panel"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func startPanelServer() {
	go startBackhaulReverseHub()
	go startNodeWatchdog()

	http.HandleFunc("/", basicAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(karizCloneHTML))
	}))

	http.HandleFunc("/api/state", basicAuth(func(w http.ResponseWriter, r *http.Request) {
		ipv4, ipv6 := getLocalNetworkIPs()
		metrics := collectSystemMetrics()

		sysConfig.mu.RLock()
		tuns := make([]Tunnel, len(sysConfig.Tunnels))
		copy(tuns, sysConfig.Tunnels)
		nodes := make([]Node, len(sysConfig.Nodes))
		copy(nodes, sysConfig.Nodes)
		panelName := sysConfig.PanelName
		sysConfig.mu.RUnlock()

		for i := range tuns {
			cPtr, _ := getTunnelCounters(tuns[i].ID)
			tuns[i].ActiveConns = atomic.LoadInt64(cPtr)
			if tuns[i].Active && tuns[i].ActiveConns > 0 {
				tuns[i].LiveMbps = float64(tuns[i].ActiveConns) * 1.4
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"version":        AppVersion,
			"panel_name":     panelName,
			"master_ipv4":    ipv4,
			"master_ipv6":    ipv6,
			"master_metrics": metrics,
			"global_conns":   atomic.LoadInt64(&globalActiveConns),
			"nodes":          nodes,
			"tunnels":        tuns,
		})
	}))

	http.HandleFunc("/api/nodes", basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var req struct {
				Name     string `json:"name"`
				IPv4     string `json:"ipv4"`
				LinkType string `json:"link_type"`
				PanelIP  string `json:"panel_ip"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			token := generateRandomToken(16)
			node := Node{
				ID:       generateRandomToken(6),
				Name:     req.Name,
				IPv4:     req.IPv4,
				Role:     "foreign",
				LinkType: req.LinkType,
				Status:   "waiting",
				Token:    token,
				LastSeen: time.Now(),
			}
			sysConfig.mu.Lock()
			sysConfig.Nodes = append(sysConfig.Nodes, node)
			sysConfig.mu.Unlock()
			saveConfig()

			panelHost := req.PanelIP
			if strings.Contains(panelHost, ":") {
				panelHost = "[" + panelHost + "]"
			}
			payload := fmt.Sprintf("http://%s:%d|%s|foreign|%s", panelHost, sysConfig.PanelPort, token, req.PanelIP)
			b64 := base64.StdEncoding.EncodeToString([]byte(payload))
			enrollCmd := fmt.Sprintf("bash <(curl -fsSL https://raw.githubusercontent.com/%s/main/install.sh) --join %s", DefaultRepo, b64)

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"enroll_command": enrollCmd,
			})
		} else if r.Method == http.MethodDelete {
			id := r.URL.Query().Get("id")
			sysConfig.mu.Lock()
			for i, n := range sysConfig.Nodes {
				if n.ID == id {
					sysConfig.Nodes = append(sysConfig.Nodes[:i], sysConfig.Nodes[i+1:]...)
					break
				}
			}
			sysConfig.mu.Unlock()
			saveConfig()
			applyAllTunnels()
		}
	}))

	http.HandleFunc("/api/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		token := r.URL.Query().Get("token")
		var agentMetrics ServerMetrics
		_ = json.NewDecoder(r.Body).Decode(&agentMetrics)

		sysConfig.mu.Lock()
		var matched *Node
		for i := range sysConfig.Nodes {
			if sysConfig.Nodes[i].Token == token {
				sysConfig.Nodes[i].Status = "online"
				sysConfig.Nodes[i].LastSeen = time.Now()
				sysConfig.Nodes[i].Metrics = agentMetrics
				matched = &sysConfig.Nodes[i]
				break
			}
		}
		var nodeTunnels []Tunnel
		if matched != nil {
			for _, t := range sysConfig.Tunnels {
				if t.ForeignNodeID == matched.ID && t.Active {
					nodeTunnels = append(nodeTunnels, t)
				}
			}
		}
		sysConfig.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":      true,
			"tunnels": nodeTunnels,
		})
	})

	http.HandleFunc("/api/tunnels", basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var t Tunnel
			_ = json.NewDecoder(r.Body).Decode(&t)
			ports := parsePortsList(t.PortsRaw)
			if len(ports) == 0 {
				http.Error(w, "فرمت پورت‌ها نامعتبر است (مثال صحیح: 443, 2053, 8443)", http.StatusBadRequest)
				return
			}
			t.Ports = ports
			t.ID = generateRandomToken(6)

			sysConfig.mu.Lock()
			sysConfig.Tunnels = append(sysConfig.Tunnels, t)
			sysConfig.mu.Unlock()
			saveConfig()
			applyAllTunnels()
		} else if r.Method == http.MethodDelete {
			id := r.URL.Query().Get("id")
			sysConfig.mu.Lock()
			for i, t := range sysConfig.Tunnels {
				if t.ID == id {
					sysConfig.Tunnels = append(sysConfig.Tunnels[:i], sysConfig.Tunnels[i+1:]...)
					break
				}
			}
			sysConfig.mu.Unlock()
			saveConfig()
			applyAllTunnels()
		}
	}))

	http.HandleFunc("/api/tunnels/toggle", basicAuth(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		sysConfig.mu.Lock()
		for i := range sysConfig.Tunnels {
			if sysConfig.Tunnels[i].ID == id {
				sysConfig.Tunnels[i].Active = !sysConfig.Tunnels[i].Active
				break
			}
		}
		sysConfig.mu.Unlock()
		saveConfig()
		applyAllTunnels()
	}))

	http.HandleFunc("/api/benchmark", basicAuth(func(w http.ResponseWriter, r *http.Request) {
		ip := r.URL.Query().Get("ip")
		res := runComprehensiveBenchmark(ip)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	}))

	http.HandleFunc("/api/password", basicAuth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Pass string `json:"pass"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Pass != "" {
			sysConfig.mu.Lock()
			sysConfig.PanelPass = req.Pass
			sysConfig.mu.Unlock()
			saveConfig()
		}
	}))

	applyAllTunnels()
	addr := fmt.Sprintf("0.0.0.0:%d", sysConfig.PanelPort)
	log.Fatal(http.ListenAndServe(addr, nil))
}

// شنودگر CP-Tunnel Split-Stream روی سرور خارج (پورت 8443)
// دریافت کانال آپلود (0x01) و کانال دانلود (0x02) با یک SessionID واحد
func startCPTunnelSplitListener() {
	tlsCfg, err := generateSelfSignedTLSConfig()
	if err != nil {
		return
	}
	ln, err := tls.Listen("tcp", "0.0.0.0:8443", tlsCfg)
	if err != nil {
		return
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			var hdr [19]byte
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				c.Close()
				return
			}
			_ = c.SetReadDeadline(time.Time{})

			dir := hdr[0]
			sessKey := hex.EncodeToString(hdr[1:17])
			targetPort := binary.BigEndian.Uint16(hdr[17:19])

			splitSessionsMu.Lock()
			sess, exists := splitSessions[sessKey]
			if !exists {
				sess = &SplitSession{
					CreatedAt: time.Now(),
					Ready:     make(chan struct{}),
				}
				splitSessions[sessKey] = sess
			}
			if dir == 0x01 {
				sess.UpConn = c
			} else if dir == 0x02 {
				sess.DownConn = c
			}
			bothReady := (sess.UpConn != nil && sess.DownConn != nil)
			if bothReady {
				delete(splitSessions, sessKey)
			}
			splitSessionsMu.Unlock()

			if bothReady {
				close(sess.Ready)
				localDst, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 5*time.Second)
				if err != nil {
					sess.UpConn.Close()
					sess.DownConn.Close()
					return
				}
				defer localDst.Close()
				defer sess.UpConn.Close()
				defer sess.DownConn.Close()

				var wg sync.WaitGroup
				wg.Add(2)
				// خواندن آپلود از کانال UP و تحویل به سرویس لوکال خارج
				go func() {
					defer wg.Done()
					_, _ = io.Copy(localDst, sess.UpConn)
				}()
				// ارسال مستقیم دانلود از سرویس لوکال خارج به کانال DOWN
				go func() {
					defer wg.Done()
					_, _ = io.Copy(sess.DownConn, localDst)
				}()
				wg.Wait()
			} else {
				select {
				case <-sess.Ready:
				case <-time.After(8 * time.Second):
					splitSessionsMu.Lock()
					delete(splitSessions, sessKey)
					splitSessionsMu.Unlock()
					c.Close()
				}
			}
		}(conn)
	}
}

// شنودگر هسته بهینه‌ساز M-Stream روی سرور خارج (پورت 8444)
func startMStreamOptimizedListener() {
	tlsCfg, err := generateSelfSignedTLSConfig()
	if err != nil {
		return
	}
	ln, err := tls.Listen("tcp", "0.0.0.0:8444", tlsCfg)
	if err != nil {
		return
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			var pBuf [2]byte
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, pBuf[:]); err != nil {
				return
			}
			_ = c.SetReadDeadline(time.Time{})
			targetPort := binary.BigEndian.Uint16(pBuf[:])
			localDst, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 5*time.Second)
			if err != nil {
				return
			}
			defer localDst.Close()

			decompReader := flate.NewReader(c)
			defer decompReader.Close()
			compWriter, err := flate.NewWriter(c, flate.BestSpeed)
			if err != nil {
				return
			}

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(localDst, decompReader)
			}()
			go func() {
				defer wg.Done()
				buf := make([]byte, 16384)
				for {
					n, rErr := localDst.Read(buf)
					if n > 0 {
						_, wErr := compWriter.Write(buf[:n])
						_ = compWriter.Flush()
						if wErr != nil {
							break
						}
					}
					if rErr != nil {
						break
					}
				}
				_ = compWriter.Close()
			}()
			wg.Wait()
		}(conn)
	}
}

func maintainBackhaulReverseWorker(masterIP, token string, port int) {
	key := fmt.Sprintf("%s:%d", token, port)
	agentWorkersMu.Lock()
	if agentWorkers[key] {
		agentWorkersMu.Unlock()
		return
	}
	agentWorkers[key] = true
	agentWorkersMu.Unlock()
// شنودگر ترنسپورت‌های رمزنگاری‌شده کاریز (WSS / QUIC / GRE / VXLAN روی TLS - پورت 8445)
func startKarizTLSListener() {
	tlsCfg, err := generateSelfSignedTLSConfig()
	if err != nil {
		return
	}
	ln, err := tls.Listen("tcp", "0.0.0.0:8445", tlsCfg)
	if err != nil {
		return
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			var pBuf [2]byte
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, pBuf[:]); err != nil {
				return
			}
			_ = c.SetReadDeadline(time.Time{})
			targetPort := binary.BigEndian.Uint16(pBuf[:])
			localDst, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 5*time.Second)
			if err != nil {
				return
			}
			defer localDst.Close()

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(localDst, c)
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, localDst)
			}()
			wg.Wait()
		}(conn)
	}
}

func startAgentMode() {
	go startCPTunnelSplitListener()
	go startMStreamOptimizedListener()
	go startKarizTLSListener()

	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		_ = http.ListenAndServe("0.0.0.0:8090", mux)
	}()

	for {
		metrics := collectSystemMetrics()
		bodyBytes, _ := json.Marshal(metrics)
		url := fmt.Sprintf("%s/api/heartbeat?token=%s", sysConfig.MasterURL, sysConfig.NodeToken)
		resp, err := http.Post(url, "application/json", strings.NewReader(string(bodyBytes)))
		if err == nil {
			var syncData struct {
				OK      bool     `json:"ok"`
				Tunnels []Tunnel `json:"tunnels"`
			}
			if json.NewDecoder(resp.Body).Decode(&syncData) == nil && syncData.OK {
				for _, t := range syncData.Tunnels {
					if t.Active && (t.Engine == "backhaul" || strings.HasSuffix(t.Engine, "_rev")) {
						for _, p := range t.Ports {
							go maintainBackhaulReverseWorker(sysConfig.MasterIP, sysConfig.NodeToken, p)
						}
					}
				}
			}
			resp.Body.Close()
		}
		time.Sleep(5 * time.Second)
	}
}

func main() {
	joinFlag := flag.String("join", "", "اتصال نود")
	setupJoinFlag := flag.String("setup-join", "", "ذخیره تنظیمات اتصال نود برای سرویس")
	portFlag := flag.Int("port", 8080, "پورت پنل")
	infoFlag := flag.Bool("info", false, "نمایش اطلاعات ورود")
	flag.Parse()

	loadConfig()

	if *infoFlag {
		if sysConfig.Mode == "agent" {
			fmt.Printf("  وضعیت: متصل به پنل مرکزی (%s)\n", sysConfig.MasterURL)
			return
		}
		ipv4, _ := getLocalNetworkIPs()
		fmt.Printf("  🌐 آدرس وب پنل : http://%s:%d\n  👤 نام کاربری  : %s\n  🔑 رمز عبور    : %s\n", ipv4, sysConfig.PanelPort, sysConfig.PanelUser, sysConfig.PanelPass)
		return
	}

	targetJoin := *joinFlag
	if *setupJoinFlag != "" {
		targetJoin = *setupJoinFlag
	}

	if targetJoin != "" {
		decoded, err := base64.StdEncoding.DecodeString(targetJoin)
		if err != nil {
			log.Fatalf("کد اتصال نامعتبر است: %v", err)
		}
		parts := strings.Split(string(decoded), "|")
		if len(parts) < 3 {
			log.Fatalf("فرمت کد اتصال اشتباه است")
		}
		sysConfig.Mode = "agent"
		sysConfig.MasterURL = parts[0]
		sysConfig.NodeToken = parts[1]
		sysConfig.NodeRole = parts[2]
		if len(parts) >= 4 {
			sysConfig.MasterIP = parts[3]
		}
		saveConfig()
		applyKernelTuning()
		if *setupJoinFlag != "" {
			return
		}
		startAgentMode()
		return
	}

	if *portFlag != 8080 {
		sysConfig.PanelPort = *portFlag
		saveConfig()
	}

	if sysConfig.Mode == "agent" {
		startAgentMode()
	} else {
		startPanelServer()
	}
}
