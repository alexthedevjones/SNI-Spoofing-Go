package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"sni-spoofing-go/config"
	"sni-spoofing-go/injection"
	"sni-spoofing-go/packet"
	"sni-spoofing-go/privilege"
)

const MethodMatrixCaseDelay = 2 * time.Second

// MatrixCase is one row of the e2e test matrix.
type MatrixCase struct {
	UTLS            string `json:"utls"`
	FakeRepeat      int    `json:"fakeRepeat"`
	EnableFragment  bool   `json:"enableFragment"`
	SplitTLSRecord  bool   `json:"splitTlsRecord,omitempty"`
	FakeMD5Sig      bool   `json:"fakeMd5Sig,omitempty"`
	FakeBadTS       bool   `json:"fakeBadTs,omitempty"`
	FakeBadChecksum bool   `json:"fakeBadChecksum,omitempty"`
	FakeAutoTTL     int    `json:"fakeAutoTtl,omitempty"`
	FakeNoAck       bool   `json:"fakeNoAck,omitempty"`
	FakeRST         bool   `json:"fakeRst,omitempty"`
}

func (c MatrixCase) StrategyLabel() string {
	var parts []string
	if c.FakeMD5Sig {
		parts = append(parts, "md5sig")
	}
	if c.FakeBadTS {
		parts = append(parts, "bad-ts")
	}
	if c.FakeBadChecksum {
		parts = append(parts, "bad-sum")
	}
	if c.FakeAutoTTL > 0 {
		parts = append(parts, fmt.Sprintf("auto-ttl=%d", c.FakeAutoTTL))
	}
	if c.FakeNoAck {
		parts = append(parts, "noack")
	}
	if c.FakeRST {
		parts = append(parts, "rst")
	}
	if c.SplitTLSRecord {
		parts = append(parts, "split-tls")
	} else if c.EnableFragment {
		parts = append(parts, "fragment")
	}
	if len(parts) == 0 {
		return "base"
	}
	return strings.Join(parts, "+")
}

func (c MatrixCase) String() string {
	if !c.SplitTLSRecord && !c.FakeMD5Sig && !c.FakeBadTS && !c.FakeBadChecksum && c.FakeAutoTTL == 0 && !c.FakeNoAck && !c.FakeRST {
		return fmt.Sprintf("utls=%s repeat=%d fragment=%s", c.UTLS, c.FakeRepeat, FragmentLabel(c.EnableFragment))
	}
	return fmt.Sprintf("utls=%s repeat=%d strategy=%s", c.UTLS, c.FakeRepeat, c.StrategyLabel())
}

func (c MatrixCase) options(injector injection.InjectorMode) Options {
	return Options{
		FakeRepeat:      c.FakeRepeat,
		FakeDelay:       10 * time.Millisecond,
		EnableFragment:  c.EnableFragment,
		SplitTLSRecord:  c.SplitTLSRecord,
		FragmentDelay:   10 * time.Millisecond,
		SNIChunk:        3,
		AckTimeout:      3 * time.Second,
		Quiet:           true,
		Injector:        injector,
		FakeAutoTTL:     c.FakeAutoTTL,
		FakeBadChecksum: c.FakeBadChecksum,
		FakeBadTS:       c.FakeBadTS,
		FakeMD5Sig:      c.FakeMD5Sig,
		FakeNoAck:       c.FakeNoAck,
		FakeRST:         c.FakeRST,
		Logger:          log.New(io.Discard, "", 0),
	}
}

// MatrixResult is one row of output: which case ran and whether it passed.
// Err carries the failure reason on a fail; it's nil on pass.
type MatrixResult struct {
	Case     MatrixCase
	Pass     bool
	Err      error
	ErrClass string
	Duration time.Duration
}

// MatrixRunOptions controls optional behavior in RunMethodMatrixWithOptions.
type MatrixRunOptions struct {
	Cases           []MatrixCase
	StopOnFirstPass bool
	Requests        int // keep-alive requests per passing case (<=1 runs 1 request)
}

// MatrixCases returns every test case the matrix will exercise — a cross
// product of {none, firefox, chrome, safari, ios, edge} × {1, 2} × {off, on}.
func MatrixCases() []MatrixCase {
	utlsNames := []string{"none", "firefox", "chrome", "safari", "ios", "edge"}
	repeats := []int{1, 2}
	fragments := []bool{false, true}

	out := make([]MatrixCase, 0, len(utlsNames)*len(repeats)*len(fragments))
	for _, utlsName := range utlsNames {
		for _, repeat := range repeats {
			for _, enableFragment := range fragments {
				out = append(out, MatrixCase{
					UTLS:           utlsName,
					FakeRepeat:     repeat,
					EnableFragment: enableFragment,
				})
			}
		}
	}
	return out
}

// ExtendedMatrixCases returns a curated tiered list of modern bypass strategies
// exercising TLS record splitting, fake-md5sig, fake-bad-ts, fake-bad-checksum,
// fake-auto-ttl, fake-noack, and fake-rst without a full Cartesian explosion.
func ExtendedMatrixCases() []MatrixCase {
	return []MatrixCase{
		{UTLS: "firefox", FakeRepeat: 1, SplitTLSRecord: true},
		{UTLS: "chrome", FakeRepeat: 1, SplitTLSRecord: true},
		{UTLS: "firefox", FakeRepeat: 2, SplitTLSRecord: true, FakeMD5Sig: true},
		{UTLS: "chrome", FakeRepeat: 2, SplitTLSRecord: true, FakeMD5Sig: true, FakeBadTS: true},
		{UTLS: "firefox", FakeRepeat: 2, SplitTLSRecord: true, FakeMD5Sig: true, FakeRST: true},
		{UTLS: "chrome", FakeRepeat: 2, SplitTLSRecord: true, FakeBadChecksum: true},
		{UTLS: "firefox", FakeRepeat: 2, SplitTLSRecord: true, FakeBadChecksum: true, FakeRST: true},
		{UTLS: "firefox", FakeRepeat: 2, SplitTLSRecord: true, FakeAutoTTL: 2},
		{UTLS: "firefox", FakeRepeat: 2, SplitTLSRecord: true, FakeBadChecksum: true, FakeNoAck: true, FakeRST: true},
		{UTLS: "chrome", FakeRepeat: 2, EnableFragment: true, FakeMD5Sig: true, FakeBadTS: true},
	}
}

// Preflight is the result of the IP-match preflight check that runs before
// the matrix. The CLI prints a banner; the GUI surfaces it as a status line.
type Preflight struct {
	ExternalIP string
	InternalIP string
	Matched    bool
	LookupErr  error // external probe (cdn-cgi/trace) failed
	MatchErr   error // IPs differ, method won't bypass
}

// CheckMethodPreconditions performs the cdn-cgi/trace + arvancloud probe used
// to validate that the chosen (connectIP, fakeSNI) actually traverses the
// expected path before we run the full matrix.
func CheckMethodPreconditions(connectIP, fakeSNI string) Preflight {
	out := Preflight{}
	traceIP, err := fetchFakeSNITraceIP(connectIP, fakeSNI)
	if err != nil {
		out.LookupErr = fmt.Errorf("method test: fake-SNI trace failed: %w; method won't work", err)
		return out
	}
	out.ExternalIP = traceIP

	internalIP, err := fetchArvanTraceIP()
	if err != nil {
		// internal IP lookup is non-fatal; matrix still runs.
		return out
	}
	out.InternalIP = internalIP
	if traceIP == internalIP {
		out.Matched = true
	} else {
		out.MatchErr = fmt.Errorf("method test: IPs differ (%s != %s); method won't work", traceIP, internalIP)
	}
	return out
}

// RunBaselineCheck runs a direct unspoofed HTTPS check against connectIP:connectPort
// to report whether the target SNI is already reachable without spoofing.
func RunBaselineCheck(ctx context.Context, connectIP string, connectPort int) (time.Duration, error) {
	if connectPort <= 0 {
		connectPort = 443
	}
	start := time.Now()
	err := fetchE2EDNSJSON(ctx, net.JoinHostPort(connectIP, strconv.Itoa(connectPort)), 1)
	return time.Since(start), err
}

// RunMethodMatrix runs every case against the given config and reports a
// MatrixResult per case. If progress is non-nil it's invoked synchronously
// once per case, so the CLI can print rows as they complete. If ctx is
// cancelled the function returns early with the cases completed so far.
func RunMethodMatrix(
	ctx context.Context,
	cfg *config.Config,
	injector injection.InjectorMode,
	progress func(MatrixResult),
) ([]MatrixResult, error) {
	return RunMethodMatrixWithOptions(ctx, cfg, injector, MatrixRunOptions{}, progress)
}

func RunMethodMatrixWithOptions(
	ctx context.Context,
	cfg *config.Config,
	injector injection.InjectorMode,
	runOpts MatrixRunOptions,
	progress func(MatrixResult),
) ([]MatrixResult, error) {
	cases := runOpts.Cases
	if len(cases) == 0 {
		cases = MatrixCases()
	}
	reqs := runOpts.Requests
	if reqs < 1 {
		reqs = 1
	}
	results := make([]MatrixResult, 0, len(cases))

	for i, tc := range cases {
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		if i > 0 {
			select {
			case <-ctx.Done():
				return results, ctx.Err()
			case <-time.After(MethodMatrixCaseDelay):
			}
		}
		caseCfg := *cfg
		caseCfg.UTLSClientHello = tc.UTLS
		if !packet.IsLegacyUTLS(caseCfg.UTLSClientHello) {
			if _, err := packet.ParseClientHelloID(caseCfg.UTLSClientHello); err != nil {
				return results, fmt.Errorf("method matrix: invalid uTLS %q: %w", caseCfg.UTLSClientHello, err)
			}
		}

		start := time.Now()
		r := MatrixResult{Case: tc}
		if err := runMethodE2EQuiet(ctx, &caseCfg, tc.options(injector), reqs); err != nil {
			r.Err = err
			r.ErrClass = ClassifyTestError(err)
		} else {
			r.Pass = true
		}
		r.Duration = time.Since(start)
		results = append(results, r)
		if progress != nil {
			progress(r)
		}
		if runOpts.StopOnFirstPass && r.Pass {
			break
		}
	}
	return results, nil
}

// runMethodE2EQuiet runs one matrix case with proxy/injection chatter
// suppressed. Matrix opts already set Quiet + a discard logger for proxy
// lines, but injection/ still writes to log.Default(); redirect it for
// the duration of the case so -test output stays a clean table.
var logOutputMu sync.Mutex

func runMethodE2EQuiet(parent context.Context, cfg *config.Config, opts Options, requests int) error {
	logOutputMu.Lock()
	prev := log.Writer()
	log.SetOutput(io.Discard)
	defer func() {
		log.SetOutput(prev)
		logOutputMu.Unlock()
	}()
	return runMethodE2E(parent, cfg, opts, requests)
}

func runMethodE2E(parent context.Context, cfg *config.Config, opts Options, requests int) error {
	ctx, cancel := context.WithCancel(parent)
	ready := make(chan Ready, 1)
	proxyErr := make(chan error, 1)
	go func() {
		proxyErr <- Run(ctx, cfg, opts, ready)
	}()
	stopped := false
	drainBounded := false
	defer func() {
		cancel()
		if stopped {
			return
		}
		drainWait := 5 * time.Second
		if drainBounded {
			drainWait = 2 * time.Second
		}
		select {
		case <-proxyErr:
		case <-time.After(drainWait):
		}
	}()

	var listenAddr string
	select {
	case r := <-ready:
		if r.Err != nil {
			return fmt.Errorf("method test: tunnel start failed: %w", r.Err)
		}
		listenAddr = loopbackListenAddr(r.ListenAddr)
	case err := <-proxyErr:
		stopped = true
		return fmt.Errorf("method test: tunnel stopped before ready: %w", err)
	case <-parent.Done():
		drainBounded = true
		return parent.Err()
	case <-time.After(StartReadyTimeout):
		drainBounded = true
		return fmt.Errorf("method test: tunnel start timeout")
	}

	if err := fetchE2EDNSJSON(ctx, listenAddr, requests); err != nil {
		return fmt.Errorf("e2e request failed: %w", err)
	}
	return nil
}

// FragmentLabel renders the EnableFragment flag for table output.
func FragmentLabel(enabled bool) string {
	if enabled {
		return "on"
	}
	return "off"
}

// DefaultTestListenAddr is the loopback any-port listener used during -test
// so the CLI doesn't fight the user's normal listen port.
func DefaultTestListenAddr() string {
	return "127.0.0.1:0"
}

func loopbackListenAddr(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return listenAddr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func fetchFakeSNITraceIP(connectIP, fakeSNI string) (string, error) {
	host := strings.TrimSpace(fakeSNI)
	if host == "" {
		return "", fmt.Errorf("empty fake SNI")
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, "/?#") {
		return "", fmt.Errorf("fake SNI must be a hostname, got %q", fakeSNI)
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, networkName, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", net.JoinHostPort(connectIP, "443"))
		},
		TLSClientConfig:       testTLSConfig(host),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "https://"+host+"/cdn-cgi/trace", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return parseCloudflareTraceIP(string(body))
}

func fetchArvanTraceIP() (string, error) {
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, networkName, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		TLSClientConfig:       testTLSConfig("arvancloud.ir"),
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: 4 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "https://arvancloud.ir", nil)
	if err != nil {
		return "", err
	}
	// ArvanCloud's edge replies with a "Your IP: …" debug page when the Host
	// header doesn't match a real customer site — we use that as a free
	// "what does my outbound IP look like to a domestic CDN" probe. The
	// SNI on the TLS handshake remains arvancloud.ir (set via testTLSConfig
	// above); only the HTTP Host header is intentionally invalid.
	req.Host = "invalid"

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return parseArvanTraceIP(string(body))
}

var arvanIPPattern = regexp.MustCompile(`Your IP:\s*([0-9.]+)`)

func parseArvanTraceIP(body string) (string, error) {
	m := arvanIPPattern.FindStringSubmatch(body)
	if len(m) != 2 {
		return "", fmt.Errorf("response has no internal IP")
	}
	ip := m[1]
	if net.ParseIP(ip).To4() == nil {
		return "", fmt.Errorf("invalid internal IP %q", ip)
	}
	return ip, nil
}

func parseCloudflareTraceIP(body string) (string, error) {
	for _, line := range strings.Split(body, "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && key == "ip" {
			ip := strings.TrimSpace(val)
			if net.ParseIP(ip).To4() == nil {
				return "", fmt.Errorf("invalid trace IP %q", ip)
			}
			return ip, nil
		}
	}
	return "", fmt.Errorf("trace response has no ip field")
}

func fetchE2EDNSJSON(ctx context.Context, listenAddr string, requests int) error {
	if requests < 1 {
		requests = 1
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var dials atomic.Int32
	transport := &http.Transport{
		DialContext: func(ctx context.Context, networkName, addr string) (net.Conn, error) {
			n := dials.Add(1)
			if requests > 1 && n > 1 {
				return nil, fmt.Errorf("keep-alive connection dropped (attempted reconnect #%d)", n)
			}
			return dialer.DialContext(ctx, "tcp4", listenAddr)
		},
		TLSClientConfig:       testTLSConfig("one.one.one.one"),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ForceAttemptHTTP2:     false,
		MaxIdleConnsPerHost:   1,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	return doKeepAliveDNSJSON(ctx, client, "https://one.one.one.one/dns-query?name=one.one.one.one&type=A", requests)
}

func doKeepAliveDNSJSON(ctx context.Context, client *http.Client, url string, requests int) error {
	for i := 0; i < requests; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("accept", "application/dns-json")
		resp, err := client.Do(req)
		if err != nil {
			if i > 0 {
				return fmt.Errorf("keep-alive request %d/%d: %w", i+1, requests, err)
			}
			return err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			if i > 0 {
				return fmt.Errorf("keep-alive request %d/%d: %w", i+1, requests, readErr)
			}
			return readErr
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("unexpected HTTP status %s", resp.Status)
		}
		var payload any
		if err := json.Unmarshal(body, &payload); err != nil {
			return fmt.Errorf("invalid JSON payload: %w", err)
		}
	}
	return nil
}

// ClassifyTestError maps a -test error into a compact diagnostic category.
func ClassifyTestError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return "reset"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"):
		return "timeout"
	case strings.Contains(msg, "connection reset"), strings.Contains(msg, "forcibly closed"), strings.Contains(msg, "eof"), strings.Contains(msg, "broken pipe"), strings.Contains(msg, "keep-alive connection dropped"):
		return "reset"
	case strings.Contains(msg, "tls:"), strings.Contains(msg, "x509:"), strings.Contains(msg, "handshake"):
		return "tls"
	case strings.Contains(msg, "http status"), strings.Contains(msg, "invalid json"):
		return "http"
	default:
		return "error"
	}
}

// FormatRecommendedCLI returns a copy-paste CLI flag summary for a passing MatrixCase.
func FormatRecommendedCLI(exe string, cfg *config.Config, injector injection.InjectorMode, tc MatrixCase) string {
	var b strings.Builder
	if strings.ContainsAny(exe, " \t") {
		exe = fmt.Sprintf("\"%s\"", strings.ReplaceAll(exe, "\"", "\\\""))
	}
	fmt.Fprintf(&b, "%s -listen 127.0.0.1:40443 -connect %s:%d -fake-sni %s -injector %s -utls %s -fake-repeat %d",
		exe, cfg.ConnectIP, cfg.ConnectPort, cfg.FakeSNI, injector, tc.UTLS, tc.FakeRepeat)
	if tc.FakeMD5Sig {
		b.WriteString(" -fake-md5sig")
	}
	if tc.FakeBadTS {
		b.WriteString(" -fake-bad-ts")
	}
	if tc.FakeBadChecksum {
		b.WriteString(" -fake-bad-checksum")
	}
	if tc.FakeAutoTTL > 0 {
		fmt.Fprintf(&b, " -fake-auto-ttl %d", tc.FakeAutoTTL)
	}
	if tc.FakeNoAck {
		b.WriteString(" -fake-noack")
	}
	if tc.FakeRST {
		b.WriteString(" -fake-rst")
	}
	if tc.SplitTLSRecord {
		b.WriteString(" -split-tls-record")
	} else if tc.EnableFragment {
		b.WriteString(" -enable-fragment")
	}
	return b.String()
}

// FormatRecommendedINI returns a copy-paste config.ini snippet for a passing MatrixCase.
func FormatRecommendedINI(cfg *config.Config, injector injection.InjectorMode, tc MatrixCase) string {
	var b strings.Builder
	fmt.Fprintf(&b, "listen = 127.0.0.1:40443\nconnect = %s:%d\nfake-sni = %s\ninjector = %s\nutls = %s\nfake-repeat = %d\n",
		cfg.ConnectIP, cfg.ConnectPort, cfg.FakeSNI, injector, tc.UTLS, tc.FakeRepeat)
	if tc.FakeMD5Sig {
		b.WriteString("fake-md5sig = true\n")
	}
	if tc.FakeBadTS {
		b.WriteString("fake-bad-ts = true\n")
	}
	if tc.FakeBadChecksum {
		b.WriteString("fake-bad-checksum = true\n")
	}
	if tc.FakeAutoTTL > 0 {
		fmt.Fprintf(&b, "fake-auto-ttl = %d\n", tc.FakeAutoTTL)
	}
	if tc.FakeNoAck {
		b.WriteString("fake-noack = true\n")
	}
	if tc.FakeRST {
		b.WriteString("fake-rst = true\n")
	}
	if tc.SplitTLSRecord {
		b.WriteString("split-tls-record = true\n")
	} else if tc.EnableFragment {
		b.WriteString("enable-fragment = true\n")
	}
	return b.String()
}

var (
	testRootCAsOnce sync.Once
	testRootCAs     *x509.CertPool
)

func testTLSConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName: serverName,
		RootCAs:    methodTestRootCAs(),
	}
}

func methodTestRootCAs() *x509.CertPool {
	testRootCAsOnce.Do(func() {
		pool, err := x509.SystemCertPool()
		systemOK := err == nil && pool != nil
		if !systemOK {
			pool = x509.NewCertPool()
		}

		elevated, elevErr := privilege.IsElevated()
		allowEnvCA := (elevErr == nil && !elevated) || !systemOK
		appended := appendCertFiles(pool, caBundleCandidates(allowEnvCA))
		appended = appendCertDirs(pool, caDirCandidates(allowEnvCA)) || appended
		if systemOK || appended {
			testRootCAs = pool
		}
	})
	return testRootCAs
}

func caBundleCandidates(allowEnv bool) []string {
	var envFile string
	if allowEnv {
		envFile = os.Getenv("SSL_CERT_FILE")
	}
	return []string{
		envFile,
		"/data/data/com.termux/files/usr/etc/tls/cert.pem",
		"/data/data/com.termux/files/usr/etc/ssl/cert.pem",
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/ca-bundle.pem",
		"/etc/pki/tls/cacert.pem",
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	}
}

func caDirCandidates(allowEnv bool) []string {
	var envDir string
	if allowEnv {
		envDir = os.Getenv("SSL_CERT_DIR")
	}
	return []string{
		envDir,
		"/data/data/com.termux/files/usr/etc/tls/certs",
		"/data/data/com.termux/files/usr/etc/ssl/certs",
		"/etc/ssl/certs",
		"/system/etc/security/cacerts",
	}
}

func appendCertFiles(pool *x509.CertPool, paths []string) bool {
	appended := false
	for _, path := range paths {
		if appendCertFile(pool, path) {
			appended = true
		}
	}
	return appended
}

func appendCertDirs(pool *x509.CertPool, dirs []string) bool {
	appended := false
	for _, dir := range dirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			if appendCertFile(pool, filepath.Join(dir, entry.Name())) {
				appended = true
			}
		}
	}
	return appended
}

func appendCertFile(pool *x509.CertPool, path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return pool.AppendCertsFromPEM(pem)
}
