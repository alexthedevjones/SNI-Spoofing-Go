// TLS proxy: fake ClientHello injection (wrong-seq) + optional real CH fragmentation. IPv4 only; needs admin/root.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"sni-spoofing-go/config"
	"sni-spoofing-go/injection"
	"sni-spoofing-go/network"
	"sni-spoofing-go/packet"
	"sni-spoofing-go/privilege"
	"sni-spoofing-go/proxy"
)

func defaultTestListenAddr() string {
	return proxy.DefaultTestListenAddr()
}

func effectiveListenAddr(listen string, testMethod bool) string {
	if testMethod {
		return defaultTestListenAddr()
	}
	return listen
}

func usage() {
	exe := os.Args[0]
	w := os.Stderr
	fmt.Fprintf(w, "SNI-Spoofing — fake TLS ClientHello (SNI) injection proxy. IPv4 only; run as Administrator / root.\n\n")
	fmt.Fprintf(w, "Usage:\n")
	fmt.Fprintf(w, "  %s -listen <addr> -connect <addr> [options]\n", exe)
	fmt.Fprintf(w, "  %s -listen <addr> -connect-file <path> -fake-sni <host> [options]\n\n", exe)
	fmt.Fprintf(w, "Required (-connect and -connect-file are mutually exclusive):\n")
	fmt.Fprintf(w, "  -listen <host:port>        listen address (host optional, e.g. :8080)\n")
	fmt.Fprintf(w, "  -connect <host:port>       upstream hostname, IPv4:port, or comma-separated IPv4 list (e.g. ip1,ip2:443)\n")
	fmt.Fprintf(w, "  -connect-file <path>       IPv4 list file (one IP or ip:port per line; alternative to -connect)\n\n")
	fmt.Fprintf(w, "Optional:\n")
	fmt.Fprintf(w, "  -config <path>             INI config file (default: ./config.ini if it exists)\n")
	fmt.Fprintf(w, "  -connect-port <port>       default upstream port for bare IPs in -connect-file (default 443)\n")
	fmt.Fprintf(w, "  -test                      run e2e method test matrix for the selected upstream/-fake-sni pair, then exit\n")
	fmt.Fprintf(w, "  -test-extended             include split-tls-record, fake-md5sig, fake-rst, and other newer strategies in -test\n")
	fmt.Fprintf(w, "  -test-fast                 stop -test on the first passing case\n")
	fmt.Fprintf(w, "  -test-requests <n>         keep-alive HTTP requests per passing -test case (default 3)\n")
	fmt.Fprintf(w, "  -skip-preflight            skip preflight IP check in -test\n")
	fmt.Fprintf(w, "  -fake-sni <hostname>       SNI in the injected ClientHello (comma-separated list supported; required for IPv4/-connect-file)\n")
	fmt.Fprintf(w, "  -injector <mode>           injector backend: active or passive (default: platform)\n")
	fmt.Fprintf(w, "  -fake-repeat <n>           fake ClientHello injections before real traffic (default 1)\n")
	fmt.Fprintf(w, "  -fake-delay <d>            delay after fake injection (default 2ms)\n")
	fmt.Fprintf(w, "  -fake-ttl <n>              fixed IPv4 TTL for fake packets (0 = OS default)\n")
	fmt.Fprintf(w, "  -fake-auto-ttl <n>         set fake packet TTL to inferred hop count minus n (0 = off)\n")
	fmt.Fprintf(w, "  -fake-bad-checksum         corrupt TCP checksum on fake packets\n")
	fmt.Fprintf(w, "  -fake-bad-ts               corrupt TCP timestamp option on fake packets\n")
	fmt.Fprintf(w, "  -fake-md5sig               append fake RFC 2385 TCP MD5 signature option to fake packets\n")
	fmt.Fprintf(w, "  -fake-noack                clear TCP ACK flag on fake packets (PSH only; RST only with -fake-rst)\n")
	fmt.Fprintf(w, "  -fake-rst                  send invalidated fake RST after fake ClientHello (requires at least one invalidation flag)\n")
	fmt.Fprintf(w, "  -fake-rst-repeat <n>       number of fake RST packets when -fake-rst is set (default 1)\n")
	fmt.Fprintf(w, "  -wrong-seq-offset <n>      extra negative TCP sequence offset on fake packets (default 0)\n")
	fmt.Fprintf(w, "  -ack-timeout <d>           max wait for server ACK after fake injection (default 2s)\n")
	fmt.Fprintf(w, "  -utls <name>               TLS fingerprint (default: firefox); use \"none\" for legacy template; list below\n")
	fmt.Fprintf(w, "  -enable-fragment           fragment real ClientHello across TCP writes; also handles TLS 1.3 HRR CH2 (default false)\n")
	fmt.Fprintf(w, "  -split-tls-record          split real ClientHello into multiple TLS records at SNI; also handles TLS 1.3 HRR CH2 (default false)\n")
	fmt.Fprintf(w, "  -fragment-delay <d>        delay between real ClientHello fragments (default 20ms)\n")
	fmt.Fprintf(w, "  -sni-chunk                 max SNI bytes per fragment write after prefix (default 3; 0 = whole name)\n")
	fmt.Fprintf(w, "  -auto-switch               enable active periodic probes + spoof-verified IP switching across multi-IP pools\n")
	fmt.Fprintf(w, "  -switch-probe-sni <host>   target SNI used by -auto-switch probes to verify real DPI bypass\n")
	fmt.Fprintf(w, "  -switch-probe-interval <d> interval between active IP health probes (default 60s)\n")
	fmt.Fprintf(w, "  -switch-max-latency <d>    max healthy probe latency before trying standby IPs (default 2s)\n")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "Examples:\n")
	fmt.Fprintf(w, "  %s -listen 127.0.0.1:8080 -connect example.com:443\n", exe)
	fmt.Fprintf(w, "  %s -listen 127.0.0.1:8080 -connect 198.51.100.2:443 -fake-sni allowed.example.com\n", exe)
	fmt.Fprintf(w, "  %s -listen 127.0.0.1:8080 -connect-file ips.txt -fake-sni allowed.example.com -auto-switch -switch-probe-sni target.example.com\n\n", exe)
	fmt.Fprintf(w, "Valid -utls names:\n\n")
	fmt.Fprintf(w, "%s", packet.UTLSHelpGroupedCSV())
	fmt.Fprintf(w, "\nDefault when -utls is omitted: %s. Use -utls none for the legacy fixed ClientHello.\n\n", packet.DefaultUTLSSummary())
	fmt.Fprintf(w, "Options:\n")
	flag.PrintDefaults()
}

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "-help" || a == "--help" {
			return true
		}
	}
	return false
}

func main() {
	var fileOpts config.FileOptions
	var configPath string
	if !hasHelpFlag(os.Args[1:]) {
		var err error
		fileOpts, configPath, err = loadInitialFileOptions(os.Args[1:])
		if err != nil {
			log.Fatal("Invalid config file: ", err)
		}
	}

	flag.Usage = usage
	var optListen, optConnect, optFakeSNI, optUTLS string
	var enableFragment, splitTLSRecord bool
	var injectorMode string
	var fragmentDelay time.Duration
	var sniChunk int
	var fakeRepeat int
	var ackTimeout time.Duration
	var fakeDelay time.Duration
	var fakeTTL, fakeAutoTTL int
	var fakeBadChecksum, fakeBadTS, fakeMD5Sig, fakeNoAck, fakeRST bool
	var fakeRSTRepeat = 1
	var wrongSeqOffset uint64
	var optConnectFile string
	var optConnectPort int
	var autoSwitch bool
	var switchProbeSNI string
	var switchProbeInterval = 60 * time.Second
	var switchMaxLatency = 2 * time.Second
	var testMode, testExtended, testFast, skipPreflight bool
	var testRequests = 3
	applyOptionDefaults(fileOpts, &optListen, &optConnect, &optFakeSNI, &optUTLS, &injectorMode, &fakeRepeat, &fakeDelay, &ackTimeout, &enableFragment, &fragmentDelay, &sniChunk)
	if injectorMode == "" {
		injectorMode = string(proxy.DefaultInjectorMode())
	}
	if fileOpts.Has("split-tls-record") {
		splitTLSRecord = fileOpts.SplitTLSRecord
	}
	if fileOpts.Has("fake-ttl") {
		fakeTTL = fileOpts.FakeTTL
	}
	if fileOpts.Has("fake-auto-ttl") {
		fakeAutoTTL = fileOpts.FakeAutoTTL
	}
	if fileOpts.Has("fake-bad-checksum") {
		fakeBadChecksum = fileOpts.FakeBadChecksum
	}
	if fileOpts.Has("fake-bad-ts") {
		fakeBadTS = fileOpts.FakeBadTS
	}
	if fileOpts.Has("fake-md5sig") {
		fakeMD5Sig = fileOpts.FakeMD5Sig
	}
	if fileOpts.Has("fake-noack") {
		fakeNoAck = fileOpts.FakeNoAck
	}
	if fileOpts.Has("fake-rst") {
		fakeRST = fileOpts.FakeRST
	}
	if fileOpts.Has("fake-rst-repeat") {
		fakeRSTRepeat = fileOpts.FakeRSTRepeat
	}
	if fileOpts.Has("wrong-seq-offset") {
		wrongSeqOffset = uint64(fileOpts.WrongSeqOffset)
	}
	if fileOpts.Has("connect-file") {
		optConnectFile = fileOpts.ConnectFile
	}
	if fileOpts.Has("connect-port") {
		optConnectPort = fileOpts.ConnectPort
	}
	if fileOpts.Has("auto-switch") {
		autoSwitch = fileOpts.AutoSwitch
	}
	if fileOpts.Has("switch-probe-sni") {
		switchProbeSNI = fileOpts.SwitchProbeSNI
	}
	if fileOpts.Has("switch-probe-interval") {
		switchProbeInterval = fileOpts.SwitchProbeInterval
	}
	if fileOpts.Has("switch-max-latency") {
		switchMaxLatency = fileOpts.SwitchMaxLatency
	}

	flag.StringVar(&configPath, "config", configPath, "INI config file (default: ./config.ini if available)")
	flag.BoolVar(&testMode, "test", false, "run e2e method test matrix for the selected upstream/decoy SNI pair, then exit")
	flag.BoolVar(&testExtended, "test-extended", false, "include split-tls-record, fake-md5sig, fake-rst, and other newer strategies in -test")
	flag.BoolVar(&testFast, "test-fast", false, "stop -test on the first passing case")
	flag.IntVar(&testRequests, "test-requests", testRequests, "keep-alive HTTP requests per passing -test case")
	flag.BoolVar(&skipPreflight, "skip-preflight", false, "skip preflight IP check in -test")
	flag.StringVar(&injectorMode, "injector", injectorMode, "packet injector backend: active or passive")
	flag.StringVar(&optListen, "listen", optListen, "listen address host:port (required)")
	flag.StringVar(&optConnect, "connect", optConnect, "upstream host:port or comma-separated IPv4 list (e.g. ip1,ip2:443)")
	flag.StringVar(&optConnectFile, "connect-file", optConnectFile, "path to IPv4 list file (one IP or ip:port per line; alternative to -connect)")
	flag.IntVar(&optConnectPort, "connect-port", optConnectPort, "default upstream port for bare IPs in -connect-file (default 443)")
	flag.StringVar(&optFakeSNI, "fake-sni", optFakeSNI, "injected ClientHello SNI (required for IPv4/-connect-file; optional for hostname -connect)")
	flag.IntVar(&fakeRepeat, "fake-repeat", fakeRepeat, "number of wrong-seq fake ClientHello injections before real traffic")
	flag.DurationVar(&fakeDelay, "fake-delay", fakeDelay, "delay after fake injection (0 = none)")
	flag.IntVar(&fakeTTL, "fake-ttl", fakeTTL, "fixed IPv4 TTL for fake packets (0 = OS default)")
	flag.IntVar(&fakeAutoTTL, "fake-auto-ttl", fakeAutoTTL, "auto IPv4 TTL delta subtracted from inferred hop count (0 = off)")
	flag.BoolVar(&fakeBadChecksum, "fake-bad-checksum", fakeBadChecksum, "corrupt TCP checksum on fake packets")
	flag.BoolVar(&fakeBadTS, "fake-bad-ts", fakeBadTS, "corrupt TCP timestamp option on fake packets")
	flag.BoolVar(&fakeMD5Sig, "fake-md5sig", fakeMD5Sig, "append fake RFC 2385 TCP MD5 signature option to fake packets")
	flag.BoolVar(&fakeNoAck, "fake-noack", fakeNoAck, "clear TCP ACK flag on fake packets (PSH only; RST only with -fake-rst)")
	flag.BoolVar(&fakeRST, "fake-rst", fakeRST, "send invalidated fake RST after fake ClientHello (requires an invalidation flag)")
	flag.IntVar(&fakeRSTRepeat, "fake-rst-repeat", fakeRSTRepeat, "number of fake RST packets when -fake-rst is set")
	flag.Uint64Var(&wrongSeqOffset, "wrong-seq-offset", wrongSeqOffset, "extra negative TCP sequence offset on fake packets")
	flag.StringVar(&optUTLS, "utls", optUTLS, "TLS fingerprint preset (see usage above; e.g. chrome_120, firefox, none)")
	flag.BoolVar(&enableFragment, "enable-fragment", enableFragment, "after fake SNI, read real ClientHello: send prefix, then SNI chunks, then suffix (also handles TLS 1.3 HRR CH2)")
	flag.BoolVar(&splitTLSRecord, "split-tls-record", splitTLSRecord, "split real ClientHello into multiple TLS handshake records across SNI (also handles TLS 1.3 HRR CH2)")
	flag.DurationVar(&fragmentDelay, "fragment-delay", fragmentDelay, "delay between TCP writes when real ClientHello is split")
	flag.IntVar(&sniChunk, "sni-chunk", sniChunk, "max SNI hostname bytes per TCP write (0 = entire hostname in one write)")
	flag.DurationVar(&ackTimeout, "ack-timeout", ackTimeout, "timeout waiting for server ACK after fake injection")
	flag.BoolVar(&autoSwitch, "auto-switch", autoSwitch, "enable active periodic health probes and spoof-verified IP switching")
	flag.StringVar(&switchProbeSNI, "switch-probe-sni", switchProbeSNI, "target SNI used by -auto-switch probes to verify real DPI bypass")
	flag.DurationVar(&switchProbeInterval, "switch-probe-interval", switchProbeInterval, "interval between active IP health probes")
	flag.DurationVar(&switchMaxLatency, "switch-max-latency", switchMaxLatency, "max healthy probe latency before trying standby IPs")
	flag.Parse()

	cliVisited := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { cliVisited[f.Name] = true })
	if cliVisited["connect-file"] && !cliVisited["connect"] {
		optConnect = ""
	}
	if cliVisited["connect"] && !cliVisited["connect-file"] {
		optConnectFile = ""
	}

	fakeSNIArg := strings.TrimSpace(optFakeSNI)

	args := flag.Args()
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected arguments: %q\n", args)
		fmt.Fprintln(os.Stderr)
		usage()
		os.Exit(2)
	}
	requirePrivilegedOrExit()
	if testMode {
		optListen = effectiveListenAddr(optListen, true)
	}
	optConnect = strings.TrimSpace(optConnect)
	optConnectFile = strings.TrimSpace(optConnectFile)
	if strings.TrimSpace(optListen) == "" || (optConnect == "" && optConnectFile == "") {
		log.Fatal("required config: -listen and either -connect or -connect-file (or in config.ini)")
	}
	if optConnect != "" && optConnectFile != "" {
		log.Fatal("specify either -connect or -connect-file, not both")
	}
	if optConnectPort < 0 || optConnectPort > 65535 {
		log.Fatal("-connect-port must be between 0 and 65535")
	}
	if switchProbeInterval <= 0 {
		log.Fatal("-switch-probe-interval must be positive (e.g. 60s)")
	}
	if switchMaxLatency <= 0 {
		log.Fatal("-switch-max-latency must be positive (e.g. 2s)")
	}
	switchProbeSNI = strings.TrimSpace(switchProbeSNI)
	if switchProbeSNI != "" {
		if err := config.ValidateSingleHostname(switchProbeSNI); err != nil {
			log.Fatalf("invalid -switch-probe-sni: %v", err)
		}
	}
	if fakeRepeat < 1 {
		log.Fatal("-fake-repeat must be at least 1")
	}
	if sniChunk < 0 {
		log.Fatal("-sni-chunk must be >= 0 (0 = whole hostname in one write)")
	}
	if ackTimeout <= 0 {
		log.Fatal("-ack-timeout must be positive (e.g. 2s, 5s, 1m)")
	}
	if fakeDelay < 0 {
		log.Fatal("-fake-delay must be >= 0")
	}
	if fragmentDelay < 0 {
		log.Fatal("-fragment-delay must be >= 0")
	}
	if fakeTTL < 0 || fakeTTL > 255 {
		log.Fatal("-fake-ttl must be between 0 and 255")
	}
	if fakeAutoTTL < 0 || fakeAutoTTL > 64 {
		log.Fatal("-fake-auto-ttl must be between 0 and 64")
	}
	if wrongSeqOffset > 0xffffffff {
		log.Fatal("-wrong-seq-offset must fit in uint32")
	}
	if fakeRSTRepeat < 1 {
		log.Fatal("-fake-rst-repeat must be at least 1")
	}
	if testRequests < 1 {
		log.Fatal("-test-requests must be at least 1")
	}
	if fakeRST && !(fakeTTL > 0 || fakeAutoTTL > 0 || fakeBadChecksum || fakeMD5Sig) {
		log.Fatal("-fake-rst requires at least one hard invalidation guard (-fake-md5sig, -fake-bad-checksum, -fake-ttl, or -fake-auto-ttl)")
	}
	injector, err := proxy.ParseInjectorMode(injectorMode)
	if err != nil {
		log.Fatal(err)
	}
	var cfg *config.Config
	if optConnectFile != "" {
		resolvedConnectFile := optConnectFile
		if !cliVisited["connect-file"] && configPath != "" && !filepath.IsAbs(resolvedConnectFile) {
			resolvedConnectFile = filepath.Join(filepath.Dir(configPath), resolvedConnectFile)
		}
		cfg, err = config.ConnectFromFile(optListen, resolvedConnectFile, optConnectPort, fakeSNIArg, testMode)
	} else if testMode {
		cfg, err = config.ConnectFromCLIAllowListenPortZero(optListen, optConnect, fakeSNIArg)
	} else {
		cfg, err = config.ConnectFromCLI(optListen, optConnect, fakeSNIArg)
	}
	if err != nil {
		log.Fatal("Invalid configuration: ", err)
	}

	if fakeSNIArg == "" && optConnect != "" {
		if h, _, splitErr := net.SplitHostPort(optConnect); splitErr == nil && !network.IsIPv4(strings.TrimSpace(h)) {
			log.Printf("warn: -fake-sni omitted; using upstream hostname %q as fake SNI", cfg.FakeSNI)
		}
	}
	if !testMode && (cfg.ListenHost == "" || cfg.ListenHost == "0.0.0.0") {
		log.Printf("warn: listening on %s:%d exposes an unauthenticated proxy to the local network; use 127.0.0.1 for local-only access", cfg.ListenHost, cfg.ListenPort)
	}

	if strings.TrimSpace(optUTLS) != "" {
		cfg.UTLSClientHello = optUTLS
	}
	if !testMode && !packet.IsLegacyUTLS(cfg.UTLSClientHello) {
		if _, err := packet.ParseClientHelloID(cfg.UTLSClientHello); err != nil {
			log.Fatal("Invalid -utls: ", err)
		}
	}

	if !network.IsIPv4(cfg.ConnectIP) {
		log.Fatalf("upstream must resolve to IPv4 (IPv6 is not supported): %q", cfg.ConnectIP)
	}
	if len(cfg.ConnectIPv4s) == 0 {
		log.Fatal("internal error: no ConnectIPv4s after resolve")
	}
	if cfg.ListenHost != "" && !network.IsIPv4(cfg.ListenHost) {
		log.Fatalf("LISTEN host must be IPv4 or empty (IPv6 is not supported): %q", cfg.ListenHost)
	}

	opts := proxy.Options{
		FakeRepeat:          fakeRepeat,
		FakeDelay:           fakeDelay,
		EnableFragment:      enableFragment,
		SplitTLSRecord:      splitTLSRecord,
		FragmentDelay:       fragmentDelay,
		SNIChunk:            sniChunk,
		AckTimeout:          ackTimeout,
		Injector:            injector,
		FakeTTL:             fakeTTL,
		FakeAutoTTL:         fakeAutoTTL,
		FakeBadChecksum:     fakeBadChecksum,
		FakeBadTS:           fakeBadTS,
		FakeMD5Sig:          fakeMD5Sig,
		FakeNoAck:           fakeNoAck,
		FakeRST:             fakeRST,
		FakeRSTRepeat:       fakeRSTRepeat,
		WrongSeqOffset:      uint32(wrongSeqOffset),
		AutoSwitch:          autoSwitch,
		SwitchProbeSNI:      switchProbeSNI,
		SwitchProbeInterval: switchProbeInterval,
		SwitchMaxLatency:    switchMaxLatency,
	}
	if testMode {
		if err := runMethodMatrixCLI(cfg, injector, testExtended, testFast, testRequests, skipPreflight); err != nil {
			fmt.Fprintln(os.Stderr, err)
			waitForExitKey()
			os.Exit(1)
		}
		waitForExitKey()
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		log.Print("shutdown")
	}()
	if err := proxy.Run(ctx, cfg, opts, nil); err != nil {
		log.Fatal(err)
	}
}

// runMethodMatrixCLI prints the same preflight banner + table the pre-refactor
// CLI used, while delegating execution to proxy.RunMethodMatrixWithOptions.
func runMethodMatrixCLI(cfg *config.Config, injector injection.InjectorMode, extended, stopOnFirst bool, requests int, skipPreflight bool) error {
	if !skipPreflight {
		fmt.Println("Preflight")
		pre := proxy.CheckMethodPreconditions(cfg.ConnectIP, cfg.FakeSNI)
		if pre.LookupErr != nil {
			return pre.LookupErr
		}
		fmt.Printf("  external IP: %s\n", pre.ExternalIP)
		if pre.InternalIP == "" {
			fmt.Println("  internal IP: unavailable")
			fmt.Println("  warning: internal IP unavailable; running e2e matrix anyway")
		} else {
			fmt.Printf("  internal IP: %s\n", pre.InternalIP)
			if pre.Matched {
				fmt.Println("  result: IPs match; running e2e matrix")
			} else {
				return pre.MatchErr
			}
		}
		fmt.Println()
	}

	fmt.Println("Baseline (unspoofed direct)")
	baseCtx, baseCancel := context.WithTimeout(context.Background(), 6*time.Second)
	baseDur, baseErr := proxy.RunBaselineCheck(baseCtx, cfg.ConnectIP, cfg.ConnectPort)
	baseCancel()
	if baseErr == nil {
		fmt.Printf("  direct HTTPS succeeded in %dms (target may not be blocked on this IP)\n\n", baseDur.Milliseconds())
	} else {
		fmt.Printf("  direct HTTPS failed in %dms (%s): %v\n\n", baseDur.Milliseconds(), proxy.ClassifyTestError(baseErr), baseErr)
	}

	cases := proxy.MatrixCases()
	if extended {
		cases = append(proxy.ExtendedMatrixCases(), cases...)
	}

	fmt.Println("Matrix")
	fmt.Printf("%-8s %-6s %-24s %-8s %-6s %s\n", "UTLS", "Repeat", "Strategy", "Latency", "Result", "Detail")

	progress := func(r proxy.MatrixResult) {
		label := "PASS"
		detail := ""
		if !r.Pass {
			label = "FAIL"
			if r.ErrClass != "" {
				detail = fmt.Sprintf("[%s] %v", r.ErrClass, r.Err)
			} else if r.Err != nil {
				detail = r.Err.Error()
			}
		}
		fmt.Printf("%-8s %-6d %-24s %-8s %-6s %s\n",
			r.Case.UTLS, r.Case.FakeRepeat, r.Case.StrategyLabel(),
			fmt.Sprintf("%dms", r.Duration.Milliseconds()), label, detail)
	}

	runOpts := proxy.MatrixRunOptions{
		Cases:           cases,
		StopOnFirstPass: stopOnFirst,
		Requests:        requests,
	}
	results, err := proxy.RunMethodMatrixWithOptions(context.Background(), cfg, injector, runOpts, progress)
	if err != nil {
		return err
	}

	passed := 0
	var fastest *proxy.MatrixResult
	for i := range results {
		r := &results[i]
		if r.Pass {
			passed++
			if fastest == nil || r.Duration < fastest.Duration {
				fastest = r
			}
		}
	}

	if fastest != nil {
		fmt.Printf("\nRecommended (fastest passing: %s, %dms):\n", fastest.Case.String(), fastest.Duration.Milliseconds())
		fmt.Printf("  CLI: %s\n", proxy.FormatRecommendedCLI(os.Args[0], cfg, injector, fastest.Case))
		fmt.Printf("\n  config.ini:\n")
		for _, line := range strings.Split(strings.TrimSpace(proxy.FormatRecommendedINI(cfg, injector, fastest.Case)), "\n") {
			fmt.Printf("    %s\n", line)
		}
	}

	if passed == 0 {
		return fmt.Errorf("method matrix: 0/%d passed", len(results))
	}
	fmt.Printf("\n%d/%d cases passed.\n", passed, len(results))
	return nil
}

func waitForExitKey() {
	if runtime.GOOS != "windows" {
		return
	}
	fmt.Fprint(os.Stderr, "\nPress Enter to exit...")
	_, _ = bufio.NewReader(os.Stdin).ReadBytes('\n')
	fmt.Fprintln(os.Stderr)
}

func requirePrivilegedOrExit() {
	ok, err := privilege.IsElevated()
	if err == nil && ok {
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Privilege check failed: %v\n", err)
	}
	fmt.Fprintf(os.Stderr, "This program needs elevated privileges; please %s.\n", privilege.Hint())
	waitForExitKey()
	os.Exit(1)
}

func loadInitialFileOptions(args []string) (config.FileOptions, string, error) {
	path, provided, err := configPathFromArgs(args)
	if err != nil {
		return config.FileOptions{}, "", err
	}
	if provided {
		opts, err := config.LoadFileOptions(path)
		return opts, path, err
	}
	const defaultPath = "config.ini"
	if _, err := os.Stat(defaultPath); err == nil {
		opts, err := config.LoadFileOptions(defaultPath)
		return opts, defaultPath, err
	} else if !os.IsNotExist(err) {
		return config.FileOptions{}, "", err
	}
	return config.FileOptions{}, "", nil
}

func configPathFromArgs(args []string) (path string, provided bool, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-config" || arg == "--config" {
			if i+1 >= len(args) {
				return "", true, fmt.Errorf("-config requires a path")
			}
			return args[i+1], true, nil
		}
		if strings.HasPrefix(arg, "-config=") {
			return strings.TrimPrefix(arg, "-config="), true, nil
		}
		if strings.HasPrefix(arg, "--config=") {
			return strings.TrimPrefix(arg, "--config="), true, nil
		}
	}
	return "", false, nil
}

func applyOptionDefaults(
	fileOpts config.FileOptions,
	optListen, optConnect, optFakeSNI, optUTLS, injectorMode *string,
	fakeRepeat *int,
	fakeDelay, ackTimeout *time.Duration,
	enableFragment *bool,
	fragmentDelay *time.Duration,
	sniChunk *int,
) {
	*fakeRepeat = 1
	*fakeDelay = 2 * time.Millisecond
	*ackTimeout = 2 * time.Second
	*fragmentDelay = 20 * time.Millisecond
	*sniChunk = packet.DefaultSNIChunkBytes

	if fileOpts.Has("listen") {
		*optListen = fileOpts.Listen
	}
	if fileOpts.Has("connect") {
		*optConnect = fileOpts.Connect
	}
	if fileOpts.Has("fake-sni") {
		*optFakeSNI = fileOpts.FakeSNI
	}
	if fileOpts.Has("fake-repeat") {
		*fakeRepeat = fileOpts.FakeRepeat
	}
	if fileOpts.Has("fake-delay") {
		*fakeDelay = fileOpts.FakeDelay
	}
	if fileOpts.Has("ack-timeout") {
		*ackTimeout = fileOpts.AckTimeout
	}
	if fileOpts.Has("injector") {
		*injectorMode = fileOpts.Injector
	}
	if fileOpts.Has("utls") {
		*optUTLS = fileOpts.UTLS
	}
	if fileOpts.Has("enable-fragment") {
		*enableFragment = fileOpts.EnableFragment
	}
	if fileOpts.Has("fragment-delay") {
		*fragmentDelay = fileOpts.FragmentDelay
	}
	if fileOpts.Has("sni-chunk") {
		*sniChunk = fileOpts.SNIChunk
	}
}
