// Package proxy is the SNI-spoofing TCP proxy core, shared between the CLI
// (root main package) and the Wails GUI (gui/). It owns the accept loop,
// per-connection handling, fake ClientHello injection, and fragmentation
// logic; callers pass in a Config + Options and an optional *log.Logger
// for output capture.
package proxy

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"sni-spoofing-go/config"
	"sni-spoofing-go/injection"
	"sni-spoofing-go/network"
	"sni-spoofing-go/packet"

	utls "github.com/refraction-networking/utls"
)

const (
	firstClientHelloTimeout = 10 * time.Second
	halfCloseDrainTimeout   = 2 * time.Second
	multiIPDialTimeout      = 4 * time.Second
	multiIPDialTotalTimeout = 15 * time.Second
	maxConcurrentConns      = 512
	StartReadyTimeout       = 15 * time.Second
	minTemplatePoolSize     = 4
)

// Options controls one proxy run. Zero values are fine for booleans; the
// caller must pick sensible defaults for durations and counts (see the CLI's
// applyOptionDefaults for the source of truth).
type Options struct {
	FakeRepeat      int
	FakeDelay       time.Duration
	EnableFragment  bool
	SplitTLSRecord  bool
	FragmentDelay   time.Duration
	SNIChunk        int
	AckTimeout      time.Duration
	Quiet           bool
	Injector        injection.InjectorMode
	FakeTTL         int
	FakeAutoTTL     int
	FakeBadChecksum bool
	FakeBadTS       bool
	FakeMD5Sig      bool
	FakeNoAck       bool
	FakeRST         bool
	FakeRSTRepeat   int
	WrongSeqOffset  uint32

	// Multi-IP active health probing (opt-in; passive failover is automatic
	// whenever cfg.ExplicitMultiIP is true).
	AutoSwitch          bool
	SwitchProbeSNI      string
	SwitchProbeInterval time.Duration
	SwitchMaxLatency    time.Duration

	// Logger receives info/error lines. Nil falls back to log.Default(),
	// which the CLI relies on. The GUI passes a logger backed by a writer
	// that fans each line out as a Wails event.
	Logger *log.Logger
}

func (o *Options) logger() *log.Logger {
	if o.Logger != nil {
		return o.Logger
	}
	return log.Default()
}

// Ready is sent on the ready channel exactly once when the listener is up,
// or with err set when start-up failed. The CLI ignores it; the method matrix
// uses it to know when to start firing test requests.
type Ready struct {
	ListenAddr string
	Err        error
}

// Run is the proxy's accept loop. It blocks until ctx is cancelled or a
// fatal injector error occurs. ready (if non-nil) receives one Ready message
// once the listener is bound (or immediately on a start-up error).
func Run(ctx context.Context, cfg *config.Config, opts Options, ready chan<- Ready) error {
	logger := opts.logger()
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	pool, err := newFakeTemplatePool(runCtx, cfg.FakeSNI, cfg.UTLSClientHello)
	if err != nil {
		wrapped := fmt.Errorf("ClientHello build: %w", err)
		if ready != nil {
			ready <- Ready{Err: wrapped}
		}
		return wrapped
	}

	interfaceIPv4 := network.GetDefaultInterfaceIPv4(cfg.ConnectIP)
	if interfaceIPv4 == "" {
		err := fmt.Errorf("failed to detect local interface IPv4 address")
		if ready != nil {
			ready <- Ready{Err: err}
		}
		return err
	}
	if !opts.Quiet {
		logger.Printf("iface: %s", interfaceIPv4)
	}

	fakeInjector, err := injection.NewFakeTcpInjector(interfaceIPv4, cfg.ConnectIPv4s, uint16(cfg.ConnectPort), opts.Injector)
	if err != nil {
		wrapped := fmt.Errorf("failed to create injector: %w", err)
		if ready != nil {
			ready <- Ready{Err: wrapped}
		}
		return wrapped
	}
	defer fakeInjector.Close()

	injectorErr := make(chan error, 1)
	go func() {
		if err := fakeInjector.Start(); err != nil {
			injectorErr <- err
		}
	}()
	if err := fakeInjector.WaitInjectorReady(); err != nil {
		if ready != nil {
			ready <- Ready{Err: err}
		}
		return fmt.Errorf("injector: %w", err)
	}

	listenAddr := net.JoinHostPort(cfg.ListenHost, strconv.Itoa(cfg.ListenPort))
	listener, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		if ready != nil {
			ready <- Ready{Err: err}
		}
		return fmt.Errorf("failed to listen: %w", err)
	}
	defer listener.Close()

	var fatalInjectorErr atomic.Pointer[error]
	go func() {
		select {
		case <-runCtx.Done():
		case err := <-injectorErr:
			fatalInjectorErr.Store(&err)
			runCancel()
		}
		_ = listener.Close()
		fakeInjector.Close()
	}()

	switcher := newIPSelector(cfg.ConnectIPv4s, cfg.ExplicitMultiIP || opts.AutoSwitch, opts.AutoSwitch, logger, opts.Quiet)
	if !opts.Quiet {
		logger.Printf("listen: %s", listener.Addr().String())
		if len(cfg.ConnectIPv4s) > 1 {
			mode := "dial-fallback"
			if opts.AutoSwitch {
				mode = "auto-switch"
			} else if cfg.ExplicitMultiIP {
				mode = "passive-failover"
			}
			logger.Printf("upstream pool: %d IPs (active %s, mode %s)", len(cfg.ConnectIPv4s), switcher.Current(), mode)
		}
	}
	if opts.AutoSwitch && len(cfg.ConnectIPv4s) > 1 {
		probeSNI := strings.TrimSpace(opts.SwitchProbeSNI)
		if probeSNI == "" {
			probeSNI = strings.TrimSpace(strings.Split(cfg.FakeSNI, ",")[0])
			if !opts.Quiet {
				logger.Printf("warn: -switch-probe-sni not set; falling back to %q (set a real target SNI for stronger spoof verification)", probeSNI)
			}
		}
		go switcher.runAutoSwitchLoop(runCtx, opts.SwitchProbeInterval, opts.SwitchMaxLatency, func(pCtx context.Context, ip string) (time.Duration, error) {
			return probeTargetIP(pCtx, ip, probeSNI, cfg, interfaceIPv4, pool, fakeInjector, opts)
		})
	}
	if ready != nil {
		ready <- Ready{ListenAddr: listener.Addr().String()}
	}

	sem := make(chan struct{}, maxConcurrentConns)
	var acceptBackoff time.Duration

	for {
		incomingSock, err := listener.Accept()
		if err != nil {
			if errPtr := fatalInjectorErr.Load(); errPtr != nil {
				return fmt.Errorf("injector: %w", *errPtr)
			}
			if runCtx.Err() != nil {
				return nil
			}
			if !opts.Quiet {
				logger.Printf("error: accept error: %v", err)
			}
			if acceptBackoff == 0 {
				acceptBackoff = 5 * time.Millisecond
			} else if acceptBackoff < time.Second {
				acceptBackoff = min(acceptBackoff*2, time.Second)
			}
			select {
			case <-time.After(acceptBackoff):
			case <-runCtx.Done():
				if errPtr := fatalInjectorErr.Load(); errPtr != nil {
					return fmt.Errorf("injector: %w", *errPtr)
				}
				return nil
			}
			continue
		}
		acceptBackoff = 0

		if tc, ok := incomingSock.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(11 * time.Second)
		}

		select {
		case sem <- struct{}{}:
		case <-runCtx.Done():
			_ = incomingSock.Close()
			if errPtr := fatalInjectorErr.Load(); errPtr != nil {
				return fmt.Errorf("injector: %w", *errPtr)
			}
			return nil
		}

		go func() {
			defer func() { <-sem }()
			handleConnection(runCtx, incomingSock, cfg, interfaceIPv4, pool, fakeInjector, switcher, opts, nil)
		}()
	}
}

func newFakeConn(
	interfaceIPv4, connectIP string, connectPort int, srcPort uint16,
	fakeData []byte, bypassMethod string, incomingSock net.Conn, opts Options,
) *injection.FakeInjectiveConnection {
	conn := injection.NewFakeInjectiveConnection(
		nil, interfaceIPv4, connectIP, srcPort, uint16(connectPort),
		fakeData, bypassMethod, incomingSock, opts.FakeRepeat, opts.FakeDelay, opts.FragmentDelay,
	)
	conn.FakeTTL = opts.FakeTTL
	conn.FakeAutoTTL = opts.FakeAutoTTL
	conn.FakeBadChecksum = opts.FakeBadChecksum
	conn.FakeBadTS = opts.FakeBadTS
	conn.FakeMD5Sig = opts.FakeMD5Sig
	conn.FakeNoAck = opts.FakeNoAck
	conn.FakeRST = opts.FakeRST
	conn.FakeRSTRepeat = opts.FakeRSTRepeat
	conn.WrongSeqOffset = opts.WrongSeqOffset
	return conn
}

func handleConnectionToIP(
	ctx context.Context,
	incomingSock net.Conn,
	targetIP string,
	cfg *config.Config,
	interfaceIPv4 string,
	pool *fakeTemplatePool,
	fakeInjector injection.TCPInjector,
	opts Options,
	upstreamErr *atomic.Pointer[error],
) {
	// Pin a single-IP selector with failover disabled so probes test targetIP exclusively.
	pinned := newIPSelector([]string{targetIP}, false, false, opts.logger(), true)
	handleConnection(ctx, incomingSock, cfg, interfaceIPv4, pool, fakeInjector, pinned, opts, upstreamErr)
}

func handleConnection(
	ctx context.Context,
	incomingSock net.Conn,
	cfg *config.Config,
	interfaceIPv4 string,
	pool *fakeTemplatePool,
	fakeInjector injection.TCPInjector,
	switcher *ipSelector,
	opts Options,
	upstreamErr *atomic.Pointer[error],
) {
	logger := opts.logger()
	var (
		outgoingSock net.Conn
		conn         *injection.FakeInjectiveConnection
		monitoring   bool
		outSockRef   atomic.Pointer[net.Conn]
	)
	stopCancel := context.AfterFunc(ctx, func() {
		_ = incomingSock.Close()
		if p := outSockRef.Load(); p != nil {
			_ = (*p).Close()
		}
	})
	defer func() {
		stopCancel()
		if r := recover(); r != nil && !opts.Quiet {
			logger.Printf("error: panic in handle: %v", r)
		}
		if monitoring && conn != nil {
			stopMonitoring(fakeInjector, conn)
		}
		if outgoingSock != nil {
			_ = outgoingSock.Close()
		}
		_ = incomingSock.Close()
	}()

	fakeData, err := pool.Next()
	if err != nil {
		if !opts.Quiet {
			logger.Printf("error: clone fake ClientHello: %v", err)
		}
		return
	}

	// Overlap reading the client's real ClientHello with the upstream TCP handshake
	// and fake-ACK wait whenever fragmentation or TLS record splitting is enabled.
	type chReadResult struct {
		rec []byte
		err error
	}
	var chReadCh chan chReadResult
	needFragment := opts.EnableFragment || opts.SplitTLSRecord
	if needFragment {
		chReadCh = make(chan chReadResult, 1)
		go func() {
			if err := incomingSock.SetReadDeadline(time.Now().Add(firstClientHelloTimeout)); err != nil {
				chReadCh <- chReadResult{err: err}
				return
			}
			rec, rerr := packet.ReadFirstTLSRecord(incomingSock)
			_ = incomingSock.SetReadDeadline(time.Time{})
			chReadCh <- chReadResult{rec: rec, err: rerr}
		}()
	}

	candidates := switcher.OrderedCandidates()
	dialLoopCtx := ctx
	var dialLoopCancel context.CancelFunc
	if len(candidates) > 1 {
		dialLoopCtx, dialLoopCancel = context.WithTimeout(ctx, multiIPDialTotalTimeout)
		defer dialLoopCancel()
	}
	var dialErr error
	var usedIP string
	for _, targetIP := range candidates {
		if ctx.Err() != nil {
			return
		}
		if dialLoopCtx.Err() != nil {
			if dialErr == nil {
				dialErr = dialLoopCtx.Err()
			}
			break
		}
		dialCtx := dialLoopCtx
		var dialCancel context.CancelFunc
		if len(candidates) > 1 {
			dialCtx, dialCancel = context.WithTimeout(dialLoopCtx, multiIPDialTimeout)
		}
		outgoingSock, conn, _, dialErr = dialOutgoing(
			dialCtx, interfaceIPv4, targetIP, cfg.ConnectPort,
			fakeData, "wrong_seq", incomingSock, fakeInjector, opts,
		)
		if dialCancel != nil {
			dialCancel()
		}
		if dialErr == nil {
			usedIP = targetIP
			break
		}
		if ctx.Err() != nil {
			return
		}
		switcher.RecordFailure(targetIP)
		if !opts.Quiet {
			logger.Printf("warn: connect %s:%d failed: %v", targetIP, cfg.ConnectPort, dialErr)
		}
	}
	if dialErr != nil {
		if !opts.Quiet {
			logger.Printf("error: failed to connect to %d upstream IP(s) on port %d: %v", len(candidates), cfg.ConnectPort, dialErr)
		}
		return
	}
	monitoring = true
	outSockRef.Store(&outgoingSock)
	if ctx.Err() != nil {
		return
	}

	conn.Mu.Lock()
	conn.Sock = outgoingSock
	conn.Mu.Unlock()

	timer := time.NewTimer(opts.AckTimeout)
	defer timer.Stop()
	select {
	case msg := <-conn.T2aChan:
		if msg == "unexpected_close" {
			if switcher != nil {
				switcher.RecordFailure(usedIP)
			}
			if !opts.Quiet {
				logger.Printf("warn: proxy: injector aborted handshake")
			}
			return
		}
		if msg != "fake_data_ack_recv" {
			if switcher != nil {
				switcher.RecordFailure(usedIP)
			}
			if !opts.Quiet {
				logger.Printf("warn: unexpected t2a msg: %q", msg)
			}
			return
		}
	case <-timer.C:
		if switcher != nil {
			switcher.RecordFailure(usedIP)
		}
		if !opts.Quiet {
			logger.Printf("warn: proxy: ACK timeout after %v", opts.AckTimeout)
		}
		return
	case <-ctx.Done():
		return
	}

	stopMonitoring(fakeInjector, conn)
	monitoring = false

	if opts.FakeDelay > 0 {
		select {
		case <-time.After(opts.FakeDelay):
		case <-ctx.Done():
			return
		}
	}

	if needFragment {
		var res chReadResult
		select {
		case res = <-chReadCh:
		case <-ctx.Done():
			return
		}
		if res.err != nil {
			if !opts.Quiet {
				logger.Printf("error: ClientHello read: %v", res.err)
			}
			return
		}
		if err := writeFragmentedClientHello(outgoingSock, res.rec, opts.FragmentDelay, opts.SNIChunk, opts.SplitTLSRecord, false, !opts.Quiet, logger); err != nil {
			if switcher != nil {
				switcher.RecordFailure(usedIP)
			}
			if !opts.Quiet {
				logger.Printf("error: ClientHello fragment: %v", err)
			}
			return
		}
	}
	var onResult func(ok bool)
	var onLiveSuccess func()
	var onLiveStart, onLiveEnd func()
	if switcher != nil {
		onResult = func(ok bool) {
			if ok {
				switcher.RecordSuccess(usedIP)
			} else {
				switcher.RecordFailure(usedIP)
			}
		}
		onLiveSuccess = func() {
			switcher.RecordLiveSuccess(usedIP)
		}
		onLiveStart = func() {
			switcher.AddActiveLiveConn(usedIP)
		}
		onLiveEnd = func() {
			switcher.RemoveActiveLiveConn(usedIP)
		}
	}

	relayWithOptionalHRR(incomingSock, outgoingSock, needFragment, opts, logger, onResult, onLiveSuccess, upstreamErr, onLiveStart, onLiveEnd)
}

type serverHelloPeek struct {
	prefixLen   int64
	isHRR       bool
	isAlert     bool
	isTruncated bool
	validSH     bool
	emptyErr    error
	writeErr    error
}

func peekAndForwardServerHello(incomingSock, outgoingSock net.Conn, timeout time.Duration, peerDone *atomic.Bool, upstreamErr *atomic.Pointer[error], recordTimeoutErr bool) serverHelloPeek {
	prefix, perr := peekServerHelloPrefix(outgoingSock, timeout, peerDone)
	if len(prefix) == 0 && perr != nil {
		if upstreamErr != nil {
			kind := classifyRelayErr(perr)
			if kind != "" && (recordTimeoutErr || kind != "timeout") && !(kind == "timeout" && peerDone != nil && peerDone.Load()) {
				errCopy := perr
				upstreamErr.CompareAndSwap(nil, &errCopy)
			}
		}
		return serverHelloPeek{emptyErr: perr}
	}
	var pk serverHelloPeek
	if len(prefix) > 0 {
		pk.prefixLen = int64(len(prefix))
		pk.isAlert = prefix[0] == 21
		pk.isTruncated = perr != nil && prefix[0] == 22 && len(prefix) < 43
		_ = incomingSock.SetWriteDeadline(time.Now().Add(firstClientHelloTimeout))
		_, werr := incomingSock.Write(prefix)
		_ = incomingSock.SetWriteDeadline(time.Time{})
		if werr != nil {
			pk.writeErr = werr
			return pk
		}
		pk.isHRR = packet.IsHelloRetryRequest(prefix)
		pk.validSH = prefix[0] == 22 && len(prefix) >= 43 && prefix[5] == 2 && !pk.isHRR && !pk.isAlert && !pk.isTruncated
	}
	return pk
}

func relayWithOptionalHRR(incomingSock, outgoingSock net.Conn, checkHRR bool, opts Options, logger *log.Logger, onHandshakeResult func(ok bool), onLiveSuccess func(), upstreamErr *atomic.Pointer[error], liveHooks ...func()) {
	var onLiveStart, onLiveEnd func()
	if len(liveHooks) >= 2 {
		onLiveStart = liveHooks[0]
		onLiveEnd = liveHooks[1]
	}
	var pk serverHelloPeek
	if checkHRR {
		pk = peekAndForwardServerHello(incomingSock, outgoingSock, firstClientHelloTimeout, nil, upstreamErr, true)
		if pk.emptyErr != nil {
			if onHandshakeResult != nil {
				onHandshakeResult(false)
			}
			return
		}
		if pk.writeErr != nil {
			return
		}
	}
	var liveActive atomic.Bool
	startLive := func() {
		if onLiveStart != nil && liveActive.CompareAndSwap(false, true) {
			onLiveStart()
		} else if onLiveStart == nil && onLiveSuccess != nil && liveActive.CompareAndSwap(false, true) {
			onLiveSuccess()
		}
	}
	stopLive := func() {
		if onLiveEnd != nil && liveActive.CompareAndSwap(true, false) {
			onLiveEnd()
		}
	}
	defer stopLive()
	if pk.validSH {
		startLive()
	}

	type halfCloser interface{ CloseWrite() error }
	var serverDone, clientDone, hrrFailed atomic.Bool
	var (
		asyncPk           serverHelloPeek
		serverN           int64
		serverErr         error
		serverExitedEarly bool
		clientWasDone     bool
	)
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		if pk.isHRR {
			continueRelay, ch2Sent := forwardHRRClientHello2(incomingSock, outgoingSock, &serverDone, opts, logger)
			if !continueRelay {
				if onHandshakeResult != nil {
					onHandshakeResult(false)
				}
				hrrFailed.Store(true)
				clientDone.Store(true)
				if hc, ok := outgoingSock.(halfCloser); ok {
					_ = hc.CloseWrite()
				}
				_ = outgoingSock.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
				return
			}
			if ch2Sent {
				startLive()
			} else {
				// Client sent a non-ClientHello record (e.g., TLS Alert): forward
				// it cleanly without marking the IP healthy.
				hrrFailed.Store(true)
			}
		}
		_, _ = relay(outgoingSock, incomingSock, "client->server", &serverDone, opts.Quiet, logger)
		clientDone.Store(true)
		if hc, ok := outgoingSock.(halfCloser); ok {
			_ = hc.CloseWrite()
		}
		_ = outgoingSock.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		defer func() {
			serverDone.Store(true)
			if hc, ok := incomingSock.(halfCloser); ok {
				_ = hc.CloseWrite()
				_ = incomingSock.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
			} else {
				_ = incomingSock.SetReadDeadline(time.Now())
			}
		}()

		// When fragmentation is off (checkHRR == false), peek the initial 43 bytes
		// concurrently with client->server so long-lived connections still register
		// activeLiveConns while keeping Linux splice(2) intact for io.Copy below.
		if !checkHRR && onLiveStart != nil {
			asyncPk = peekAndForwardServerHello(incomingSock, outgoingSock, firstClientHelloTimeout, &clientDone, upstreamErr, false)
			if asyncPk.writeErr != nil {
				serverExitedEarly = true
				return
			}
			if asyncPk.emptyErr != nil {
				kind := classifyRelayErr(asyncPk.emptyErr)
				if kind == "timeout" && !clientDone.Load() {
					// Idle browser preconnect socket: fall through to normal relay
					// without closing or blaming the upstream IP.
				} else {
					if (kind == "reset" || kind == "") && !clientDone.Load() && onHandshakeResult != nil {
						onHandshakeResult(false)
					}
					serverExitedEarly = true
					return
				}
			} else if asyncPk.validSH {
				startLive()
			}
		}

		serverN, serverErr = relay(incomingSock, outgoingSock, "server->client", &clientDone, opts.Quiet, logger)
		clientWasDone = clientDone.Load()
		if serverErr != nil && upstreamErr != nil {
			rkind := classifyRelayErr(serverErr)
			if rkind != "" && !(rkind == "timeout" && clientWasDone) {
				errCopy := serverErr
				upstreamErr.CompareAndSwap(nil, &errCopy)
			}
		}
	}()

	<-done
	<-done

	if !serverExitedEarly {
		rkind := classifyRelayErr(serverErr)
		totalBytes := pk.prefixLen + asyncPk.prefixLen + serverN
		postSHReset := rkind == "reset" && !clientWasDone && serverN == 0
		if postSHReset {
			if onHandshakeResult != nil {
				onHandshakeResult(false)
			}
		} else if totalBytes > 0 && !pk.isAlert && !pk.isTruncated && !asyncPk.isAlert && !asyncPk.isTruncated && !hrrFailed.Load() {
			if onHandshakeResult != nil {
				onHandshakeResult(true)
			}
		}
		// Refresh live success only on clean server-side EOF (serverErr == nil)
		// with enough bytes to rule out a bare 7-byte TLS Alert.
		if serverErr == nil && totalBytes >= 43 && !pk.isAlert && !pk.isTruncated && !asyncPk.isAlert && !asyncPk.isTruncated && !hrrFailed.Load() && (!checkHRR || pk.validSH || pk.isHRR) {
			if onLiveSuccess != nil {
				onLiveSuccess()
			}
		}
	}
}

// peekServerHelloPrefix reads up to 43 initial bytes from the server so we can
// detect a TLS 1.3 HelloRetryRequest without stalling non-TLS or short records.
func peekServerHelloPrefix(outgoingSock net.Conn, timeout time.Duration, peerDone *atomic.Bool) ([]byte, error) {
	const hrrHeaderLen = 43
	buf := make([]byte, hrrHeaderLen)
	if peerDone != nil && peerDone.Load() {
		_ = outgoingSock.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
	} else {
		_ = outgoingSock.SetReadDeadline(time.Now().Add(timeout))
		if peerDone != nil && peerDone.Load() {
			_ = outgoingSock.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
		}
	}
	defer func() {
		if peerDone != nil && peerDone.Load() {
			_ = outgoingSock.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
			return
		}
		_ = outgoingSock.SetReadDeadline(time.Time{})
		if peerDone != nil && peerDone.Load() {
			_ = outgoingSock.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
		}
	}()

	n := 0
	var lastErr error
	for n < hrrHeaderLen {
		k, err := outgoingSock.Read(buf[n:])
		if k > 0 {
			n += k
			if buf[0] != 22 {
				break
			}
			if n >= 6 && buf[5] != 2 {
				break
			}
		}
		if err != nil {
			lastErr = err
			break
		}
	}
	return buf[:n], lastErr
}

// forwardHRRClientHello2 reads the client's post-HRR TLS record(s): an optional
// ChangeCipherSpec (forwarded verbatim) followed by ClientHello #2 (sent through
// writeFragmentedClientHello with the active fragmentation/record-split options).
// Returns (continueRelay, ch2Sent). A client Alert returns (true, false) when
// forwarded cleanly so the relay drains without marking the IP healthy.
func forwardHRRClientHello2(incomingSock, outgoingSock net.Conn, serverDone *atomic.Bool, opts Options, logger *log.Logger) (bool, bool) {
	applyDoneDeadline := func() {
		if _, ok := incomingSock.(interface{ CloseWrite() error }); ok {
			_ = incomingSock.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
		} else {
			_ = incomingSock.SetReadDeadline(time.Now())
		}
	}
	if serverDone != nil && serverDone.Load() {
		return false, false
	}
	_ = incomingSock.SetReadDeadline(time.Now().Add(firstClientHelloTimeout))
	if serverDone != nil && serverDone.Load() {
		applyDoneDeadline()
		return false, false
	}
	defer func() {
		if serverDone != nil && serverDone.Load() {
			applyDoneDeadline()
			return
		}
		_ = incomingSock.SetReadDeadline(time.Time{})
		if serverDone != nil && serverDone.Load() {
			applyDoneDeadline()
		}
	}()

	seenCCS := false
	for i := 0; i < 2; i++ {
		rec, err := packet.ReadTLSRecord(incomingSock)
		if err != nil {
			return false, false
		}
		if rec[0] == 20 && !seenCCS {
			seenCCS = true
			_ = outgoingSock.SetWriteDeadline(time.Now().Add(firstClientHelloTimeout))
			_, werr := outgoingSock.Write(rec)
			_ = outgoingSock.SetWriteDeadline(time.Time{})
			if werr != nil {
				return false, false
			}
			continue
		}
		if rec[0] == 22 && len(rec) >= 6 && rec[5] == 1 {
			if err := writeFragmentedClientHello(outgoingSock, rec, opts.FragmentDelay, opts.SNIChunk, opts.SplitTLSRecord, false, !opts.Quiet, logger); err != nil {
				if !opts.Quiet {
					logger.Printf("error: HRR ClientHello #2 fragment: %v", err)
				}
				return false, false
			}
			return true, true
		}
		// Non-ClientHello record (e.g. client Alert); forward verbatim and resume relay
		// without reporting a successful ClientHello #2 handshake.
		_ = outgoingSock.SetWriteDeadline(time.Now().Add(firstClientHelloTimeout))
		_, werr := outgoingSock.Write(rec)
		_ = outgoingSock.SetWriteDeadline(time.Time{})
		return werr == nil, false
	}
	return true, false
}

type fakeTemplateEntry struct {
	sni string
	rec []byte
}

// fakeTemplatePool serves cloned fake ClientHello records without blocking handshakes,
// refreshing uTLS templates asynchronously in the background so key_share, GREASE,
// and Chrome extension permutations rotate over time.
type fakeTemplatePool struct {
	ctx           context.Context
	legacy        bool
	clientHelloID utls.ClientHelloID
	mu            sync.RWMutex
	entries       []fakeTemplateEntry
	refreshSem    chan struct{}
}

func newFakeTemplatePool(ctx context.Context, fakeSNI, utlsName string) (*fakeTemplatePool, error) {
	var snis []string
	for _, part := range strings.Split(fakeSNI, ",") {
		if s := strings.TrimSpace(part); s != "" {
			snis = append(snis, s)
		}
	}
	if len(snis) == 0 {
		snis = []string{fakeSNI}
	}
	legacy := packet.IsLegacyUTLS(utlsName)
	var clientHelloID utls.ClientHelloID
	if !legacy {
		id, err := packet.ParseClientHelloID(utlsName)
		if err != nil {
			return nil, err
		}
		clientHelloID = id
	}

	poolSize := len(snis)
	if !legacy && poolSize < minTemplatePoolSize {
		poolSize = minTemplatePoolSize
	}

	p := &fakeTemplatePool{
		ctx:           ctx,
		legacy:        legacy,
		clientHelloID: clientHelloID,
		entries:       make([]fakeTemplateEntry, 0, poolSize),
		refreshSem:    make(chan struct{}, 1),
	}
	for i := 0; i < poolSize; i++ {
		sni := snis[i%len(snis)]
		rec, err := p.buildOne(sni)
		if err != nil {
			return nil, err
		}
		p.entries = append(p.entries, fakeTemplateEntry{sni: sni, rec: rec})
	}
	return p, nil
}

func (p *fakeTemplatePool) buildOne(sni string) ([]byte, error) {
	if p.legacy {
		return packet.BuildLegacyClientHelloRecord(sni)
	}
	return packet.BuildClientHelloRecord(sni, p.clientHelloID)
}

func (p *fakeTemplatePool) Next() ([]byte, error) {
	p.mu.RLock()
	idx := 0
	if len(p.entries) > 1 {
		idx = mrand.IntN(len(p.entries))
	}
	tpl := p.entries[idx].rec
	sni := p.entries[idx].sni
	p.mu.RUnlock()

	out, err := cloneFakeRecord(tpl)
	if err != nil {
		return nil, err
	}

	// Best-effort background rotation of this slot for fresh key_share/GREASE/extension order.
	if !p.legacy && p.ctx.Err() == nil {
		select {
		case p.refreshSem <- struct{}{}:
			go func(slot int, host string) {
				defer func() { <-p.refreshSem }()
				if p.ctx.Err() != nil {
					return
				}
				rec, err := p.buildOne(host)
				if err != nil {
					return
				}
				p.mu.Lock()
				p.entries[slot].rec = rec
				p.mu.Unlock()
			}(idx, sni)
		default:
		}
	}
	return out, nil
}

func cloneFakeRecord(tpl []byte) ([]byte, error) {
	out := make([]byte, len(tpl))
	copy(out, tpl)
	if len(out) >= 43 {
		var rnd [64]byte
		n := 32
		hasSessionID := len(out) >= 76 && out[43] == 32
		if hasSessionID {
			n = 64
		}
		if _, err := crand.Read(rnd[:n]); err != nil {
			return nil, err
		}
		copy(out[11:43], rnd[:32])
		if hasSessionID {
			copy(out[44:76], rnd[32:64])
		}
	}
	return out, nil
}

func writeFragmentedClientHello(outgoing net.Conn, rec []byte, delay time.Duration, sniChunkBytes int, splitTLSRecord, logEachFragment, logSummary bool, logger *log.Logger) error {
	var frags [][]byte
	mode := "tcp"
	if splitTLSRecord {
		if split, ok := packet.SplitTLSRecord(rec, true); ok {
			frags = split
			mode = "tls-record"
		}
	}
	if len(frags) == 0 {
		frags = packet.SplitClientHelloRecordRandom(rec, sniChunkBytes)
	}
	if logSummary {
		logger.Printf("fragment (%s): %d write(s), sni-chunk=%d, delay=%v", mode, nonEmptyFragments(frags), sniChunkBytes, delay)
	}
	var tcpFrag interface{ SetNoDelay(bool) error }
	if tc, ok := outgoing.(interface{ SetNoDelay(bool) error }); ok {
		tcpFrag = tc
	}
	if err := outgoing.SetWriteDeadline(time.Now().Add(firstClientHelloTimeout)); err != nil {
		return err
	}
	defer func() { _ = outgoing.SetWriteDeadline(time.Time{}) }()
	return packet.WriteClientHelloFragments(outgoing, frags, delay, tcpFrag, logEachFragment)
}

func nonEmptyFragments(frags [][]byte) int {
	n := 0
	for _, frag := range frags {
		if len(frag) > 0 {
			n++
		}
	}
	return n
}

func relay(dst, src net.Conn, dir string, peerDone *atomic.Bool, quiet bool, logger *log.Logger) (int64, error) {
	n, err := io.Copy(dst, src)
	if quiet || err == nil || logger == nil {
		return n, err
	}
	kind := classifyRelayErr(err)
	if kind == "" || (kind == "timeout" && peerDone != nil && peerDone.Load()) {
		return n, err
	}
	logger.Printf("relay %s: %s after %d bytes", dir, kind, n)
	return n, err
}

func classifyRelayErr(err error) string {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return ""
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "reset"
	}
	if errors.Is(err, syscall.EPIPE) {
		return "broken-pipe"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection reset"), strings.Contains(msg, "forcibly closed"), strings.Contains(msg, "aborted by the software"):
		return "reset"
	case strings.Contains(msg, "broken pipe"):
		return "broken-pipe"
	case strings.Contains(msg, "use of closed network connection"):
		return ""
	default:
		return "error"
	}
}

func stopMonitoring(fakeInjector injection.TCPInjector, conn *injection.FakeInjectiveConnection) {
	conn.Mu.Lock()
	conn.Monitor = false
	conn.Mu.Unlock()
	fakeInjector.UnregisterConn(conn)
}
