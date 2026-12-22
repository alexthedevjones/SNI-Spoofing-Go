// Package proxy is the SNI-spoofing TCP proxy core, shared between the CLI
// (root main package) and the Wails GUI (gui/). It owns the accept loop,
// per-connection handling, fake ClientHello injection, and fragmentation
// logic; callers pass in a Config + Options and an optional *log.Logger
// for output capture.
package proxy

import (
	"context"
	crand "crypto/rand"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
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
	maxConcurrentConns      = 512
	StartReadyTimeout       = 15 * time.Second
)

// Options controls one proxy run. Zero values are fine for booleans; the
// caller must pick sensible defaults for durations and counts (see the CLI's
// applyOptionDefaults for the source of truth).
type Options struct {
	FakeRepeat     int
	FakeDelay      time.Duration
	EnableFragment bool
	FragmentDelay  time.Duration
	SNIChunk       int
	AckTimeout     time.Duration
	Quiet          bool
	Injector       injection.InjectorMode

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

	fakeTemplates, err := buildFakeTemplates(cfg.FakeSNI, cfg.UTLSClientHello)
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
		case <-ctx.Done():
		case err := <-injectorErr:
			fatalInjectorErr.Store(&err)
		}
		_ = listener.Close()
		fakeInjector.Close()
	}()

	if !opts.Quiet {
		logger.Printf("listen: %s", listener.Addr().String())
	}
	if ready != nil {
		ready <- Ready{ListenAddr: listener.Addr().String()}
	}

	sem := make(chan struct{}, maxConcurrentConns)
	var acceptBackoff time.Duration

	for {
		incomingSock, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errPtr := fatalInjectorErr.Load(); errPtr != nil {
				return fmt.Errorf("injector: %w", *errPtr)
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
			case <-ctx.Done():
				return nil
			}
			continue
		}
		acceptBackoff = 0

		if tc, ok := incomingSock.(*net.TCPConn); ok {
			tc.SetKeepAlive(true)
			tc.SetKeepAlivePeriod(11 * time.Second)
		}

		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			_ = incomingSock.Close()
			return nil
		}

		go func() {
			defer func() { <-sem }()
			handleConnection(ctx, incomingSock, cfg, interfaceIPv4, fakeTemplates, fakeInjector, opts)
		}()
	}
}

func handleConnection(
	ctx context.Context,
	incomingSock net.Conn,
	cfg *config.Config,
	interfaceIPv4 string,
	fakeTemplates [][]byte,
	fakeInjector injection.TCPInjector,
	opts Options,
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

	fakeData := cloneFakeClientHello(fakeTemplates)

	var err error
	outgoingSock, conn, _, err = dialOutgoing(
		interfaceIPv4, cfg.ConnectIP, cfg.ConnectPort,
		fakeData, "wrong_seq", opts.FakeRepeat, opts.FakeDelay, opts.FragmentDelay, incomingSock, fakeInjector,
	)
	if err != nil {
		if !opts.Quiet {
			logger.Printf("error: failed to connect to %s:%d: %v", cfg.ConnectIP, cfg.ConnectPort, err)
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

	if tc, ok := outgoingSock.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(11 * time.Second)
	}

	timer := time.NewTimer(opts.AckTimeout)
	defer timer.Stop()
	select {
	case msg := <-conn.T2aChan:
		if msg == "unexpected_close" {
			if !opts.Quiet {
				logger.Printf("warn: proxy: injector aborted handshake")
			}
			return
		}
		if msg != "fake_data_ack_recv" {
			if !opts.Quiet {
				logger.Printf("warn: unexpected t2a msg: %q", msg)
			}
			return
		}
	case <-timer.C:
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

	if opts.EnableFragment {
		if err := forwardFragmentedClientHello(incomingSock, outgoingSock, opts.FragmentDelay, opts.SNIChunk, false, !opts.Quiet, logger); err != nil {
			if !opts.Quiet {
				logger.Printf("error: ClientHello fragment: %v", err)
			}
			return
		}
	}

	type halfCloser interface{ CloseWrite() error }
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		relay(outgoingSock, incomingSock)
		if hc, ok := outgoingSock.(halfCloser); ok {
			_ = hc.CloseWrite()
		}
		_ = outgoingSock.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		relay(incomingSock, outgoingSock)
		if hc, ok := incomingSock.(halfCloser); ok {
			_ = hc.CloseWrite()
		}
		_ = incomingSock.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
	}()

	<-done
	<-done
}

func buildFakeTemplates(fakeSNI, utlsName string) ([][]byte, error) {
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
	templates := make([][]byte, 0, len(snis))
	for _, sni := range snis {
		var (
			rec []byte
			err error
		)
		if legacy {
			rec, err = packet.BuildLegacyClientHelloRecord(sni)
		} else {
			rec, err = packet.BuildClientHelloRecord(sni, clientHelloID)
		}
		if err != nil {
			return nil, err
		}
		templates = append(templates, rec)
	}
	return templates, nil
}

func cloneFakeClientHello(templates [][]byte) []byte {
	tpl := templates[0]
	if len(templates) > 1 {
		tpl = templates[mrand.IntN(len(templates))]
	}
	out := make([]byte, len(tpl))
	copy(out, tpl)
	if len(out) >= 43 {
		_, _ = crand.Read(out[11:43])
	}
	if len(out) >= 76 && out[43] == 32 {
		_, _ = crand.Read(out[44:76])
	}
	return out
}

func forwardFragmentedClientHello(incoming, outgoing net.Conn, delay time.Duration, sniChunkBytes int, logEachFragment, logSummary bool, logger *log.Logger) error {
	if err := incoming.SetReadDeadline(time.Now().Add(firstClientHelloTimeout)); err != nil {
		return err
	}
	rec, err := packet.ReadFirstTLSRecord(incoming)
	_ = incoming.SetReadDeadline(time.Time{})
	if err != nil {
		return err
	}
	frags := packet.SplitClientHelloRecord(rec, sniChunkBytes)
	if logSummary {
		logger.Printf("fragment: %d write(s), sni-chunk=%d, delay=%v", nonEmptyFragments(frags), sniChunkBytes, delay)
	}
	var tcpFrag *net.TCPConn
	if tc, ok := outgoing.(*net.TCPConn); ok {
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

func relay(dst, src net.Conn) {
	_, _ = io.Copy(dst, src)
}

func stopMonitoring(fakeInjector injection.TCPInjector, conn *injection.FakeInjectiveConnection) {
	conn.Mu.Lock()
	conn.Monitor = false
	conn.Mu.Unlock()
	fakeInjector.UnregisterConn(conn)
}
