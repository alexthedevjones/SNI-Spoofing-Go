package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"bufio"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestIPSelector_PassiveFailoverAndBackoff(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2", "104.1.1.3"}, true, false, log.New(io.Discard, "", 0), true)
	sel.now = func() time.Time { return now }

	if got := sel.Current(); got != "104.1.1.1" {
		t.Fatalf("initial active = %q, want 104.1.1.1", got)
	}

	// 2 failures should not switch yet.
	sel.RecordFailure("104.1.1.1")
	sel.RecordFailure("104.1.1.1")
	if got := sel.Current(); got != "104.1.1.1" {
		t.Fatalf("switched prematurely after 2 failures: %q", got)
	}

	// 3rd consecutive failure triggers passive failover to IP #2.
	sel.RecordFailure("104.1.1.1")
	if got := sel.Current(); got != "104.1.1.2" {
		t.Fatalf("after 3 failures active = %q, want 104.1.1.2", got)
	}

	// 104.1.1.1 should now be behind 104.1.1.3 in OrderedCandidates because it is in cooldown.
	cands := sel.OrderedCandidates()
	if len(cands) != 3 || cands[0] != "104.1.1.2" || cands[1] != "104.1.1.3" || cands[2] != "104.1.1.1" {
		t.Fatalf("unexpected candidates during cooldown: %v", cands)
	}

	// Advance past 2m cooldown: 104.1.1.1 returns ahead of 104.1.1.3 in standby order.
	now = now.Add(3 * time.Minute)
	cands = sel.OrderedCandidates()
	if cands[1] != "104.1.1.1" {
		t.Fatalf("expected 104.1.1.1 recovered after cooldown, got %v", cands)
	}
}

func TestIPSelector_NonActiveDialFailuresPenalizeStandby(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2", "104.1.1.3"}, true, false, log.New(io.Discard, "", 0), true)
	sel.now = func() time.Time { return now }

	for i := 0; i < passiveFailureThreshold; i++ {
		sel.RecordFailure("104.1.1.2")
	}
	if sel.Current() != "104.1.1.1" {
		t.Fatalf("non-active failures should not change active IP")
	}
	cands := sel.OrderedCandidates()
	if cands[1] != "104.1.1.3" || cands[2] != "104.1.1.2" {
		t.Fatalf("expected penalized standby 104.1.1.2 moved to back, got %v", cands)
	}
}

func TestIPSelector_ActiveProbingSkipsBrokenStandbyAndEnforcesHysteresisAndThrottle(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2", "104.1.1.3"}, true, true, log.New(io.Discard, "", 0), true)
	sel.now = func() time.Time { return now }
	sel.probeRetryDelay = 0

	// Active probing mode signals triggerCh instead of passively switching on live failures.
	for i := 0; i < passiveFailureThreshold; i++ {
		sel.RecordFailure("104.1.1.1")
	}
	if sel.Current() != "104.1.1.1" {
		t.Fatalf("expected active IP unchanged before spoof-verified probe")
	}
	select {
	case <-sel.triggerCh:
	default:
		t.Fatalf("expected triggerCh signal after %d failures", passiveFailureThreshold)
	}

	probe := func(_ context.Context, ip string) (time.Duration, error) {
		switch ip {
		case "104.1.1.2":
			return 0, errors.New("spoof blocked")
		case "104.1.1.3":
			return 180 * time.Millisecond, nil
		default:
			return 2500 * time.Millisecond, nil
		}
	}

	// Hard failure with bypassDwell on IP #1 should skip broken IP #2 and promote spoof-verified IP #3.
	if !sel.tryPromoteStandby(context.Background(), switchRequest{
		curIP:       "104.1.1.1",
		hardFail:    true,
		bypassDwell: true,
		maxLatency:  2 * time.Second,
	}, probe) {
		t.Fatalf("expected promotion to 104.1.1.3")
	}
	if got := sel.Current(); got != "104.1.1.3" {
		t.Fatalf("active = %q, want 104.1.1.3", got)
	}

	// Immediate second sweep is throttled by minStandbySweepInterval.
	calls := 0
	countingProbe := func(_ context.Context, ip string) (time.Duration, error) {
		calls++
		return 50 * time.Millisecond, nil
	}
	if sel.tryPromoteStandby(context.Background(), switchRequest{
		curIP:       "104.1.1.3",
		hardFail:    true,
		bypassDwell: true,
		maxLatency:  2 * time.Second,
	}, countingProbe) {
		t.Fatalf("expected sweep throttled within minStandbySweepInterval")
	}
	if calls != 0 {
		t.Fatalf("expected 0 probe calls while throttled, got %d", calls)
	}

	// Stale expectedOld should be rejected by Promote.
	if sel.Promote("104.1.1.1", "104.1.1.2", true, "stale") {
		t.Fatalf("expected stale Promote to return false")
	}

	// Periodic hardFail (bypassDwell=false) is also blocked during dwell cooldown.
	now = now.Add(minStandbySweepInterval + time.Second)
	if sel.tryPromoteStandby(context.Background(), switchRequest{
		curIP:       "104.1.1.3",
		hardFail:    true,
		bypassDwell: false,
		maxLatency:  2 * time.Second,
	}, countingProbe) {
		t.Fatalf("expected periodic hardFail switch blocked during dwell cooldown")
	}

	// Latency-only switch blocked during hysteresis cooldown even after sweep throttle passes.
	if sel.tryPromoteStandby(context.Background(), switchRequest{
		curIP:       "104.1.1.3",
		hardFail:    false,
		bypassDwell: false,
		curLat:      2500 * time.Millisecond,
		maxLatency:  2 * time.Second,
	}, countingProbe) {
		t.Fatalf("expected latency switch blocked during hysteresis cooldown")
	}

	// After hysteresis cooldown expires, a meaningfully faster standby should be promoted.
	now = now.Add(switchHysteresisCooldown + time.Second)
	if !sel.tryPromoteStandby(context.Background(), switchRequest{
		curIP:       "104.1.1.3",
		hardFail:    false,
		bypassDwell: false,
		curLat:      2500 * time.Millisecond,
		maxLatency:  2 * time.Second,
	}, countingProbe) {
		t.Fatalf("expected latency switch after hysteresis cooldown")
	}
}

func TestIPSelector_ProbeWithRetryAbsorbsTransientErrorAndSkipsCertErr(t *testing.T) {
	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2"}, true, true, log.New(io.Discard, "", 0), true)
	sel.probeRetryDelay = 5 * time.Millisecond

	var attempts atomic.Int32
	lat, err, preempted := sel.probeWithRetry(context.Background(), "104.1.1.1", func(_ context.Context, _ string) (time.Duration, error) {
		if attempts.Add(1) == 1 {
			return 0, errors.New("http read: EOF")
		}
		return 120 * time.Millisecond, nil
	}, true)
	if err != nil || preempted || lat != 120*time.Millisecond || attempts.Load() != 2 {
		t.Fatalf("retry should absorb single EOF: lat=%v err=%v preempted=%v attempts=%d", lat, err, preempted, attempts.Load())
	}

	// Deterministic certificate verification errors should not retry.
	var certAttempts atomic.Int32
	_, err, _ = sel.probeWithRetry(context.Background(), "104.1.1.1", func(_ context.Context, _ string) (time.Duration, error) {
		certAttempts.Add(1)
		return 0, &tls.CertificateVerificationError{Err: errors.New("bad cert")}
	}, false)
	if err == nil || certAttempts.Load() != 1 {
		t.Fatalf("cert error should not retry: err=%v attempts=%d", err, certAttempts.Load())
	}
}

func TestIPSelector_ProbeWithRetryPreemptedByLiveTrigger(t *testing.T) {
	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2"}, true, true, log.New(io.Discard, "", 0), true)
	sel.probeRetryDelay = 2 * time.Second

	firstDone := make(chan struct{})
	var attempts atomic.Int32
	done := make(chan bool, 1)
	go func() {
		_, _, preempted := sel.probeWithRetry(context.Background(), "104.1.1.1", func(_ context.Context, _ string) (time.Duration, error) {
			if attempts.Add(1) == 1 {
				close(firstDone)
			}
			return 0, errors.New("http read: EOF")
		}, true)
		done <- preempted
	}()

	<-firstDone
	for i := 0; i < passiveFailureThreshold; i++ {
		sel.RecordFailure("104.1.1.1")
	}

	select {
	case preempted := <-done:
		if !preempted {
			t.Fatal("expected probeWithRetry to be preempted by triggerCh")
		}
		if attempts.Load() != 1 {
			t.Fatalf("expected 1 probe attempt when preempted, got %d", attempts.Load())
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("probeWithRetry was not preempted promptly by triggerCh")
	}
}

func TestIPSelector_LiveTrafficWeightingAndThreshold(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2"}, true, true, log.New(io.Discard, "", 0), true)
	sel.now = func() time.Time { return now }

	interval := 60 * time.Second
	if got := sel.probeFailureThreshold("104.1.1.1", interval); got != 2 {
		t.Fatalf("without live traffic threshold = %d, want 2", got)
	}

	sel.RecordLiveSuccess("104.1.1.1")
	if got := sel.probeFailureThreshold("104.1.1.1", interval); got != 3 {
		t.Fatalf("with fresh live traffic threshold = %d, want 3", got)
	}

	// A single transient live failure keeps threshold at 3; two pending failures drop it to 2.
	sel.RecordFailure("104.1.1.1")
	if got := sel.probeFailureThreshold("104.1.1.1", interval); got != 3 {
		t.Fatalf("with 1 transient live failure threshold = %d, want 3", got)
	}
	sel.RecordFailure("104.1.1.1")
	if got := sel.probeFailureThreshold("104.1.1.1", interval); got != 2 {
		t.Fatalf("with 2 pending live failures threshold = %d, want 2", got)
	}

	// Clearing live failure restores threshold 3 while still within 3*interval.
	sel.RecordSuccess("104.1.1.1")
	if got := sel.probeFailureThreshold("104.1.1.1", interval); got != 3 {
		t.Fatalf("after clearing failure threshold = %d, want 3", got)
	}

	// Live traffic remains fresh at 2*interval, then expires past 3*interval.
	now = now.Add(2 * interval)
	if got := sel.probeFailureThreshold("104.1.1.1", interval); got != 3 {
		t.Fatalf("at 2*interval threshold = %d, want 3", got)
	}
	now = now.Add(interval + time.Second)
	if got := sel.probeFailureThreshold("104.1.1.1", interval); got != 2 {
		t.Fatalf("with stale live traffic threshold = %d, want 2", got)
	}

	// Open verified live connection keeps threshold at 3 even after lastLiveSuccess ages out.
	sel.AddActiveLiveConn("104.1.1.1")
	now = now.Add(10 * interval)
	if got := sel.probeFailureThreshold("104.1.1.1", interval); got != 3 {
		t.Fatalf("with active live conn threshold = %d, want 3", got)
	}
	sel.RemoveActiveLiveConn("104.1.1.1")
	if got := sel.probeFailureThreshold("104.1.1.1", interval); got != 2 {
		t.Fatalf("after removing active live conn threshold = %d, want 2", got)
	}
}

func TestIPSelector_PeriodicProbeSuccessDoesNotWipeLiveFailures(t *testing.T) {
	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2"}, true, true, log.New(io.Discard, "", 0), true)
	sel.probeRetryDelay = 0

	// Record 2 live failures (1 shy of triggering failover).
	sel.RecordFailure("104.1.1.1")
	sel.RecordFailure("104.1.1.1")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	probed := make(chan struct{}, 4)
	go sel.runAutoSwitchLoop(ctx, 15*time.Millisecond, 2*time.Second, func(_ context.Context, _ string) (time.Duration, error) {
		select {
		case probed <- struct{}{}:
		default:
		}
		return 50 * time.Millisecond, nil
	})

	// Wait for at least one periodic probe to succeed.
	select {
	case <-probed:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for periodic probe")
	}
	time.Sleep(25 * time.Millisecond)

	// 3rd live failure should still trigger failover to 104.1.1.2 because periodic probe did not wipe failCounts.
	sel.RecordFailure("104.1.1.1")
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if sel.Current() == "104.1.1.2" {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected active IP to switch to 104.1.1.2 after 3rd live failure, still %q", sel.Current())
}

func TestIPSelector_BadProbesLogClamped(t *testing.T) {
	var buf bytes.Buffer
	var logMu sync.Mutex
	logger := log.New(&lockedWriter{mu: &logMu, w: &buf}, "", 0)

	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2"}, true, true, logger, false)
	sel.probeRetryDelay = 0

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var ticks atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		sel.runAutoSwitchLoop(ctx, 10*time.Millisecond, 2*time.Second, func(_ context.Context, ip string) (time.Duration, error) {
			if ip == "104.1.1.1" && ticks.Add(1) >= 8 {
				cancel()
			}
			return 0, errors.New("http read: EOF")
		})
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runAutoSwitchLoop did not stop")
	}

	logMu.Lock()
	out := buf.String()
	logMu.Unlock()
	if strings.Contains(out, "(3/2)") || strings.Contains(out, "(4/2)") {
		t.Fatalf("expected clamped badProbes display, got logs:\n%s", out)
	}
	if !strings.Contains(out, "(2/2)") {
		t.Fatalf("expected (2/2) log entry, got logs:\n%s", out)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestIPSelector_ConcurrentAccess(t *testing.T) {
	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2", "104.1.1.3", "104.1.1.4"}, true, false, log.New(io.Discard, "", 0), true)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				ip := sel.Current()
				_ = sel.OrderedCandidates()
				_ = sel.probeFailureThreshold(ip, 60*time.Second)
				switch (i + id) % 3 {
				case 0:
					sel.RecordFailure(ip)
				case 1:
					sel.RecordSuccess(ip)
				default:
					sel.RecordLiveSuccess(ip)
				}
			}
		}(g)
	}
	wg.Wait()
}

type errOnReadConn struct {
	net.Conn
	err error
}

func (c *errOnReadConn) Read(_ []byte) (int, error) {
	return 0, c.err
}

func TestRelayWithOptionalHRR_SurfacesUpstreamErrAndLiveSuccess(t *testing.T) {
	clientSide, proxyIn := net.Pipe()
	proxyOut, serverSide := net.Pipe()
	defer clientSide.Close()
	defer proxyIn.Close()
	defer proxyOut.Close()
	defer serverSide.Close()

	wantErr := errors.New("connection reset by peer")
	var upstreamErr atomic.Pointer[error]
	var liveCalled atomic.Bool

	done := make(chan struct{})
	go func() {
		defer close(done)
		relayWithOptionalHRR(proxyIn, &errOnReadConn{Conn: proxyOut, err: wantErr}, false, Options{Quiet: true}, nil, nil, func() {
			liveCalled.Store(true)
		}, &upstreamErr)
	}()

	start := time.Now()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relayWithOptionalHRR stalled on non-halfCloser net.Pipe()")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("expected immediate unblock on net.Pipe(), took %v", elapsed)
	}
	if liveCalled.Load() {
		t.Fatal("onLiveSuccess should not be called when 0 server bytes were relayed")
	}
	got := upstreamErr.Load()
	if got == nil || *got == nil || !errors.Is(*got, wantErr) {
		t.Fatalf("upstreamErr = %v, want %v", got, wantErr)
	}
}

func TestIPSelector_CleanPostTLSEOFRespectsHealthyLiveTraffic(t *testing.T) {
	var logBuf bytes.Buffer
	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2"}, true, true, log.New(&logBuf, "", 0), false)
	sel.probeRetryDelay = 0
	sel.AddActiveLiveConn("104.1.1.1")

	ctx, cancel := context.WithCancel(context.Background())
	var activeProbes atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		sel.runAutoSwitchLoop(ctx, 10*time.Millisecond, 2*time.Second, func(_ context.Context, ip string) (time.Duration, error) {
			if ip == "104.1.1.1" {
				if activeProbes.Add(1) >= 8 {
					cancel()
				}
				return 0, fmt.Errorf("http read: %w (%w)", io.EOF, errCleanPostTLSEOF)
			}
			return 20 * time.Millisecond, nil
		})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("runAutoSwitchLoop did not stop")
	}
	if got := sel.Current(); got != "104.1.1.1" {
		t.Fatalf("active IP switched to %s despite healthy live traffic on clean post-TLS EOF", got)
	}
	if !strings.Contains(logBuf.String(), "live traffic healthy; keeping active IP") {
		t.Fatalf("expected healthy live traffic log, got:\n%s", logBuf.String())
	}

	// Once idle (no active live conns and stale lastLiveSuccess), clean post-TLS EOF still switches.
	sel2 := newIPSelector([]string{"104.1.1.1", "104.1.1.2"}, true, true, log.New(io.Discard, "", 0), true)
	sel2.probeRetryDelay = 0
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		sel2.runAutoSwitchLoop(ctx2, 10*time.Millisecond, 2*time.Second, func(_ context.Context, ip string) (time.Duration, error) {
			if ip == "104.1.1.1" {
				return 0, fmt.Errorf("http read: %w (%w)", io.EOF, errCleanPostTLSEOF)
			}
			cancel2()
			return 20 * time.Millisecond, nil
		})
	}()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		cancel2()
		t.Fatal("idle runAutoSwitchLoop did not switch")
	}
	if got := sel2.Current(); got != "104.1.1.2" {
		t.Fatalf("idle active IP = %s, want 104.1.1.2", got)
	}
}

func TestIsDeterministicProbeErr_UTLSTypes(t *testing.T) {
	if !isDeterministicProbeErr(fmt.Errorf("tls handshake: %w", utls.AlertError(40))) {
		t.Fatal("expected utls.AlertError to be deterministic")
	}
	if !isDeterministicProbeErr(fmt.Errorf("tls handshake: %w", &utls.CertificateVerificationError{Err: errors.New("bad cert")})) {
		t.Fatal("expected *utls.CertificateVerificationError to be deterministic")
	}
	if isDeterministicProbeErr(fmt.Errorf("http read: %w", io.EOF)) {
		t.Fatal("io.EOF should not be deterministic")
	}
}

func TestNewProbeUTLSConn_NegotiatesHTTP11OverH2Server(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("method = %s, want HEAD", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	rawConn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial test server: %v", err)
	}
	defer rawConn.Close()

	serverName := "example.com"
	if len(srv.Certificate().DNSNames) > 0 {
		serverName = srv.Certificate().DNSNames[0]
	} else if len(srv.Certificate().IPAddresses) > 0 {
		serverName = srv.Certificate().IPAddresses[0].String()
	}
	uconn, err := newProbeUTLSConn(rawConn, serverName, roots)
	if err != nil {
		t.Fatalf("newProbeUTLSConn: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := uconn.HandshakeContext(ctx); err != nil {
		t.Fatalf("uTLS handshake failed: %v", err)
	}
	if proto := uconn.ConnectionState().NegotiatedProtocol; proto != "" && proto != "http/1.1" {
		t.Fatalf("NegotiatedProtocol = %q, want http/1.1", proto)
	}

	req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n", serverName, probeUserAgent)
	if _, err := uconn.Write([]byte(req)); err != nil {
		t.Fatalf("write HEAD: %v", err)
	}
	line, err := bufio.NewReader(uconn).ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if !strings.HasPrefix(line, "HTTP/1.1 204") {
		t.Fatalf("status line = %q, want HTTP/1.1 204...", line)
	}
}

func TestIPSelector_LiveDegradedPersistsAfterPassiveTrigger(t *testing.T) {
	sel := newIPSelector([]string{"104.1.1.1", "104.1.1.2"}, true, true, log.New(io.Discard, "", 0), true)
	interval := 60 * time.Second
	sel.AddActiveLiveConn("104.1.1.1")
	if !sel.hasHealthyLiveTraffic("104.1.1.1", interval) {
		t.Fatal("expected healthy live traffic with active conn")
	}
	// Three live failures fire triggerCh and zero failCounts, but must keep liveDegraded=true.
	sel.RecordFailure("104.1.1.1")
	sel.RecordFailure("104.1.1.1")
	sel.RecordFailure("104.1.1.1")
	if sel.hasHealthyLiveTraffic("104.1.1.1", interval) {
		t.Fatal("expected liveDegraded to force hasHealthyLiveTraffic=false after passive trigger")
	}
	if got := sel.probeFailureThreshold("104.1.1.1", interval); got != 2 {
		t.Fatalf("threshold after passive trigger = %d, want 2", got)
	}
	// Fresh verified live success clears liveDegraded.
	sel.RecordLiveSuccess("104.1.1.1")
	if !sel.hasHealthyLiveTraffic("104.1.1.1", interval) {
		t.Fatal("expected RecordLiveSuccess to clear liveDegraded")
	}
}
