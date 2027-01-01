package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sni-spoofing-go/config"
	"sni-spoofing-go/injection"

	utls "github.com/refraction-networking/utls"
)

const (
	passiveFailureThreshold    = 3
	defaultSwitchProbeInterval = 60 * time.Second
	defaultSwitchMaxLatency    = 2 * time.Second
	switchHysteresisCooldown   = 2 * time.Minute
	probeTimeout               = 5 * time.Second
	standbySweepTimeout        = 20 * time.Second
	probeRetryDelay            = time.Second
	minStandbySweepInterval    = 30 * time.Second
	probeUserAgent             = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
	liveTrafficWindowMult      = 3
)

// errCleanPostTLSEOF marks a probe whose TLS handshake and certificate
// verification succeeded, followed by a clean TCP FIN / TLS close_notify on
// the HTTP read with no upstream reset or timeout.
var errCleanPostTLSEOF = errors.New("clean EOF after verified TLS")

var ipBackoffSchedule = []time.Duration{
	2 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
}

type ipSelector struct {
	mu              sync.Mutex
	ips             []string
	idxByIP         map[string]int
	active          int
	passiveFailover bool
	activeProbing   bool
	failCounts      []int
	backoffSteps    []int
	cooldownUntil   []time.Time
	lastLiveSuccess []time.Time
	activeLiveConns []int
	liveDegraded    []bool
	lastSwitch      time.Time
	lastSweep       time.Time
	triggerCh       chan struct{}
	logger          *log.Logger
	quiet           bool
	now             func() time.Time
	probeRetryDelay time.Duration
}

type switchRequest struct {
	curIP          string
	hardFail       bool
	bypassDwell    bool
	activeCleanEOF bool
	curLat         time.Duration
	maxLatency     time.Duration
}

func newIPSelector(ips []string, passiveFailover, activeProbing bool, logger *log.Logger, quiet bool) *ipSelector {
	copied := append([]string(nil), ips...)
	idxByIP := make(map[string]int, len(copied))
	for i, ip := range copied {
		idxByIP[ip] = i
	}
	return &ipSelector{
		ips:             copied,
		idxByIP:         idxByIP,
		passiveFailover: passiveFailover && len(copied) > 1,
		activeProbing:   activeProbing && len(copied) > 1,
		failCounts:      make([]int, len(copied)),
		backoffSteps:    make([]int, len(copied)),
		cooldownUntil:   make([]time.Time, len(copied)),
		lastLiveSuccess: make([]time.Time, len(copied)),
		activeLiveConns: make([]int, len(copied)),
		liveDegraded:    make([]bool, len(copied)),
		triggerCh:       make(chan struct{}, 1),
		logger:          logger,
		quiet:           quiet,
		now:             time.Now,
		probeRetryDelay: probeRetryDelay,
	}
}

func (s *ipSelector) Current() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ips) == 0 {
		return ""
	}
	return s.ips[s.active]
}

// OrderedCandidates returns the active IP first, followed by non-cooled-down
// standbys in configured order, then cooled-down standbys by earliest expiry.
func (s *ipSelector) OrderedCandidates() []string {
	if len(s.ips) <= 1 {
		return s.ips
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.ips))
	out = append(out, s.ips[s.active])
	out = append(out, s.standbysLocked(s.active)...)
	return out
}

// StandbyCandidates returns all IPs other than excludeIP ordered by readiness.
func (s *ipSelector) StandbyCandidates(excludeIP string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	excludeIdx, ok := s.idxByIP[excludeIP]
	if !ok {
		excludeIdx = -1
	}
	return s.standbysLocked(excludeIdx)
}

func (s *ipSelector) standbysLocked(excludeIdx int) []string {
	now := s.now()
	var ready []string
	type cooled struct {
		ip    string
		until time.Time
		idx   int
	}
	var penalized []cooled
	for i, ip := range s.ips {
		if i == excludeIdx {
			continue
		}
		if s.cooldownUntil[i].After(now) {
			penalized = append(penalized, cooled{ip: ip, until: s.cooldownUntil[i], idx: i})
		} else {
			ready = append(ready, ip)
		}
	}
	sort.Slice(penalized, func(i, j int) bool {
		if penalized[i].until.Equal(penalized[j].until) {
			return penalized[i].idx < penalized[j].idx
		}
		return penalized[i].until.Before(penalized[j].until)
	})
	for _, c := range penalized {
		ready = append(ready, c.ip)
	}
	return ready
}

func (s *ipSelector) RecordSuccess(ip string) {
	if !s.passiveFailover {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.idxByIP[ip]
	if !ok {
		return
	}
	s.failCounts[idx] = 0
	s.backoffSteps[idx] = 0
	s.cooldownUntil[idx] = time.Time{}
}

// RecordLiveSuccess records verified server-to-client traffic on a real user
// connection (never called from synthetic probes).
func (s *ipSelector) RecordLiveSuccess(ip string) {
	if !s.passiveFailover {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.idxByIP[ip]
	if !ok {
		return
	}
	s.lastLiveSuccess[idx] = s.now()
	s.liveDegraded[idx] = false
}

// AddActiveLiveConn increments the count of currently open verified live user
// connections on ip without clearing liveDegraded or stamping lastLiveSuccess
// (which happens on clean completion via RecordLiveSuccess).
func (s *ipSelector) AddActiveLiveConn(ip string) {
	if !s.passiveFailover {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.idxByIP[ip]
	if !ok {
		return
	}
	s.activeLiveConns[idx]++
}

// RemoveActiveLiveConn decrements the count of currently open verified live
// user connections on ip.
func (s *ipSelector) RemoveActiveLiveConn(ip string) {
	if !s.passiveFailover {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.idxByIP[ip]
	if !ok {
		return
	}
	if s.activeLiveConns[idx] > 0 {
		s.activeLiveConns[idx]--
	}
}

// hasHealthyLiveTraffic reports whether real user traffic is currently open on
// ip or succeeded within liveTrafficWindowMult*interval with at most one
// pending live failure (below passiveFailureThreshold).
func (s *ipSelector) hasHealthyLiveTraffic(ip string, interval time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.idxByIP[ip]
	if !ok {
		return false
	}
	if s.liveDegraded[idx] || s.failCounts[idx] > 1 || s.cooldownUntil[idx].After(s.now()) {
		return false
	}
	if s.activeLiveConns[idx] > 0 {
		return true
	}
	if interval <= 0 {
		interval = defaultSwitchProbeInterval
	}
	window := liveTrafficWindowMult * interval
	return !s.lastLiveSuccess[idx].IsZero() && s.now().Sub(s.lastLiveSuccess[idx]) <= window
}

func (s *ipSelector) isLiveDegraded(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.idxByIP[ip]
	if !ok {
		return false
	}
	return s.liveDegraded[idx]
}

// probeFailureThreshold returns 3 when real user traffic is healthy on ip,
// otherwise 2.
func (s *ipSelector) probeFailureThreshold(ip string, interval time.Duration) int {
	if s.hasHealthyLiveTraffic(ip, interval) {
		return 3
	}
	return 2
}

func (s *ipSelector) RecordFailure(ip string) {
	s.mu.Lock()
	if !s.passiveFailover {
		s.mu.Unlock()
		return
	}
	idx, ok := s.idxByIP[ip]
	if !ok {
		s.mu.Unlock()
		return
	}
	s.failCounts[idx]++
	if s.failCounts[idx] < passiveFailureThreshold {
		s.mu.Unlock()
		return
	}
	if idx != s.active {
		s.penalizeLocked(idx)
		s.mu.Unlock()
		return
	}
	if s.activeProbing {
		s.failCounts[idx] = 0
		s.lastLiveSuccess[idx] = time.Time{}
		s.liveDegraded[idx] = true
		s.mu.Unlock()
		select {
		case s.triggerCh <- struct{}{}:
		default:
		}
		return
	}

	// Passive-only failover: penalize active IP and advance to best standby.
	oldIP := s.ips[idx]
	fails := s.failCounts[idx]
	s.penalizeLocked(idx)
	standbys := s.standbysLocked(idx)
	if len(standbys) == 0 {
		s.mu.Unlock()
		return
	}
	nextIdx := s.idxByIP[standbys[0]]
	s.active = nextIdx
	s.failCounts[nextIdx] = 0
	s.lastSwitch = s.now()
	newIP := s.ips[nextIdx]
	s.mu.Unlock()

	if !s.quiet && s.logger != nil {
		s.logger.Printf("ip-switch: passive failover %s -> %s (%d consecutive handshake failures)", oldIP, newIP, fails)
	}
}

func (s *ipSelector) Penalize(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.idxByIP[ip]
	if !ok {
		return
	}
	s.penalizeLocked(idx)
}

func (s *ipSelector) penalizeLocked(idx int) {
	step := s.backoffSteps[idx]
	if step >= len(ipBackoffSchedule) {
		step = len(ipBackoffSchedule) - 1
	}
	s.cooldownUntil[idx] = s.now().Add(ipBackoffSchedule[step])
	if s.backoffSteps[idx] < len(ipBackoffSchedule)-1 {
		s.backoffSteps[idx]++
	}
	s.failCounts[idx] = 0
	s.lastLiveSuccess[idx] = time.Time{}
	s.liveDegraded[idx] = false
}

func (s *ipSelector) canLatencySwitch() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastSwitch.IsZero() {
		return true
	}
	return s.now().Sub(s.lastSwitch) >= switchHysteresisCooldown
}

func (s *ipSelector) canRunSweep() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if !s.lastSweep.IsZero() && now.Sub(s.lastSweep) < minStandbySweepInterval {
		return false
	}
	s.lastSweep = now
	return true
}

func (s *ipSelector) Promote(expectedOld, newIP string, penalizeOld bool, reason string) bool {
	s.mu.Lock()
	nextIdx, ok := s.idxByIP[newIP]
	if !ok || nextIdx == s.active {
		s.mu.Unlock()
		return false
	}
	oldIdx := s.active
	oldIP := s.ips[oldIdx]
	if expectedOld != "" && oldIP != expectedOld {
		s.mu.Unlock()
		return false
	}
	if penalizeOld {
		s.penalizeLocked(oldIdx)
	}
	s.active = nextIdx
	s.failCounts[nextIdx] = 0
	s.backoffSteps[nextIdx] = 0
	s.cooldownUntil[nextIdx] = time.Time{}
	s.liveDegraded[nextIdx] = false
	s.lastSwitch = s.now()
	s.mu.Unlock()

	if !s.quiet && s.logger != nil {
		s.logger.Printf("ip-switch: %s -> %s (%s)", oldIP, newIP, reason)
	}
	return true
}

type probeFunc func(ctx context.Context, targetIP string) (time.Duration, error)

func isDeterministicProbeErr(err error) bool {
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return true
	}
	var uCertErr *utls.CertificateVerificationError
	if errors.As(err, &uCertErr) {
		return true
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return true
	}
	var uAlertErr utls.AlertError
	if errors.As(err, &uAlertErr) {
		return true
	}
	var unkAuth x509.UnknownAuthorityError
	if errors.As(err, &unkAuth) {
		return true
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return true
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return true
	}
	var sysRoots x509.SystemRootsError
	if errors.As(err, &sysRoots) {
		return true
	}
	var constraintErr x509.ConstraintViolationError
	if errors.As(err, &constraintErr) {
		return true
	}
	var critExt x509.UnhandledCriticalExtension
	if errors.As(err, &critExt) {
		return true
	}
	var recHdr tls.RecordHeaderError
	if errors.As(err, &recHdr) {
		return true
	}
	var uRecHdr utls.RecordHeaderError
	return errors.As(err, &uRecHdr)
}

func (s *ipSelector) probeWithRetry(ctx context.Context, ip string, probe probeFunc, preemptOnTrigger bool, interval ...time.Duration) (time.Duration, error, bool) {
	lat, err := probe(ctx, ip)
	if err == nil || ctx.Err() != nil || isDeterministicProbeErr(err) {
		return lat, err, false
	}
	var iv time.Duration
	if len(interval) > 0 {
		iv = interval[0]
	}
	if errors.Is(err, errCleanPostTLSEOF) && s.hasHealthyLiveTraffic(ip, iv) {
		return lat, err, false
	}
	delay := s.probeRetryDelay
	if delay > 0 {
		timer := time.NewTimer(delay)
		if preemptOnTrigger {
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0, ctx.Err(), false
			case <-s.triggerCh:
				timer.Stop()
				return 0, err, true
			case <-timer.C:
			}
		} else {
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0, ctx.Err(), false
			case <-timer.C:
			}
		}
	} else if preemptOnTrigger {
		select {
		case <-s.triggerCh:
			return 0, err, true
		default:
		}
	}
	if ctx.Err() != nil {
		return 0, ctx.Err(), false
	}
	lat, err = probe(ctx, ip)
	return lat, err, false
}

func (s *ipSelector) runAutoSwitchLoop(ctx context.Context, interval, maxLatency time.Duration, probe probeFunc) {
	if interval <= 0 {
		interval = defaultSwitchProbeInterval
	}
	if maxLatency <= 0 {
		maxLatency = defaultSwitchMaxLatency
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	badErrProbes := 0
	badSlowProbes := 0
	lastActiveIP := s.Current()

	handleLiveTrigger := func() {
		if ctx.Err() != nil {
			return
		}
		cur := s.Current()
		if cur != lastActiveIP {
			badErrProbes = 0
			badSlowProbes = 0
			lastActiveIP = cur
		}
		if switched, ran := s.tryPromoteStandby(ctx, switchRequest{
			curIP:       cur,
			hardFail:    true,
			bypassDwell: true,
			maxLatency:  maxLatency,
		}, probe); switched {
			badErrProbes = 0
			badSlowProbes = 0
			lastActiveIP = s.Current()
		} else if ran && badErrProbes < 1 {
			badErrProbes = 1
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.triggerCh:
			handleLiveTrigger()
		case <-ticker.C:
			cur := s.Current()
			if cur != lastActiveIP {
				badErrProbes = 0
				badSlowProbes = 0
				lastActiveIP = cur
			}
			lat, err, preempted := s.probeWithRetry(ctx, cur, probe, true, interval)
			if ctx.Err() != nil {
				return
			}
			if preempted {
				handleLiveTrigger()
				continue
			}
			if err == nil && lat <= maxLatency {
				badErrProbes = 0
				badSlowProbes = 0
				continue
			}
			var count, threshold int
			if err != nil {
				if errors.Is(err, errCleanPostTLSEOF) && s.hasHealthyLiveTraffic(cur, interval) {
					badErrProbes = 0
					badSlowProbes = 0
					if !s.quiet && s.logger != nil {
						s.logger.Printf("ip-probe: active %s %v (live traffic healthy; keeping active IP)", cur, err)
					}
					continue
				}
				badErrProbes++
				badSlowProbes = 0
				count = badErrProbes
				threshold = s.probeFailureThreshold(cur, interval)
			} else {
				badSlowProbes++
				badErrProbes = 0
				count = badSlowProbes
				threshold = 2
			}
			displayCount := min(count, threshold)
			if !s.quiet && s.logger != nil {
				if err != nil {
					s.logger.Printf("ip-probe: active %s failed (%d/%d): %v", cur, displayCount, threshold, err)
				} else {
					s.logger.Printf("ip-probe: active %s slow (%v > %v, %d/%d)", cur, lat.Round(time.Millisecond), maxLatency, displayCount, threshold)
				}
			}
			if count >= threshold {
				if switched, _ := s.tryPromoteStandby(ctx, switchRequest{
					curIP:          cur,
					hardFail:       err != nil,
					bypassDwell:    err != nil && s.isLiveDegraded(cur),
					activeCleanEOF: errors.Is(err, errCleanPostTLSEOF),
					curLat:         lat,
					maxLatency:     maxLatency,
				}, probe); switched {
					badErrProbes = 0
					badSlowProbes = 0
					lastActiveIP = s.Current()
				}
			}
		}
	}
}

func (s *ipSelector) tryPromoteStandby(ctx context.Context, req switchRequest, probe probeFunc) (switched bool, ran bool) {
	if ctx.Err() != nil {
		return false, false
	}
	if !req.bypassDwell && !s.canLatencySwitch() {
		return false, false
	}
	if !s.canRunSweep() {
		return false, false
	}
	sweepCtx, sweepCancel := context.WithTimeout(ctx, standbySweepTimeout)
	defer sweepCancel()
	var tlsFallbackCand string
	var tlsFallbackLat time.Duration
	for _, cand := range s.StandbyCandidates(req.curIP) {
		if sweepCtx.Err() != nil {
			break
		}
		lat, err := probe(sweepCtx, cand)
		if err != nil {
			if ctx.Err() != nil {
				return false, false
			}
			if errors.Is(err, errCleanPostTLSEOF) {
				if req.hardFail && tlsFallbackCand == "" {
					tlsFallbackCand = cand
					tlsFallbackLat = lat
				}
				if !s.quiet && s.logger != nil {
					s.logger.Printf("ip-probe: standby %s %v (TLS verified; skipping penalty)", cand, err)
				}
				continue
			}
			s.Penalize(cand)
			if !s.quiet && s.logger != nil {
				s.logger.Printf("ip-probe: standby %s failed spoof check: %v", cand, err)
			}
			continue
		}
		if !req.hardFail {
			if lat > req.maxLatency || (req.curLat > 0 && lat > req.curLat*4/5) {
				continue
			}
		}
		reason := fmt.Sprintf("spoof-verified probe %v", lat.Round(time.Millisecond))
		if req.hardFail {
			reason = fmt.Sprintf("active failed; standby spoof-verified %v", lat.Round(time.Millisecond))
		}
		return s.Promote(req.curIP, cand, req.hardFail, reason), true
	}
	if req.hardFail && !req.activeCleanEOF && tlsFallbackCand != "" {
		reason := "active failed; standby TLS-verified (clean EOF on HTTP)"
		if tlsFallbackLat > 0 {
			reason = fmt.Sprintf("active failed; standby TLS-verified %v (clean EOF on HTTP)", tlsFallbackLat.Round(time.Millisecond))
		}
		return s.Promote(req.curIP, tlsFallbackCand, true, reason), true
	}
	return false, true
}

func newProbeUTLSConn(conn net.Conn, serverName string, roots *x509.CertPool) (*utls.UConn, error) {
	if roots == nil {
		roots = methodTestRootCAs()
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloFirefox_120)
	if err != nil {
		return nil, err
	}
	replacedALPN := false
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
			replacedALPN = true
			break
		}
	}
	if !replacedALPN {
		spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}})
	}
	uCfg := &utls.Config{
		ServerName: serverName,
		RootCAs:    roots,
		MinVersion: utls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}
	uconn := utls.UClient(conn, uCfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return uconn, nil
}

// probeTargetIP verifies end-to-end SNI spoofing against targetIP by running a
// real uTLS handshake + HTTP HEAD / through handleConnectionToIP over an
// in-memory net.Pipe, reusing the live injector and fragmentation path.
func probeTargetIP(
	ctx context.Context,
	targetIP string,
	probeSNI string,
	cfg *config.Config,
	interfaceIPv4 string,
	pool *fakeTemplatePool,
	fakeInjector injection.TCPInjector,
	opts Options,
) (time.Duration, error) {
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	clientConn, serverConn := net.Pipe()
	probeOpts := opts
	probeOpts.Quiet = true
	probeOpts.Logger = log.New(io.Discard, "", 0)

	var upstreamErr atomic.Pointer[error]
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleConnectionToIP(probeCtx, serverConn, targetIP, cfg, interfaceIPv4, pool, fakeInjector, probeOpts, &upstreamErr)
	}()

	start := time.Now()
	if dl, ok := probeCtx.Deadline(); ok {
		_ = clientConn.SetDeadline(dl)
	}

	tlsConn, err := newProbeUTLSConn(clientConn, probeSNI, nil)
	if err != nil {
		cancel()
		_ = clientConn.Close()
		<-done
		return 0, fmt.Errorf("tls client init: %w", err)
	}
	teardown := func() {
		cancel()
		_ = clientConn.Close()
		_ = tlsConn.Close()
		<-done
	}
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		ctxErr := probeCtx.Err()
		teardown()
		return 0, formatProbeErr("tls handshake", err, ctxErr, &upstreamErr, false)
	}

	req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n", probeSNI, probeUserAgent)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		ctxErr := probeCtx.Err()
		teardown()
		return 0, formatProbeErr("http write", err, ctxErr, &upstreamErr, false)
	}

	line, err := bufio.NewReader(tlsConn).ReadString('\n')
	elapsed := time.Since(start)
	ctxErr := probeCtx.Err()
	teardown()

	if err != nil {
		ferr := formatProbeErr("http read", err, ctxErr, &upstreamErr, true)
		if errors.Is(ferr, errCleanPostTLSEOF) {
			return elapsed, ferr
		}
		return 0, ferr
	}
	if !strings.HasPrefix(line, "HTTP/") {
		return 0, fmt.Errorf("unexpected response %q", strings.TrimSpace(line))
	}
	return elapsed, nil
}

func formatProbeErr(stage string, err, ctxErr error, upstreamErr *atomic.Pointer[error], allowCleanEOF bool) error {
	if ctxErr != nil {
		return fmt.Errorf("%s: %w", stage, ctxErr)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%s: %w", stage, context.DeadlineExceeded)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		if upstreamErr != nil {
			if uerr := upstreamErr.Load(); uerr != nil && *uerr != nil {
				return fmt.Errorf("%s: %w (upstream: %w)", stage, err, *uerr)
			}
		}
		if allowCleanEOF && errors.Is(err, io.EOF) {
			return fmt.Errorf("%s: %w (%w)", stage, err, errCleanPostTLSEOF)
		}
	}
	return fmt.Errorf("%s: %w", stage, err)
}
