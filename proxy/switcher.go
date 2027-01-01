package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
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
)

const (
	passiveFailureThreshold    = 3
	defaultSwitchProbeInterval = 60 * time.Second
	defaultSwitchMaxLatency    = 2 * time.Second
	switchHysteresisCooldown   = 2 * time.Minute
	probeTimeout               = 5 * time.Second
	probeRetryDelay            = time.Second
	minStandbySweepInterval    = 30 * time.Second
	probeUserAgent             = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
)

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
	lastSwitch      time.Time
	lastSweep       time.Time
	triggerCh       chan struct{}
	logger          *log.Logger
	quiet           bool
	now             func() time.Time
	probeRetryDelay time.Duration
}

type switchRequest struct {
	curIP       string
	hardFail    bool
	bypassDwell bool
	curLat      time.Duration
	maxLatency  time.Duration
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
}

// probeFailureThreshold returns 3 when real user traffic succeeded on ip within
// interval and no live failures are pending, otherwise 2.
func (s *ipSelector) probeFailureThreshold(ip string, interval time.Duration) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.idxByIP[ip]
	if !ok {
		return 2
	}
	if s.failCounts[idx] == 0 && !s.lastLiveSuccess[idx].IsZero() && s.now().Sub(s.lastLiveSuccess[idx]) <= interval {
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
	var alertErr tls.AlertError
	return errors.As(err, &alertErr)
}

func (s *ipSelector) probeWithRetry(ctx context.Context, ip string, probe probeFunc, preemptOnTrigger bool) (time.Duration, error, bool) {
	lat, err := probe(ctx, ip)
	if err == nil || ctx.Err() != nil || isDeterministicProbeErr(err) {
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
		if s.tryPromoteStandby(ctx, switchRequest{
			curIP:       cur,
			hardFail:    true,
			bypassDwell: true,
			maxLatency:  maxLatency,
		}, probe) {
			badErrProbes = 0
			badSlowProbes = 0
			lastActiveIP = s.Current()
		} else if badErrProbes < 1 {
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
			lat, err, preempted := s.probeWithRetry(ctx, cur, probe, true)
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
				if s.tryPromoteStandby(ctx, switchRequest{
					curIP:       cur,
					hardFail:    err != nil,
					bypassDwell: false,
					curLat:      lat,
					maxLatency:  maxLatency,
				}, probe) {
					badErrProbes = 0
					badSlowProbes = 0
					lastActiveIP = s.Current()
				}
			}
		}
	}
}

func (s *ipSelector) tryPromoteStandby(ctx context.Context, req switchRequest, probe probeFunc) bool {
	if !req.bypassDwell && !s.canLatencySwitch() {
		return false
	}
	if !s.canRunSweep() {
		return false
	}
	for _, cand := range s.StandbyCandidates(req.curIP) {
		if ctx.Err() != nil {
			return false
		}
		lat, err := probe(ctx, cand)
		if err != nil {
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
		return s.Promote(req.curIP, cand, req.hardFail, reason)
	}
	return false
}

// probeTargetIP verifies end-to-end SNI spoofing against targetIP by running a
// real TLS handshake + HTTP GET /cdn-cgi/trace through handleConnectionToIP over
// an in-memory net.Pipe, reusing the live injector and fragmentation path.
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

	tlsCfg := testTLSConfig(probeSNI)
	tlsCfg.MinVersion = tls.VersionTLS12
	tlsCfg.NextProtos = []string{"http/1.1"}
	tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	tlsConn := tls.Client(clientConn, tlsCfg)
	teardown := func() {
		cancel()
		_ = clientConn.Close()
		_ = tlsConn.Close()
		<-done
	}
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		teardown()
		return 0, fmt.Errorf("tls handshake: %w", err)
	}

	req := fmt.Sprintf("GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n", probeSNI, probeUserAgent)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		teardown()
		return 0, fmt.Errorf("http write: %w", err)
	}

	line, err := bufio.NewReader(tlsConn).ReadString('\n')
	elapsed := time.Since(start)
	teardown()

	if err != nil {
		if errors.Is(err, io.EOF) {
			if uerr := upstreamErr.Load(); uerr != nil && *uerr != nil {
				return 0, fmt.Errorf("http read: %w (upstream: %v)", err, *uerr)
			}
		}
		return 0, fmt.Errorf("http read: %w", err)
	}
	if !strings.HasPrefix(line, "HTTP/") {
		return 0, fmt.Errorf("unexpected response %q", strings.TrimSpace(line))
	}
	return elapsed, nil
}
