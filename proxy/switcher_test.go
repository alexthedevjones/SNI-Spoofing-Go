package proxy

import (
	"context"
	"errors"
	"io"
	"log"
	"sync"
	"testing"
	"time"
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

	// Hard failure on IP #1 should skip broken IP #2 and promote spoof-verified IP #3.
	if !sel.tryPromoteStandby(context.Background(), "104.1.1.1", true, 0, 2*time.Second, probe) {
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
	if sel.tryPromoteStandby(context.Background(), "104.1.1.3", true, 0, 2*time.Second, countingProbe) {
		t.Fatalf("expected sweep throttled within minStandbySweepInterval")
	}
	if calls != 0 {
		t.Fatalf("expected 0 probe calls while throttled, got %d", calls)
	}

	// Stale expectedOld should be rejected by Promote.
	if sel.Promote("104.1.1.1", "104.1.1.2", true, "stale") {
		t.Fatalf("expected stale Promote to return false")
	}

	// Latency-only switch blocked during hysteresis cooldown even after sweep throttle passes.
	now = now.Add(minStandbySweepInterval + time.Second)
	if sel.tryPromoteStandby(context.Background(), "104.1.1.3", false, 2500*time.Millisecond, 2*time.Second, countingProbe) {
		t.Fatalf("expected latency switch blocked during hysteresis cooldown")
	}

	// After hysteresis cooldown expires, a meaningfully faster standby should be promoted.
	now = now.Add(switchHysteresisCooldown + time.Second)
	if !sel.tryPromoteStandby(context.Background(), "104.1.1.3", false, 2500*time.Millisecond, 2*time.Second, countingProbe) {
		t.Fatalf("expected latency switch after hysteresis cooldown")
	}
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
				if (i+id)%3 == 0 {
					sel.RecordFailure(ip)
				} else {
					sel.RecordSuccess(ip)
				}
			}
		}(g)
	}
	wg.Wait()
}
