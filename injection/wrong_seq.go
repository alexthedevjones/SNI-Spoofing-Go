//go:build linux || windows || darwin

package injection

import (
	crand "crypto/rand"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"time"

	"sni-spoofing-go/packet"
)

var errInjectionCanceled = errors.New("injection canceled")

const fakeTimestampDelta = 600000

// injectWrongSeqClientHello sends one or more TCP segments for conn.FakeData using wrong-seq semantics.
// Large TLS ClientHellos are split so each IP packet fits the MTU. Checksums are applied before each send.
// identCounter is incremented across segments and across FakeRepeat bursts so repeats do not emit duplicate IPv4 IDs.
func injectWrongSeqClientHello(nicMTU int, template []byte, conn *FakeInjectiveConnection, identCounter *uint16, shouldContinue func() bool, send func([]byte) error) error {
	payload := conn.FakeData
	total := len(payload)
	if total == 0 {
		return fmt.Errorf("empty FakeData")
	}

	conn.Mu.Lock()
	synSeq := conn.SynSeq
	synAckTTL := conn.SynAckTTL
	conn.Mu.Unlock()

	baseWrongSeq := (uint32(synSeq) + 1 - uint32(total) - conn.WrongSeqOffset) & 0xffffffff
	baseIdent := uint16(0)
	if packet.IPVersion(template) == 4 {
		baseIdent = packet.IPv4Ident(template)
	}

	md5DigestOff := -1
	if conn.FakeMD5Sig {
		if withMD5, ok := packet.AppendTCPMD5Option(template); ok {
			template = withMD5
			md5DigestOff = packet.IPHeaderLen(template) + packet.TCPDataOffset(template) - 16
		} else if conn.MD5SigSkipped.CompareAndSwap(false, true) {
			log.Printf("warn: -fake-md5sig skipped: TCP header (%d bytes) leaves no room for 20-byte MD5 option", packet.TCPDataOffset(template))
		}
	}

	mss := segmentMSS(nicMTU, template)
	for off := 0; off < total; off += mss {
		if shouldContinue != nil && !shouldContinue() {
			return errInjectionCanceled
		}
		end := off + mss
		if end > total {
			end = total
		}
		chunk := payload[off:end]
		isLast := end == total

		pkt := packet.SetTCPPayload(template, chunk)
		if pkt == nil {
			return fmt.Errorf("SetTCPPayload: invalid TCP/IP packet")
		}
		if md5DigestOff >= 0 && off > 0 && md5DigestOff+16 <= len(pkt) {
			_, _ = crand.Read(pkt[md5DigestOff : md5DigestOff+16])
		}
		packet.SetTCPSeqNum(pkt, baseWrongSeq+uint32(off))
		packet.SetTCPFlag(pkt, "psh", isLast)
		if conn.FakeNoAck {
			packet.SetTCPFlag(pkt, "ack", false)
		}

		if packet.IPVersion(pkt) == 4 {
			allowFrag := len(pkt) > 1280 || (nicMTU > 0 && len(pkt) > nicMTU)
			if allowFrag {
				packet.ClearIPv4DontFragment(pkt)
			}
			if baseIdent != 0 || allowFrag || identCounter != nil {
				var step uint16 = 1
				if identCounter != nil {
					*identCounter++
					step = *identCounter
				}
				ident := (baseIdent + step) & 0xffff
				if ident == 0 {
					ident = 1
				}
				packet.SetIPv4Ident(pkt, ident)
			}
			if ttl := resolveFakeTTL(conn.FakeTTL, conn.FakeAutoTTL, synAckTTL); ttl > 0 {
				packet.SetIPv4TTL(pkt, ttl)
			}
		}

		if conn.FakeBadTS {
			packet.CorruptTCPTimestamp(pkt, fakeTimestampDelta)
		}

		packet.RecalculateIPv4AndTCPChecksums(pkt)
		if conn.FakeBadChecksum {
			packet.CorruptTCPChecksum(pkt)
		}

		if err := send(pkt); err != nil {
			return err
		}
		if !isLast && conn.FakeFragmentDelay > 0 && !sleepWhileContinue(conn.FakeFragmentDelay, shouldContinue) {
			return errInjectionCanceled
		}
	}
	return nil
}

// resolveFakeTTL returns the IPv4 TTL to set on a fake packet, or 0 to keep the OS default.
func resolveFakeTTL(fixedTTL, autoDelta int, synAckTTL uint8) uint8 {
	if fixedTTL > 0 {
		if fixedTTL > 255 {
			return 255
		}
		return uint8(fixedTTL)
	}
	if autoDelta > 0 && synAckTTL > 0 {
		var initTTL int
		switch {
		case synAckTTL <= 64:
			initTTL = 64
		case synAckTTL <= 128:
			initTTL = 128
		default:
			initTTL = 255
		}
		hops := initTTL - int(synAckTTL)
		ttl := hops - autoDelta
		if ttl < 1 {
			ttl = 1
		}
		if ttl > 64 {
			ttl = 64
		}
		return uint8(ttl)
	}
	return 0
}

// jitterDuration applies ±25% random jitter to positive delays.
func jitterDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	minD := d * 3 / 4
	span := d / 2
	if span <= 0 {
		return d
	}
	return minD + time.Duration(rand.Int64N(int64(span)+1))
}

func sleepWhileContinue(delay time.Duration, shouldContinue func() bool) bool {
	const maxStep = 25 * time.Millisecond
	remaining := delay
	for remaining > 0 {
		if shouldContinue != nil && !shouldContinue() {
			return false
		}
		step := remaining
		if step > maxStep {
			step = maxStep
		}
		time.Sleep(step)
		remaining -= step
	}
	return shouldContinue == nil || shouldContinue()
}

// hasSafeRSTInvalidation reports whether at least one hard invalidation guard is
// active for a fake RST packet so it cannot tear down the real TCP connection.
func hasSafeRSTInvalidation(conn *FakeInjectiveConnection, resolvedTTL uint8, md5Attached bool) bool {
	return resolvedTTL > 0 || conn.FakeBadChecksum || md5Attached
}

// injectFakeRST sends one or more invalidated bare TCP RST (or RST+ACK) packets
// immediately after the fake ClientHello burst to desync stateful DPI flow tables.
// Refuses to emit a bare valid in-window RST if no invalidation guard is active.
func injectFakeRST(template []byte, conn *FakeInjectiveConnection, identCounter *uint16, shouldContinue func() bool, send func([]byte) error) error {
	conn.Mu.Lock()
	synSeq := conn.SynSeq
	synAckTTL := conn.SynAckTTL
	conn.Mu.Unlock()

	baseIdent := uint16(0)
	if packet.IPVersion(template) == 4 {
		baseIdent = packet.IPv4Ident(template)
	}

	md5DigestOff := -1
	md5Attached := false
	if conn.FakeMD5Sig {
		if withMD5, ok := packet.AppendTCPMD5Option(template); ok {
			template = withMD5
			md5DigestOff = packet.IPHeaderLen(template) + packet.TCPDataOffset(template) - 16
			md5Attached = true
		} else if conn.MD5SigSkipped.CompareAndSwap(false, true) {
			log.Printf("warn: -fake-md5sig skipped: TCP header (%d bytes) leaves no room for 20-byte MD5 option", packet.TCPDataOffset(template))
		}
	}

	resolvedTTL := resolveFakeTTL(conn.FakeTTL, conn.FakeAutoTTL, synAckTTL)
	if !hasSafeRSTInvalidation(conn, resolvedTTL, md5Attached) {
		log.Printf("warn: -fake-rst skipped: no active hard invalidation guard (would reset live connection)")
		return nil
	}

	repeat := conn.FakeRSTRepeat
	if repeat < 1 {
		repeat = 1
	}
	rstSeq := (uint32(synSeq) + 1 - conn.WrongSeqOffset) & 0xffffffff

	for i := 0; i < repeat; i++ {
		if shouldContinue != nil && !shouldContinue() {
			return errInjectionCanceled
		}
		pkt := packet.SetTCPPayload(template, nil)
		if pkt == nil {
			return fmt.Errorf("SetTCPPayload: invalid TCP/IP packet for fake RST")
		}
		if md5DigestOff >= 0 && i > 0 && md5DigestOff+16 <= len(pkt) {
			_, _ = crand.Read(pkt[md5DigestOff : md5DigestOff+16])
		}
		packet.SetTCPSeqNum(pkt, rstSeq)
		packet.SetTCPFlag(pkt, "syn", false)
		packet.SetTCPFlag(pkt, "fin", false)
		packet.SetTCPFlag(pkt, "psh", false)
		packet.SetTCPFlag(pkt, "urg", false)
		packet.SetTCPFlag(pkt, "rst", true)
		packet.SetTCPFlag(pkt, "ack", !conn.FakeNoAck)

		if packet.IPVersion(pkt) == 4 {
			if baseIdent != 0 || identCounter != nil {
				var step uint16 = 1
				if identCounter != nil {
					*identCounter++
					step = *identCounter
				}
				ident := (baseIdent + step) & 0xffff
				if ident == 0 {
					ident = 1
				}
				packet.SetIPv4Ident(pkt, ident)
			}
			if resolvedTTL > 0 {
				packet.SetIPv4TTL(pkt, resolvedTTL)
			}
		}

		if conn.FakeBadTS {
			packet.CorruptTCPTimestamp(pkt, fakeTimestampDelta)
		}

		packet.RecalculateIPv4AndTCPChecksums(pkt)
		if conn.FakeBadChecksum {
			packet.CorruptTCPChecksum(pkt)
		}

		if err := send(pkt); err != nil {
			return err
		}
	}
	return nil
}
