// Package packet implements raw IPv4/TCP accessors for nfqueue / WinDivert captures.
package packet

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
)

type TCPFlags struct {
	SYN bool
	ACK bool
	RST bool
	FIN bool
	PSH bool
	URG bool
}

func IPVersion(raw []byte) int {
	if len(raw) == 0 {
		return 0
	}
	return int(raw[0] >> 4)
}

func IPHeaderLen(raw []byte) int {
	if len(raw) == 0 {
		return 0
	}
	return int(raw[0]&0x0F) * 4
}

func tcpOffset(raw []byte) int {
	return IPHeaderLen(raw)
}

func IPv4SrcAddr(raw []byte) net.IP {
	if len(raw) < 16 {
		return nil
	}
	return net.IP(raw[12:16])
}

func IPv4DstAddr(raw []byte) net.IP {
	if len(raw) < 20 {
		return nil
	}
	return net.IP(raw[16:20])
}

// IPv4SrcKey extracts the 4-byte IPv4 source address without heap allocation.
func IPv4SrcKey(raw []byte) ([4]byte, bool) {
	if len(raw) < 16 {
		return [4]byte{}, false
	}
	return [4]byte{raw[12], raw[13], raw[14], raw[15]}, true
}

// IPv4DstKey extracts the 4-byte IPv4 destination address without heap allocation.
func IPv4DstKey(raw []byte) ([4]byte, bool) {
	if len(raw) < 20 {
		return [4]byte{}, false
	}
	return [4]byte{raw[16], raw[17], raw[18], raw[19]}, true
}

// IPv4KeyFromString parses an IPv4 address string into a 4-byte key.
func IPv4KeyFromString(ip string) ([4]byte, bool) {
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		return [4]byte{}, false
	}
	return [4]byte{parsed[0], parsed[1], parsed[2], parsed[3]}, true
}

func IPv4TotalLen(raw []byte) uint16 {
	if len(raw) < 4 {
		return 0
	}
	return binary.BigEndian.Uint16(raw[2:4])
}

func SetIPv4TotalLen(raw []byte, length uint16) {
	if len(raw) < 4 {
		return
	}
	binary.BigEndian.PutUint16(raw[2:4], length)
}

func IPv4Ident(raw []byte) uint16 {
	if len(raw) < 6 {
		return 0
	}
	return binary.BigEndian.Uint16(raw[4:6])
}

func SetIPv4Ident(raw []byte, ident uint16) {
	if len(raw) < 6 {
		return
	}
	binary.BigEndian.PutUint16(raw[4:6], ident)
}

func IPv4TTL(raw []byte) uint8 {
	if len(raw) < 9 || IPVersion(raw) != 4 {
		return 0
	}
	return raw[8]
}

func SetIPv4TTL(raw []byte, ttl uint8) {
	if len(raw) < 9 || IPVersion(raw) != 4 {
		return
	}
	raw[8] = ttl
}

// ClearIPv4DontFragment clears the IPv4 DF bit (allows fragmentation when oversized).
func ClearIPv4DontFragment(raw []byte) {
	if len(raw) < 7 || IPVersion(raw) != 4 {
		return
	}
	raw[6] &^= 0x40
}

func TCPSrcPort(raw []byte) uint16 {
	off := tcpOffset(raw)
	if len(raw) < off+4 {
		return 0
	}
	return binary.BigEndian.Uint16(raw[off : off+2])
}

func TCPDstPort(raw []byte) uint16 {
	off := tcpOffset(raw)
	if len(raw) < off+4 {
		return 0
	}
	return binary.BigEndian.Uint16(raw[off+2 : off+4])
}

func TCPSeqNum(raw []byte) uint32 {
	off := tcpOffset(raw)
	if len(raw) < off+8 {
		return 0
	}
	return binary.BigEndian.Uint32(raw[off+4 : off+8])
}

func SetTCPSeqNum(raw []byte, seq uint32) {
	off := tcpOffset(raw)
	if len(raw) < off+8 {
		return
	}
	binary.BigEndian.PutUint32(raw[off+4:off+8], seq)
}

func TCPAckNum(raw []byte) uint32 {
	off := tcpOffset(raw)
	if len(raw) < off+12 {
		return 0
	}
	return binary.BigEndian.Uint32(raw[off+8 : off+12])
}

func SetTCPAckNum(raw []byte, ack uint32) {
	off := tcpOffset(raw)
	if len(raw) < off+12 {
		return
	}
	binary.BigEndian.PutUint32(raw[off+8:off+12], ack)
}

func TCPDataOffset(raw []byte) int {
	off := tcpOffset(raw)
	if len(raw) < off+13 {
		return 0
	}
	return int(raw[off+12]>>4) * 4
}

func GetTCPFlags(raw []byte) TCPFlags {
	off := tcpOffset(raw)
	if len(raw) < off+14 {
		return TCPFlags{}
	}
	flags := raw[off+13]
	return TCPFlags{
		FIN: flags&0x01 != 0,
		SYN: flags&0x02 != 0,
		RST: flags&0x04 != 0,
		PSH: flags&0x08 != 0,
		ACK: flags&0x10 != 0,
		URG: flags&0x20 != 0,
	}
}

func SetTCPFlag(raw []byte, flag string, value bool) {
	off := tcpOffset(raw)
	if len(raw) < off+14 {
		return
	}
	var mask byte
	switch flag {
	case "fin":
		mask = 0x01
	case "syn":
		mask = 0x02
	case "rst":
		mask = 0x04
	case "psh":
		mask = 0x08
	case "ack":
		mask = 0x10
	case "urg":
		mask = 0x20
	}
	if value {
		raw[off+13] |= mask
	} else {
		raw[off+13] &^= mask
	}
}

// CorruptTCPTimestamp subtracts delta from the TCP Timestamps option (kind 8) TSval
// so the destination server drops the decoy segment via RFC 7323 PAWS.
func CorruptTCPTimestamp(raw []byte, delta uint32) bool {
	ipHdrLen := IPHeaderLen(raw)
	tcpHdrLen := TCPDataOffset(raw)
	if ipHdrLen < 20 || tcpHdrLen <= 20 || len(raw) < ipHdrLen+tcpHdrLen {
		return false
	}
	opts := raw[ipHdrLen+20 : ipHdrLen+tcpHdrLen]
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == 8 && optLen == 10 {
			tsVal := binary.BigEndian.Uint32(opts[i+2 : i+6])
			binary.BigEndian.PutUint32(opts[i+2:i+6], tsVal-delta)
			return true
		}
		i += optLen
	}
	return false
}

// CorruptTCPChecksum inverts the TCP checksum bits so the destination kernel drops
// the decoy segment while stateless DPI still parses it. Call after RecalculateIPv4AndTCPChecksums.
func CorruptTCPChecksum(raw []byte) {
	ipHdrLen := IPHeaderLen(raw)
	if ipHdrLen < 20 || len(raw) < ipHdrLen+20 {
		return
	}
	raw[ipHdrLen+16] ^= 0xff
	raw[ipHdrLen+17] ^= 0xff
}

// AppendTCPMD5Option appends a 20-byte padded RFC 2385 TCP MD5 Signature option
// (NOP, NOP, Kind=19, Len=18, 16-byte random digest) to the TCP header of raw.
// Returns (raw, false) unchanged if the TCP header would exceed the 60-byte limit.
func AppendTCPMD5Option(raw []byte) ([]byte, bool) {
	ipHdrLen := IPHeaderLen(raw)
	tcpHdrLen := TCPDataOffset(raw)
	if ipHdrLen < 20 || tcpHdrLen < 20 || len(raw) < ipHdrLen+tcpHdrLen {
		return raw, false
	}
	const md5OptLen = 20
	newTCPHdrLen := tcpHdrLen + md5OptLen
	if newTCPHdrLen > 60 || len(raw)+md5OptLen > 65535 {
		return raw, false
	}
	hdrEnd := ipHdrLen + tcpHdrLen
	out := make([]byte, len(raw)+md5OptLen)
	copy(out[:hdrEnd], raw[:hdrEnd])
	// Replace any existing EOOL (0x00) and trailing padding with NOP (0x01)
	// so RFC-compliant TCP option parsers reach the appended MD5 option.
	for p := ipHdrLen + 20; p < hdrEnd; {
		kind := out[p]
		if kind == 0 {
			for q := p; q < hdrEnd; q++ {
				out[q] = 1
			}
			break
		}
		if kind == 1 {
			p++
			continue
		}
		if p+1 >= hdrEnd {
			break
		}
		optLen := int(out[p+1])
		if optLen < 2 || p+optLen > hdrEnd {
			break
		}
		p += optLen
	}
	out[hdrEnd] = 1    // NOP
	out[hdrEnd+1] = 1  // NOP
	out[hdrEnd+2] = 19 // TCP MD5 Signature option kind
	out[hdrEnd+3] = 18 // option length
	if _, err := rand.Read(out[hdrEnd+4 : hdrEnd+md5OptLen]); err != nil {
		return raw, false
	}
	copy(out[hdrEnd+md5OptLen:], raw[hdrEnd:])
	out[ipHdrLen+12] = byte((newTCPHdrLen/4)<<4) | (out[ipHdrLen+12] & 0x0f)
	if IPVersion(out) == 4 {
		SetIPv4TotalLen(out, uint16(len(out)))
	}
	return out, true
}

func TCPPayload(raw []byte) []byte {
	ipHdrLen := IPHeaderLen(raw)
	if ipHdrLen < 20 || len(raw) < ipHdrLen+20 {
		return nil
	}
	tcpHdrLen := TCPDataOffset(raw)
	if tcpHdrLen < 20 {
		return nil
	}
	payloadStart := ipHdrLen + tcpHdrLen
	if payloadStart >= len(raw) {
		return nil
	}
	return raw[payloadStart:]
}

func TCPPayloadLen(raw []byte) int {
	ipHdrLen := IPHeaderLen(raw)
	tcpHdrLen := TCPDataOffset(raw)
	if ipHdrLen < 20 || tcpHdrLen < 20 {
		return 0
	}
	if IPVersion(raw) == 4 {
		if total := int(IPv4TotalLen(raw)); total >= ipHdrLen+tcpHdrLen {
			return total - ipHdrLen - tcpHdrLen
		}
	}
	if n := len(raw) - ipHdrLen - tcpHdrLen; n > 0 {
		return n
	}
	return 0
}

// SetTCPPayload replaces the TCP payload; returns a new slice or nil if headers are invalid or total exceeds 65535.
func SetTCPPayload(raw []byte, payload []byte) []byte {
	if len(raw) < 20 {
		return nil
	}
	ipHdrLen := IPHeaderLen(raw)
	if ipHdrLen < 20 || ipHdrLen > 60 || len(raw) < ipHdrLen {
		return nil
	}
	tcpHdrLen := TCPDataOffset(raw)
	if tcpHdrLen < 20 || tcpHdrLen > 60 {
		return nil
	}
	headerTotal := ipHdrLen + tcpHdrLen
	if headerTotal > len(raw) || headerTotal < ipHdrLen+20 {
		return nil
	}
	if headerTotal+len(payload) > 65535 {
		return nil
	}

	newRaw := make([]byte, headerTotal+len(payload))
	copy(newRaw, raw[:headerTotal])
	copy(newRaw[headerTotal:], payload)

	SetIPv4TotalLen(newRaw, uint16(len(newRaw)))

	return newRaw
}

func PacketSummary(raw []byte) string {
	if len(raw) < 40 {
		return fmt.Sprintf("<packet too short: %d bytes>", len(raw))
	}
	flags := GetTCPFlags(raw)
	flagStr := ""
	if flags.SYN {
		flagStr += "SYN "
	}
	if flags.ACK {
		flagStr += "ACK "
	}
	if flags.RST {
		flagStr += "RST "
	}
	if flags.FIN {
		flagStr += "FIN "
	}
	if flags.PSH {
		flagStr += "PSH "
	}
	return fmt.Sprintf("%s:%d → %s:%d [%s] seq=%d ack=%d payload=%d",
		IPv4SrcAddr(raw), TCPSrcPort(raw),
		IPv4DstAddr(raw), TCPDstPort(raw),
		flagStr, TCPSeqNum(raw), TCPAckNum(raw), TCPPayloadLen(raw))
}
