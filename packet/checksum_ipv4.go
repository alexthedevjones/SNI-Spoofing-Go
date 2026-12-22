package packet

import "encoding/binary"

// RecalculateIPv4AndTCPChecksums sets IPv4 header and TCP segment checksums for a raw IPv4+TCP packet.
func RecalculateIPv4AndTCPChecksums(raw []byte) {
	ipv4HeaderChecksum(raw)
	tcpChecksumIPv4(raw)
}

func ipv4HeaderChecksum(raw []byte) {
	ipHdrLen := IPHeaderLen(raw)
	if ipHdrLen < 20 || len(raw) < ipHdrLen {
		return
	}
	raw[10] = 0
	raw[11] = 0
	sum := finishChecksum(accumulateChecksum(0, raw[:ipHdrLen]))
	binary.BigEndian.PutUint16(raw[10:12], sum)
}

func tcpChecksumIPv4(raw []byte) {
	ipHdrLen := IPHeaderLen(raw)
	if ipHdrLen < 20 || len(raw) < ipHdrLen+20 {
		return
	}
	tcpSegment := raw[ipHdrLen:]
	tcpLen := len(tcpSegment)
	if tcpLen > 65535 {
		return
	}

	tcpSegment[16] = 0
	tcpSegment[17] = 0

	var pseudo [12]byte
	copy(pseudo[0:4], raw[12:16])
	copy(pseudo[4:8], raw[16:20])
	pseudo[9] = 6 // TCP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(tcpLen))

	sum := accumulateChecksum(0, pseudo[:])
	sum = accumulateChecksum(sum, tcpSegment)
	binary.BigEndian.PutUint16(tcpSegment[16:18], finishChecksum(sum))
}

func accumulateChecksum(sum uint32, data []byte) uint32 {
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	return sum
}

func finishChecksum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}
