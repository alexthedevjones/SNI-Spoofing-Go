package packet

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"time"
)

const maxTLSPlaintextRecord = 1<<14 + 2048

const DefaultSNIChunkBytes = 3

func ReadFirstTLSRecord(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 22 {
		return nil, fmt.Errorf("packet: want TLS handshake record (22), got type %d", hdr[0])
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n <= 0 || n > maxTLSPlaintextRecord {
		return nil, fmt.Errorf("packet: invalid TLS record length %d", n)
	}
	out := make([]byte, 5+n)
	copy(out, hdr[:])
	if _, err := io.ReadFull(r, out[5:]); err != nil {
		return nil, err
	}
	return out, nil
}

// ReadTLSRecord reads a single TLS record of any standard content type (20..23).
func ReadTLSRecord(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] < 20 || hdr[0] > 23 {
		return nil, fmt.Errorf("packet: invalid TLS record content type %d", hdr[0])
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n <= 0 || n > maxTLSPlaintextRecord {
		return nil, fmt.Errorf("packet: invalid TLS record length %d", n)
	}
	out := make([]byte, 5+n)
	copy(out, hdr[:])
	if _, err := io.ReadFull(r, out[5:]); err != nil {
		return nil, err
	}
	return out, nil
}

// RFC 8446 §4.1.3 magic ServerHello.random identifying a TLS 1.3 HelloRetryRequest.
var tlsHelloRetryRequestRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// IsHelloRetryRequest reports whether raw begins with a TLS 1.3 HelloRetryRequest
// (Handshake record type 22, ServerHello handshake type 2, RFC 8446 HRR magic random).
func IsHelloRetryRequest(raw []byte) bool {
	return len(raw) >= 43 &&
		raw[0] == 22 &&
		raw[5] == 2 &&
		bytes.Equal(raw[11:43], tlsHelloRetryRequestRandom[:])
}

func sniValueRange(record []byte) (start, end int, ok bool) {
	if len(record) < 5 || record[0] != 22 {
		return 0, 0, false
	}
	recordLen := int(binary.BigEndian.Uint16(record[3:5]))
	if recordLen <= 0 || len(record) < 5+recordLen {
		return 0, 0, false
	}
	hs := record[5 : 5+recordLen]
	if len(hs) < 4 || hs[0] != 1 {
		return 0, 0, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen <= 0 || len(hs) < 4+hsLen {
		return 0, 0, false
	}
	body := hs[4 : 4+hsLen]
	pos := 2 + 32 // legacy_version + random
	if len(body) < pos+1 {
		return 0, 0, false
	}
	sessionLen := int(body[pos])
	pos++
	if len(body) < pos+sessionLen+2 {
		return 0, 0, false
	}
	pos += sessionLen
	cipherLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body) < pos+cipherLen+1 {
		return 0, 0, false
	}
	pos += cipherLen
	compressionLen := int(body[pos])
	pos++
	if len(body) < pos+compressionLen {
		return 0, 0, false
	}
	pos += compressionLen
	if len(body) == pos {
		return 0, 0, false
	}
	if len(body) < pos+2 {
		return 0, 0, false
	}
	extensionsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body) < pos+extensionsLen {
		return 0, 0, false
	}
	extensionsEnd := pos + extensionsLen
	for pos+4 <= extensionsEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		extDataStart := pos + 4
		extDataEnd := extDataStart + extLen
		if extDataEnd > extensionsEnd {
			return 0, 0, false
		}
		if extType == 0 {
			s, e, ok := sniNameRangeInExtension(body[extDataStart:extDataEnd])
			if !ok {
				return 0, 0, false
			}
			abs := 5 + 4 + extDataStart
			return abs + s, abs + e, true
		}
		pos = extDataEnd
	}
	return 0, 0, false
}

func sniNameRangeInExtension(ext []byte) (start, end int, ok bool) {
	if len(ext) < 2 {
		return 0, 0, false
	}
	listLen := int(binary.BigEndian.Uint16(ext[:2]))
	pos := 2
	if listLen <= 0 || len(ext) < pos+listLen {
		return 0, 0, false
	}
	listEnd := pos + listLen
	for pos+3 <= listEnd {
		nameType := ext[pos]
		nameLen := int(binary.BigEndian.Uint16(ext[pos+1 : pos+3]))
		nameStart := pos + 3
		nameEnd := nameStart + nameLen
		if nameEnd > listEnd {
			return 0, 0, false
		}
		if nameType == 0 && nameLen > 0 {
			return nameStart, nameEnd, true
		}
		pos = nameEnd
	}
	return 0, 0, false
}

func SplitClientHelloRecord(record []byte, sniChunkBytes int) [][]byte {
	return splitClientHelloRecord(record, sniChunkBytes, false)
}

// SplitClientHelloRecordRandom splits the ClientHello at the SNI hostname using
// randomized chunk sizes in [max(2, maxSNIChunkBytes/2), maxSNIChunkBytes] when
// maxSNIChunkBytes > 2, avoiding 1-byte TCP tinygrams.
func SplitClientHelloRecordRandom(record []byte, maxSNIChunkBytes int) [][]byte {
	return splitClientHelloRecord(record, maxSNIChunkBytes, true)
}

func splitClientHelloRecord(record []byte, sniChunkBytes int, randomize bool) [][]byte {
	if sniChunkBytes < 0 {
		sniChunkBytes = 0
	}
	if len(record) == 0 {
		return nil
	}
	s, e, ok := sniValueRange(record)
	if !ok || e <= s {
		return [][]byte{record}
	}
	var out [][]byte
	if s > 0 {
		out = append(out, record[:s])
	}
	if sniChunkBytes <= 0 {
		out = append(out, record[s:e])
	} else {
		for i := s; i < e; {
			step := sniChunkBytes
			if randomize && sniChunkBytes > 2 {
				minStep := max(2, sniChunkBytes/2)
				step = minStep + rand.IntN(sniChunkBytes-minStep+1)
			}
			j := i + step
			if j > e {
				j = e
			}
			out = append(out, record[i:j])
			i = j
		}
	}
	if e < len(record) {
		out = append(out, record[e:])
	}
	if len(out) == 0 {
		return [][]byte{record}
	}
	return out
}

// SplitTLSRecord splits a single TLS handshake record (ContentType=22) into 3
// valid TLS handshake records across the SNI hostname (prefix before SNI,
// first half of SNI, and remainder), so DPI that only inspects the first TLS
// record cannot see the SNI while avoiding 1-byte TLS record floods that strict
// TLS servers reject or throttle.
func SplitTLSRecord(record []byte, sniChunkBytes int, randomize bool) ([][]byte, bool) {
	if len(record) < 6 || record[0] != 22 {
		return [][]byte{record}, false
	}
	recordLen := int(binary.BigEndian.Uint16(record[3:5]))
	if recordLen <= 0 || len(record) != 5+recordLen {
		return [][]byte{record}, false
	}
	s, e, ok := sniValueRange(record)
	if !ok || e <= s || s < 5 || e > len(record) {
		return [][]byte{record}, false
	}

	verHi, verLo := record[1], record[2]
	wrapRecord := func(body []byte) []byte {
		rec := make([]byte, 5+len(body))
		rec[0] = 22
		rec[1] = verHi
		rec[2] = verLo
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(body)))
		copy(rec[5:], body)
		return rec
	}

	sniLen := e - s
	mid := s + sniLen/2
	if sniLen >= 4 {
		lo, hi := s+2, e-2
		if randomize && hi > lo {
			mid = lo + rand.IntN(hi-lo+1)
		}
	}

	var out [][]byte
	if s > 5 {
		out = append(out, wrapRecord(record[5:s]))
	}
	if mid > s && mid < e {
		out = append(out, wrapRecord(record[s:mid]))
		out = append(out, wrapRecord(record[mid:]))
	} else {
		out = append(out, wrapRecord(record[s:]))
	}
	if len(out) < 2 {
		return [][]byte{record}, false
	}
	return out, true
}

func WriteClientHelloFragments(w io.Writer, frags [][]byte, delay time.Duration, tcp interface{ SetNoDelay(bool) error }, logEachFragment bool) error {
	if tcp != nil {
		_ = tcp.SetNoDelay(true)
	}
	nFrag := 0
	for _, p := range frags {
		if len(p) > 0 {
			nFrag++
		}
	}
	sent := 0
	for _, p := range frags {
		if len(p) == 0 {
			continue
		}
		if sent > 0 && delay > 0 {
			minDelay := delay * 3 / 4
			span := delay / 2
			if span > 0 {
				time.Sleep(minDelay + time.Duration(rand.Int64N(int64(span)+1)))
			} else {
				time.Sleep(delay)
			}
		}
		sent++
		if _, err := w.Write(p); err != nil {
			return err
		}
		if logEachFragment {
			log.Printf("ClientHello fragment %d/%d sent (%d bytes)", sent, nFrag, len(p))
		}
	}
	return nil
}
