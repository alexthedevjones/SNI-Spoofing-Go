package connection

import (
	"net"
	"sync"

	"sni-spoofing-go/packet"
)

type ConnID struct {
	SrcIP   [4]byte
	SrcPort uint16
	DstIP   [4]byte
	DstPort uint16
}

type MonitorConnection struct {
	Monitor   bool
	SynSeq    int64
	SynAckSeq int64
	SynAckTTL uint8
	SrcIP     string
	DstIP     string
	SrcIPKey  [4]byte
	DstIPKey  [4]byte
	SrcPort   uint16
	DstPort   uint16
	ID        ConnID
	Mu        sync.Mutex
	Sock      net.Conn
}

func NewMonitorConnection(sock net.Conn, srcIP, dstIP string, srcPort, dstPort uint16) *MonitorConnection {
	srcKey, _ := packet.IPv4KeyFromString(srcIP)
	dstKey, _ := packet.IPv4KeyFromString(dstIP)
	return &MonitorConnection{
		Monitor:   true,
		SynSeq:    -1,
		SynAckSeq: -1,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		SrcIPKey:  srcKey,
		DstIPKey:  dstKey,
		SrcPort:   srcPort,
		DstPort:   dstPort,
		ID: ConnID{
			SrcIP:   srcKey,
			SrcPort: srcPort,
			DstIP:   dstKey,
			DstPort: dstPort,
		},
		Sock: sock,
	}
}
