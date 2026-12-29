//go:build linux || windows || darwin

package injection

import (
	"sni-spoofing-go/packet"
)

// postFakeInboundPermissiveOK accepts any ACK-class reply from the peer after the fake (tuple already matched).
func postFakeInboundPermissiveOK(f packet.TCPFlags) bool {
	return f.ACK && !f.SYN && !f.RST && !f.FIN
}
