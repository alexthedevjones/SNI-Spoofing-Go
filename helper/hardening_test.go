package helper

import (
	"testing"
)

func TestValidateLoopbackListenAddr(t *testing.T) {
	for _, okAddr := range []string{"127.0.0.1:0", "127.0.0.1:40443", "[::1]:40443"} {
		if err := validateLoopbackListenAddr(okAddr); err != nil {
			t.Fatalf("validateLoopbackListenAddr(%q) unexpected err: %v", okAddr, err)
		}
	}
	for _, badAddr := range []string{":40443", "0.0.0.0:40443", "192.168.1.5:40443", "localhost:40443", "invalid"} {
		if err := validateLoopbackListenAddr(badAddr); err == nil {
			t.Fatalf("validateLoopbackListenAddr(%q) expected error, got nil", badAddr)
		}
	}
}
