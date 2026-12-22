package proxy

import (
	"bytes"
	"context"
	"testing"
)

func TestFakeTemplatePoolRotation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool, err := newFakeTemplatePool(ctx, "example.com,cloudflare.com", "firefox")
	if err != nil {
		t.Fatal(err)
	}
	a, err := pool.Next()
	if err != nil {
		t.Fatal(err)
	}
	b, err := pool.Next()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) < 76 || len(b) < 76 {
		t.Fatalf("short ClientHello records: %d, %d", len(a), len(b))
	}
	if bytes.Equal(a[11:43], b[11:43]) {
		t.Fatal("expected fresh random bytes per clone")
	}
	if a[43] == 32 && b[43] == 32 && bytes.Equal(a[44:76], b[44:76]) {
		t.Fatal("expected fresh session_id per clone")
	}
}

func BenchmarkFakeTemplatePoolNext(b *testing.B) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool, err := newFakeTemplatePool(ctx, "example.com", "firefox")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := pool.Next(); err != nil {
			b.Fatal(err)
		}
	}
}
