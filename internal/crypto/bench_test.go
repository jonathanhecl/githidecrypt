package crypto

import (
	"crypto/rand"
	"testing"
)

var benchSizes = []struct {
	name string
	size int
}{
	{name: "1KB", size: 1 << 10},
	{name: "100KB", size: 100 << 10},
	{name: "1MB", size: 1 << 20},
	{name: "10MB", size: 10 << 20},
}

func BenchmarkSeal(b *testing.B) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		b.Fatal(err)
	}
	aad := []byte("githidecrypt:v1:bench")

	for _, tc := range benchSizes {
		b.Run(tc.name, func(b *testing.B) {
			payload := make([]byte, tc.size)
			if _, err := rand.Read(payload); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				env, err := Seal(key, payload, aad)
				if err != nil {
					b.Fatal(err)
				}
				if len(env) == 0 {
					b.Fatal("empty envelope")
				}
			}
		})
	}
}

func BenchmarkOpen(b *testing.B) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		b.Fatal(err)
	}
	aad := []byte("githidecrypt:v1:bench")

	for _, tc := range benchSizes {
		b.Run(tc.name, func(b *testing.B) {
			payload := make([]byte, tc.size)
			if _, err := rand.Read(payload); err != nil {
				b.Fatal(err)
			}
			env, err := Seal(key, payload, aad)
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				plain, err := Open(key, env, aad)
				if err != nil {
					b.Fatal(err)
				}
				if len(plain) != tc.size {
					b.Fatalf("size mismatch: got %d want %d", len(plain), tc.size)
				}
			}
		})
	}
}
