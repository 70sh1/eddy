package core

import (
	"crypto/rand"
	"runtime"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/scrypt"
)

func TestScryptKeyWithScratchMatchesReference(t *testing.T) {
	passwords := []string{
		"",
		"pw",
		password,
		"a-very-long-password-that-exceeds-the-sha256-hmac-block-size-of-sixty-four-bytes-for-sure",
		"pässwörd-🔑-тест",
	}
	salts := [][]byte{
		make([]byte, 16),
	}
	for range 2 {
		s := make([]byte, 16)
		_, err := rand.Read(s)
		require.NoError(t, err)
		salts = append(salts, s)
	}

	arena := allocOffHeap(scryptFullBytes)
	defer arena.release()

	for _, stride := range []int{1, 2, 4} {
		wordsNeeded := (scryptN / stride) * scryptBlockWords
		for _, pw := range passwords {
			for _, salt := range salts {
				expected, err := scrypt.Key([]byte(pw), salt, scryptN, scryptR, 1, scryptKeyLen)
				require.NoError(t, err)
				actual, err := scryptKeyWithScratch(pw, salt, arena.words[:wordsNeeded], stride)
				require.NoError(t, err)
				require.Equal(t, expected, actual, "stride=%d pw=%q", stride, pw)
			}
		}
	}
}

func TestScryptKeyWithScratchValidation(t *testing.T) {
	buf := make([]uint32, scryptBlockWords)
	_, err := scryptKeyWithScratch(password, make([]byte, 15), buf, 1)
	require.ErrorContains(t, err, "wrong scrypt salt length")

	_, err = scryptKeyWithScratch(password, make([]byte, 16), buf, 3)
	require.ErrorContains(t, err, "invalid scrypt stride")

	_, err = scryptKeyWithScratch(password, make([]byte, 16), buf, 4)
	require.ErrorContains(t, err, "too small")
}

func TestResolveKDFPlan(t *testing.T) {
	prev := runtime.GOMAXPROCS(8)
	defer runtime.GOMAXPROCS(prev)

	cases := []struct {
		name         string
		files        int
		maxMem       int64
		forcedStride int
		wantSlots    int
		wantStride   int
	}{
		{"single 512M", 1, 512 << 20, 0, 1, 1},
		{"single 32M", 1, 32 << 20, 0, 1, 2},
		{"single 16M", 1, 16 << 20, 0, 1, 4},
		{"batch 1G", 20, 1 << 30, 0, 8, 1},
		{"batch 512M", 20, 512 << 20, 0, 8, 1},
		{"batch 128M", 20, 128 << 20, 0, 2, 1},
		{"batch 64M", 20, 64 << 20, 0, 2, 2},
		{"batch 32M", 20, 32 << 20, 0, 2, 4},
		{"batch 16M", 20, 16 << 20, 0, 1, 4},
		{"forced stride 2", 20, 128 << 20, 2, 4, 2},
		{"forced stride 4", 20, 128 << 20, 4, 8, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			slots, stride := resolveKDFPlan(tc.files, tc.maxMem, tc.forcedStride)
			require.Equal(t, tc.wantSlots, slots)
			require.Equal(t, tc.wantStride, stride)
		})
	}

	runtime.GOMAXPROCS(10)
	slots, stride := resolveKDFPlan(20, 1<<30, 0)
	require.Equal(t, 10, slots)
	require.Equal(t, 1, stride)
}

func TestKDFPoolConcurrencyReuseAndEarlyRelease(t *testing.T) {
	const total = 6
	pool := newKDFPool(2, 2, total+1)
	defer pool.Close()

	// Account for a file skipped before key derivation.
	pool.skipOne()

	salts := make([][]byte, total)
	expected := make([][]byte, total)
	for i := range total {
		s := make([]byte, 16)
		s[0] = byte(i + 1)
		salts[i] = s
		var err error
		expected[i], err = scrypt.Key([]byte(password), s, scryptN, scryptR, 1, scryptKeyLen)
		require.NoError(t, err)
	}

	got := make([][]byte, total)
	var wg sync.WaitGroup
	for i := range total {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			k, err := pool.derive(password, salts[idx])
			require.NoError(t, err)
			got[idx] = k
		}(i)
	}
	wg.Wait()

	for i := range total {
		require.Equal(t, expected[i], got[i])
	}
	require.EqualValues(t, 0, pool.pending.Load())
	require.Empty(t, pool.idle, "last finished derivation must release pooled arenas immediately")

	// Calling derive after Close must fail cleanly without leaking.
	pool.Close()
	_, err := pool.derive(password, salts[0])
	require.ErrorContains(t, err, "closed")
}
