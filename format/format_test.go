package format

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFormatSize(t *testing.T) {
	cases := map[int64]string{
		1:            "(1 B)",
		10:           "(10 B)",
		1024:         "(1.00 KiB)",
		2500:         "(2.44 KiB)",
		1048576:      "(1.00 MiB)",
		5398221:      "(5.15 MiB)",
		1073741824:   "(1.00 GiB)",
		120073741824: "(111.83 GiB)",
		-0:           "(0 B)",
		-1:           "(-1 B)",
	}
	for tCase, expected := range cases {
		result := FormatSize(tCase)
		require.Equal(t, expected, result)
	}
}

func TestParseSize(t *testing.T) {
	valid := []struct {
		in   string
		want int64
	}{
		{"", 0},
		{"   ", 0},
		{"1024", 1024},
		{"64B", 64},
		{" 16K ", 16 * 1024},
		{"32kb", 32 * 1024},
		{"64KiB", 64 * 1024},
		{"128M", 128 << 20},
		{"256 mb", 256 << 20},
		{"512MiB", 512 << 20},
		{"1G", 1 << 30},
		{"1.5GiB", (3 << 30) / 2},
		{"0.5M", 512 << 10},
		{"2tb", 2 * tib},
		{"1TiB", tib},
		{"9223372036854775807", 9223372036854775807},
		{"8388607T", 8388607 * tib},
	}
	for _, tc := range valid {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseSize(tc.in)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}

	invalid := []string{
		"0",
		"0M",
		"0.0G",
		"-16M",
		"+16M",
		".",
		"M",
		"NaN",
		"Inf",
		"1e6",
		"128MiB extra",
		"128X",
		"1.2.3M",
		"8388608T",
		"99999999T",
		"9223372036854775808",
		"9999999999999999999999",
		"0.0001B",
	}
	for _, in := range invalid {
		t.Run("invalid_"+in, func(t *testing.T) {
			_, err := ParseSize(in)
			require.Error(t, err)
		})
	}
}
