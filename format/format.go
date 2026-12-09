package format

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	kib = 1024
	mib = kib * 1024
	gib = mib * 1024
	tib = gib * 1024
)

func FormatSize(b int64) string {
	switch {
	case b >= gib:
		return fmt.Sprintf("(%.02f GiB)", float64(b)/gib)
	case b >= mib:
		return fmt.Sprintf("(%.02f MiB)", float64(b)/mib)
	case b >= kib:
		return fmt.Sprintf("(%.02f KiB)", float64(b)/kib)
	default:
		return fmt.Sprintf("(%d B)", b)
	}
}

// ParseSize parses a positive human-readable byte size with optional unit
// suffix (B, K/KB/KiB, M/MB/MiB, G/GB/GiB, T/TB/TiB). Empty input returns 0, nil.
func ParseSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}

	i := 0
	hasDigit := false
	hasDot := false
	for i < len(s) {
		c := s[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
			i++
			continue
		}
		if c == '.' && !hasDot {
			hasDot = true
			i++
			continue
		}
		break
	}
	if !hasDigit {
		return 0, fmt.Errorf("invalid size %q", s)
	}

	numStr := s[:i]
	unit := strings.ToUpper(strings.TrimSpace(s[i:]))

	var mult int64
	switch unit {
	case "", "B":
		mult = 1
	case "K", "KB", "KIB":
		mult = kib
	case "M", "MB", "MIB":
		mult = mib
	case "G", "GB", "GIB":
		mult = gib
	case "T", "TB", "TIB":
		mult = tib
	default:
		return 0, fmt.Errorf("unknown size unit %q in %q", unit, s)
	}

	if !hasDot {
		v, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				return 0, fmt.Errorf("size %q overflows maximum limit", s)
			}
			return 0, fmt.Errorf("invalid size %q: %w", s, err)
		}
		if v <= 0 {
			return 0, errors.New("size must be greater than zero")
		}
		if v > math.MaxInt64/mult {
			return 0, fmt.Errorf("size %q overflows maximum limit", s)
		}
		return v * mult, nil
	}

	f, err := strconv.ParseFloat(numStr, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	if f <= 0 {
		return 0, errors.New("size must be greater than zero")
	}
	scaled := f * float64(mult)
	if scaled < 1 || scaled >= float64(1<<63) {
		return 0, fmt.Errorf("size %q out of range", s)
	}
	return int64(scaled), nil
}
