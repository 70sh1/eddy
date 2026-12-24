package pathutils

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var (
	trackedPathsMu sync.Mutex
	trackedPaths   = make(map[string]struct{})
)

// TrackTempPath registers a temporary file or directory for emergency cleanup
// on process interruption. Calling the returned function unregisters the path.
func TrackTempPath(path string) func() {
	if path == "" {
		return func() {}
	}
	trackedPathsMu.Lock()
	trackedPaths[path] = struct{}{}
	trackedPathsMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			trackedPathsMu.Lock()
			delete(trackedPaths, path)
			trackedPathsMu.Unlock()
		})
	}
}

// CleanupTrackedPaths removes all currently tracked temporary files and
// directories on a best-effort basis.
func CleanupTrackedPaths() {
	trackedPathsMu.Lock()
	paths := make([]string, 0, len(trackedPaths))
	for p := range trackedPaths {
		paths = append(paths, p)
	}
	trackedPaths = make(map[string]struct{})
	trackedPathsMu.Unlock()

	for _, p := range paths {
		_ = os.RemoveAll(p)
	}
}

// SameExistingFile reports whether pathA and pathB currently resolve to the
// same existing non-directory file.
func SameExistingFile(pathA, pathB string) bool {
	infoA, err := os.Stat(pathA)
	if err != nil || infoA.IsDir() {
		return false
	}
	infoB, err := os.Stat(pathB)
	if err != nil {
		return false
	}
	return os.SameFile(infoA, infoB)
}

// CheckDistinctOutputs rejects destinations that name the same directory entry.
// Private probes let the filesystem apply its own case and Unicode rules without
// creating or modifying any output files.
func CheckDistinctOutputs(paths []string) error {
	if len(paths) < 2 {
		return nil
	}
	type directory struct {
		info  os.FileInfo
		paths []string
	}
	var directories []*directory
	parents := make(map[string]*directory)
	for _, path := range paths {
		parent := filepath.Dir(path)
		dir := parents[parent]
		if dir == nil {
			info, err := os.Stat(parent)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return fmt.Errorf("checking output directory: %w", err)
			}
			for _, candidate := range directories {
				if os.SameFile(info, candidate.info) {
					dir = candidate
					break
				}
			}
			if dir == nil {
				dir = &directory{info: info}
				directories = append(directories, dir)
			}
			parents[parent] = dir
		}
		dir.paths = append(dir.paths, path)
	}
	for _, dir := range directories {
		if len(dir.paths) < 2 {
			continue
		}
		if err := checkOutputNames(dir.paths); err != nil {
			return err
		}
	}
	return nil
}

func checkOutputNames(paths []string) error {
	seen := make(map[string]struct{}, len(paths))
	safe := make([]bool, len(paths))
	keys := make([]string, len(paths))
	counts := make(map[string]int, len(paths))
	hasWindowsTilde := false

	for i, path := range paths {
		base := filepath.Base(path)
		if _, dup := seen[base]; dup {
			return fmt.Errorf("duplicate output destinations are not allowed: %s", path)
		}
		seen[base] = struct{}{}
		safe[i] = isSafeASCIIBasename(base)
		if runtime.GOOS == "windows" && strings.IndexByte(base, '~') >= 0 {
			hasWindowsTilde = true
		}
		k := collisionKey(base)
		keys[i] = k
		counts[k]++
	}

	if hasWindowsTilde {
		return probeOutputNames(paths)
	}

	var toProbe []string
	for i, path := range paths {
		if !safe[i] || counts[keys[i]] >= 2 {
			toProbe = append(toProbe, path)
		}
	}
	if len(toProbe) < 2 {
		return nil
	}
	return probeOutputNames(toProbe)
}

func collisionKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			b.WriteByte(byte(r + ('a' - 'A')))
		case r == '\u212A': // Kelvin sign folds to ASCII 'k'
			b.WriteByte('k')
		case r == '\u017F': // Latin small letter long s folds to ASCII 's'
			b.WriteByte('s')
		default:
			b.WriteRune(r)
		}
	}
	key := b.String()
	if runtime.GOOS == "windows" {
		key = strings.TrimRight(key, ". ")
	}
	return key
}

func isSafeASCIIBasename(base string) bool {
	if base == "" {
		return false
	}
	for i := 0; i < len(base); i++ {
		c := base[i]
		if c < 0x20 || c >= 0x80 || c == '/' || c == '\\' {
			return false
		}
		if runtime.GOOS == "windows" && (c == '~' || c == ':') {
			return false
		}
	}
	if runtime.GOOS == "windows" {
		last := base[len(base)-1]
		if last == '.' || last == ' ' {
			return false
		}
		stem := base
		if dot := strings.IndexByte(base, '.'); dot >= 0 {
			stem = base[:dot]
		}
		switch strings.ToUpper(stem) {
		case "CON", "PRN", "AUX", "NUL",
			"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
			"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
			return false
		}
	}
	return true
}

func probeOutputNames(paths []string) error {
	probe, err := os.MkdirTemp(filepath.Dir(paths[0]), ".eddy-check-*")
	if err != nil {
		return fmt.Errorf("checking output names: %w", err)
	}
	untrack := TrackTempPath(probe)
	defer func() {
		_ = os.RemoveAll(probe)
		untrack()
	}()
	for _, path := range paths {
		file, err := os.OpenFile(filepath.Join(probe, filepath.Base(path)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("duplicate output destinations are not allowed: %s", path)
		}
		if err != nil {
			return fmt.Errorf("checking output name %s: %w", path, err)
		}
		if err := file.Close(); err != nil {
			return err
		}
	}
	return nil
}

// CheckOutputAvailable avoids processing a file whose destination is occupied.
// This is an early check only; CommitOutput enforces the policy atomically.
func CheckOutputAvailable(path string, overwrite bool) error {
	if overwrite {
		return nil
	}
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = os.ErrExist
	}
	return outputError(err)
}

// CommitOutput closes a completed temporary file before publishing it. Without
// overwrite, publication atomically fails if any entry already occupies pathOut.
// The caller must arrange to remove the temporary file if publication fails.
func CommitOutput(file *os.File, pathOut string, overwrite bool) error {
	if err := file.Close(); err != nil {
		return err
	}
	var err error
	if overwrite {
		err = os.Rename(file.Name(), pathOut)
	} else {
		err = renameNoReplace(file.Name(), pathOut)
	}
	return outputError(err)
}

type outputExistsError struct {
	err error
}

func (e outputExistsError) Error() string {
	return "output already exists (use -w to overwrite)"
}

func (e outputExistsError) Unwrap() error {
	return e.err
}

func outputError(err error) error {
	if errors.Is(err, os.ErrExist) {
		return outputExistsError{err: err}
	}
	return err
}

// A hard link publishes the complete file exclusively when the platform lacks
// an exclusive rename. Unsupported filesystems fail safely; never fall back to
// checking existence followed by an ordinary rename.
func linkNoReplace(from, to string) error {
	if err := os.Link(from, to); err != nil {
		return err
	}
	return os.Remove(from)
}
