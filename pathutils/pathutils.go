package pathutils

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rivo/uniseg"
)

// Checks if the given slice of strings contains duplicates.
func hasDuplicates(s []string) bool {
	seen := make(map[string]struct{})
	for _, v := range s {
		if _, exists := seen[v]; exists {
			return true
		}
		seen[v] = struct{}{}
	}
	return false
}

func FilenameOverflow(s string, n int) string {
	if n <= 0 {
		return ""
	}
	gr := uniseg.NewGraphemes(s)
	count := 0
	to := 0
	for gr.Next() {
		if count == n {
			return s[:to] + "..."
		}
		_, to = gr.Positions()
		count++
	}
	return s
}

// ExpandGlobs expands wildcard patterns (*, ?, [...]) for arguments that do not
// already exist literally on disk. Unmatched patterns stay as-is so callers
// report a normal missing-file error.
func ExpandGlobs(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return paths, nil
	}
	expanded := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" || !strings.ContainsAny(p, "*?[") {
			expanded = append(expanded, p)
			continue
		}
		if _, err := os.Lstat(p); err == nil {
			expanded = append(expanded, p)
			continue
		}
		matches, err := filepath.Glob(p)
		if err != nil {
			return nil, fmt.Errorf("invalid pattern %q: %w", p, err)
		}
		if len(matches) == 0 {
			expanded = append(expanded, p)
			continue
		}
		expanded = append(expanded, matches...)
	}
	return expanded, nil
}

// Cleans given paths and outputDir (which is also assumed to be a path) and checks for duplicates.
// Returns cleaned paths or error if any of the checks failed.
func CleanAndCheckPaths(paths []string, outputDir string) ([]string, string, error) {
	if len(paths) == 0 || (len(paths) == 1 && paths[0] == "") {
		return nil, "", errors.New("empty path sequence")
	}

	for i := range paths {
		if paths[i] == "" {
			return nil, "", errors.New("empty path is not allowed")
		}
		paths[i] = filepath.Clean(paths[i])
	}

	if hasDuplicates(paths) {
		return nil, "", errors.New("duplicate paths are not allowed")
	}

	if outputDir != "" {
		outputDir = filepath.Clean(outputDir)
		fileInfo, err := os.Stat(outputDir)
		if err != nil {
			return nil, "", err
		}
		if !fileInfo.IsDir() {
			return nil, "", fmt.Errorf("'%s' is not a directory", filepath.Base(outputDir))
		}
	}

	return paths, outputDir, nil
}

func OpenAndGetSize(path string) (*os.File, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, errors.New("file not found")
		}
		return nil, 0, err
	}
	fileInfo, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	if fileInfo.IsDir() {
		file.Close()
		return nil, 0, errors.New("processing directories is not supported")
	}

	return file, fileInfo.Size(), nil
}

func CloseAndRemove(f *os.File) {
	f.Close()
	os.Remove(f.Name())
}
