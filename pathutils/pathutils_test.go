package pathutils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/70sh1/eddy/testutils"
	"github.com/stretchr/testify/require"
)

func TestHasDuplicates(t *testing.T) {
	cases := []struct {
		in       []string
		expected bool
	}{
		{
			in:       []string{"a", "b", "a"},
			expected: true,
		},
		{
			in:       []string{"a", "a", "a"},
			expected: true,
		},
		{
			in:       []string{"a", "b", "c"},
			expected: false,
		},
		{
			in:       []string{"1", "11", "-1"},
			expected: false,
		},
		{
			in:       []string{"a"},
			expected: false,
		},
		{
			in:       []string{""},
			expected: false,
		},
	}
	for _, tCase := range cases {
		result := hasDuplicates(tCase.in)
		require.Equal(t, tCase.expected, result)
	}
}

func TestFilenameOverflowPreservesGraphemeClusters(t *testing.T) {
	require.Equal(t, "short", FilenameOverflow("short", 25))
	require.Equal(t, "2026-12-24_backup_001.txt", FilenameOverflow("2026-12-24_backup_001.txt", 25))
	require.Equal(t, "2026-12-24_backup_001.txt...", FilenameOverflow("2026-12-24_backup_001.txt!", 25))
	require.Equal(t, "a\u0301b", FilenameOverflow("a\u0301b", 2))
	require.Equal(t, "a\u0301b...", FilenameOverflow("a\u0301bc", 2))
	require.Equal(t, "👩🏽‍💻", FilenameOverflow("👩🏽‍💻", 1))
	require.Equal(t, "👩🏽‍💻...", FilenameOverflow("👩🏽‍💻ab", 1))
	require.Equal(t, "", FilenameOverflow("abc", 0))
}

func TestExpandGlobs(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "backup1.txt")
	b := filepath.Join(dir, "backup2.txt")
	other := filepath.Join(dir, "notes.txt")
	for _, p := range []string{a, b, other} {
		require.NoError(t, os.WriteFile(p, []byte("data"), 0o600))
	}

	got, err := ExpandGlobs([]string{filepath.Join(dir, "backup*")})
	require.NoError(t, err)
	require.Equal(t, []string{a, b}, got)

	// Unmatched pattern stays verbatim so downstream reports file not found.
	unmatched := filepath.Join(dir, "missing*")
	got, err = ExpandGlobs([]string{unmatched})
	require.NoError(t, err)
	require.Equal(t, []string{unmatched}, got)

	// Malformed pattern returns an error.
	_, err = ExpandGlobs([]string{filepath.Join(dir, "[broken")})
	require.ErrorContains(t, err, "invalid pattern")

	// Empty path is preserved for CleanAndCheckPaths validation.
	got, err = ExpandGlobs([]string{"", a})
	require.NoError(t, err)
	require.Equal(t, []string{"", a}, got)

	// Literal file containing glob metacharacters is not expanded if it exists.
	literal := filepath.Join(dir, "file[1].txt")
	if err := os.WriteFile(literal, []byte("lit"), 0o600); err == nil {
		got, err = ExpandGlobs([]string{literal})
		require.NoError(t, err)
		require.Equal(t, []string{literal}, got)
	}
}

func TestCleanAndCheckPaths(t *testing.T) {
	dir := testutils.TestFilesSetup()
	defer testutils.TestFilesCleanup(dir)

	cases := []struct {
		pathsIn       []string
		pathsExpected []string
		dirIn         string
		dirExpected   string
	}{
		{
			[]string{"C:/t./11est/something.txt", "D:/path/something.txt", "C:////\\/"},
			[]string{filepath.Clean("C:/t./11est/something.txt"), filepath.Clean("D:/path/something.txt"), filepath.Clean("C:////\\/")},
			"",
			"",
		},
		{
			[]string{"C:\\something.txt", "H:/qq", "a", "/home/\\//user//test/some"},
			[]string{filepath.Clean("C:\\something.txt"), filepath.Clean("H:/qq"), filepath.Clean("a"), filepath.Clean("/home/\\//user//test/some")},
			"",
			"",
		},
		{
			[]string{"file1", "./file2", "/////somewhere\\file3"},
			[]string{filepath.Clean("file1"), filepath.Clean("./file2"), filepath.Clean("/////somewhere\\file3")},
			dir,
			filepath.Clean(dir),
		},
		{
			[]string{"file1"},
			[]string{filepath.Clean("file1")},
			".",
			".",
		},
		{
			[]string{"file.txt"},
			[]string{filepath.Clean("file.txt")},
			dir,
			filepath.Clean(dir),
		},
	}
	for _, tCase := range cases {
		pathsOut, dirOut, err := CleanAndCheckPaths(tCase.pathsIn, tCase.dirIn)
		require.NoError(t, err)
		require.Equal(t, tCase.pathsExpected, pathsOut)
		require.Equal(t, tCase.dirExpected, dirOut)
	}
}

func TestCleanAndCheckPathsError(t *testing.T) {
	dir := testutils.TestFilesSetup()
	defer testutils.TestFilesCleanup(dir)
	cases := []struct {
		pathsIn        []string
		pathsExpected  []string
		dirIn          string
		dirExpected    string
		errMsgExpected string
	}{
		{
			[]string{""},
			nil,
			"",
			"",
			"empty path sequence",
		},
		{
			[]string{""},
			nil,
			dir,
			"",
			"empty path sequence",
		},
		{
			[]string{},
			nil,
			"",
			"",
			"empty path sequence",
		},
		{
			[]string{"file1", ""},
			nil,
			"",
			"",
			"empty path is not allowed",
		},
		{
			[]string{"C:\\something.txt", "H:/qq", "a"},
			nil,
			"this-dir-doesnt-exist",
			"",
			"", // Expecting OS specific err
		},
		{
			[]string{"path/to/something", "path\\////to//\\/something2/", "file1"},
			nil,
			filepath.Join(dir, "small.txt"),
			"",
			"'small.txt' is not a directory",
		},
		{
			[]string{"path/to/something", "path//to//something/", "file1"},
			nil,
			"",
			"",
			"duplicate paths are not allowed",
		},
	}
	for _, tCase := range cases {
		pathsOut, dirOut, err := CleanAndCheckPaths(tCase.pathsIn, tCase.dirIn)
		require.ErrorContains(t, err, tCase.errMsgExpected)
		require.Equal(t, tCase.pathsExpected, pathsOut)
		require.Equal(t, tCase.dirExpected, dirOut)
	}
}

func TestCloseAndRemove(t *testing.T) {
	dir := testutils.TestFilesSetup()
	defer testutils.TestFilesCleanup(dir)
	file, err := os.Open(filepath.Join(dir, "small.txt"))
	if err != nil {
		file.Close()
		panic(err)
	}

	CloseAndRemove(file)

	require.NoFileExists(t, file.Name())
}

func TestOpenAndGetSize(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	require.NoError(t, os.WriteFile(regular, []byte("contents"), 0o600))

	file, size, err := OpenAndGetSize(regular)
	require.NoError(t, err)
	require.Equal(t, int64(len("contents")), size)
	require.NoError(t, file.Close())

	file, size, err = OpenAndGetSize(dir)
	require.ErrorContains(t, err, "processing directories is not supported")
	require.Nil(t, file)
	require.Zero(t, size)

	file, size, err = OpenAndGetSize(filepath.Join(dir, "missing"))
	require.EqualError(t, err, "file not found")
	require.Nil(t, file)
	require.Zero(t, size)
}
