package core

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/70sh1/eddy/testutils"
	"github.com/stretchr/testify/require"
)

const password = "super-secret"

func TestGeneratePassphrase(t *testing.T) {
	cases := []int{6, 7, 8, 9, 10, 12, 15, 50}
	var results []string
	for _, tCase := range cases {
		for range 10 {
			result, err := GeneratePassphrase(tCase)

			require.NoError(t, err)
			require.NotContains(t, results, result)
			results = append(results, result)

			slicedResult := strings.Split(result, "-")
			require.Len(t, slicedResult, tCase)
		}
	}
}

func TestGeneratePassphraseError(t *testing.T) {
	for i := -5; i < 6; i++ {
		result, err := GeneratePassphrase(i)
		require.Error(t, err)
		require.Empty(t, result)
	}
}

func TestDeriveKey(t *testing.T) {
	salt := make([]byte, 16)
	expected := []byte{109, 66, 50, 205, 63, 130, 146, 138, 189, 10, 154, 105, 97, 19, 148, 109, 214, 241, 66, 12, 148, 111, 191, 27, 81, 75, 32, 4, 123, 156, 194, 166}

	key, err := deriveKey(password, salt)
	require.NoError(t, err)
	require.Equal(t, expected, key)
}

func TestDeriveKeyError(t *testing.T) {
	var cases [][]byte
	for i := range 16 {
		cases = append(cases, make([]byte, i))
	}
	for i := 17; i <= 256; i++ {
		cases = append(cases, make([]byte, i))
	}
	for _, tCase := range cases {
		key, err := deriveKey(password, tCase)
		require.Error(t, err)
		require.Nil(t, key)
	}
}

func TestEncryptDecryptFile(t *testing.T) {
	dir := testutils.TestFilesSetup()
	defer testutils.TestFilesCleanup(dir)

	inputs := []string{filepath.Join(dir, "small.txt"), filepath.Join(dir, "big.txt")}
	expectedFileSizes := []int64{116, 10_485_852}

	for i := range inputs {
		input := inputs[i]
		output := input + ".eddy"
		inputFileContent, err := os.ReadFile(input)
		testutils.PanicIfErr(err)
		file, err := os.Open(input)
		testutils.PanicIfErr(err)
		err = EncryptFile(file, output, password, true, io.Discard)
		require.NoError(t, err)
		require.FileExists(t, output)
		outputFileContent, err := os.ReadFile(output)
		testutils.PanicIfErr(err)
		require.Equal(t, expectedFileSizes[i], int64(len(outputFileContent)))
		require.NotEqual(t, inputFileContent, outputFileContent[headerLen:])
	}

	testDecryptFile(t, dir)
}

func testDecryptFile(t *testing.T, dir string) {
	err := os.Remove(filepath.Join(dir, "small.txt"))
	testutils.PanicIfErr(err)
	err = os.Remove(filepath.Join(dir, "big.txt"))
	testutils.PanicIfErr(err)

	inputs := []string{filepath.Join(dir, "small.txt.eddy"), filepath.Join(dir, "big.txt.eddy")}
	expectedOutputContent := [][]byte{[]byte("Hello, world.\nSome text!"), make([]byte, 10_485_760)}

	for i := range inputs {
		input := inputs[i]
		output := strings.TrimSuffix(input, ".eddy")
		inputFileContent, err := os.ReadFile(input)
		testutils.PanicIfErr(err)
		file, err := os.Open(input)
		testutils.PanicIfErr(err)
		defer file.Close()
		err = DecryptFile(file, output, password, false, true, io.Discard)
		require.NoError(t, err)
		require.FileExists(t, output)
		outputFileContent, err := os.ReadFile(output)
		testutils.PanicIfErr(err)

		require.Equal(t, expectedOutputContent[i], outputFileContent)
		require.NotEqual(t, inputFileContent, outputFileContent)
	}
}

func TestDecryptFileError(t *testing.T) {
	dir := testutils.TestFilesSetup()
	defer testutils.TestFilesCleanup(dir)

	err := os.Remove(filepath.Join(dir, "small.txt"))
	testutils.PanicIfErr(err)

	input := filepath.Join(dir, "small.txt.eddy")
	output := strings.TrimSuffix(input, ".eddy")
	file, err := os.Open(input)
	testutils.PanicIfErr(err)
	defer file.Close()
	err = DecryptFile(file, output, "wrong-password", false, true, io.Discard)
	require.Error(t, err)
	require.NoFileExists(t, output)
}

func TestDecryptFileRejectsInputAsOutput(t *testing.T) {
	dir := testutils.TestFilesSetup()
	defer testutils.TestFilesCleanup(dir)
	ciphertext, err := os.ReadFile(filepath.Join(dir, "small.txt.eddy"))
	require.NoError(t, err)

	cases := []struct {
		name   string
		output func(*testing.T, string) string
	}{
		{"same path", func(t *testing.T, input string) string { return input }},
		{"unclean path", func(t *testing.T, input string) string {
			return filepath.Dir(input) + string(os.PathSeparator) + "." + string(os.PathSeparator) + filepath.Base(input)
		}},
		{"relative path", func(t *testing.T, input string) string {
			t.Chdir(filepath.Dir(input))
			return filepath.Base(input)
		}},
		{"symlink", func(t *testing.T, input string) string {
			output := filepath.Join(filepath.Dir(input), "alias")
			if err := os.Symlink(input, output); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			return output
		}},
		{"hard link", func(t *testing.T, input string) string {
			output := filepath.Join(filepath.Dir(input), "alias")
			require.NoError(t, os.Link(input, output))
			return output
		}},
	}
	for _, tc := range cases {
		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/force=%t", tc.name, force), func(t *testing.T) {
				input := filepath.Join(t.TempDir(), "renamed-backup")
				require.NoError(t, os.WriteFile(input, ciphertext, 0o600))
				output := tc.output(t, input)
				source, err := os.Open(input)
				require.NoError(t, err)
				defer source.Close()

				err = DecryptFile(source, output, password, force, true, io.Discard)
				require.ErrorContains(t, err, "input and output refer to the same file")
				for _, path := range []string{input, output} {
					actual, err := os.ReadFile(path)
					require.NoError(t, err)
					require.Equal(t, ciphertext, actual)
				}
			})
		}
	}
}

func TestDecryptRenamedFileToDifferentDirectory(t *testing.T) {
	dir := testutils.TestFilesSetup()
	defer testutils.TestFilesCleanup(dir)
	ciphertext, err := os.ReadFile(filepath.Join(dir, "small.txt.eddy"))
	require.NoError(t, err)
	input := filepath.Join(t.TempDir(), "renamed-backup")
	require.NoError(t, os.WriteFile(input, ciphertext, 0o600))
	source, err := os.Open(input)
	require.NoError(t, err)
	defer source.Close()
	output := filepath.Join(t.TempDir(), filepath.Base(input))

	require.NoError(t, DecryptFile(source, output, password, false, true, io.Discard))
	actual, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, []byte("Hello, world.\nSome text!"), actual)
	actual, err = os.ReadFile(input)
	require.NoError(t, err)
	require.Equal(t, ciphertext, actual)
}

func TestEncryptFileRejectsInputAsOutput(t *testing.T) {
	dir := t.TempDir()
	plaintext := []byte("sensitive input")

	cases := []struct {
		name   string
		output func(*testing.T, string) string
	}{
		{"same path", func(t *testing.T, input string) string { return input }},
		{"hard link", func(t *testing.T, input string) string {
			output := filepath.Join(filepath.Dir(input), "alias.eddy")
			require.NoError(t, os.Link(input, output))
			return output
		}},
		{"symlink", func(t *testing.T, input string) string {
			output := filepath.Join(filepath.Dir(input), "sym.eddy")
			if err := os.Symlink(input, output); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			return output
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := filepath.Join(dir, tc.name+".txt")
			require.NoError(t, os.WriteFile(input, plaintext, 0o600))
			output := tc.output(t, input)
			source, err := os.Open(input)
			require.NoError(t, err)
			defer source.Close()

			err = EncryptFile(source, output, password, true, io.Discard)
			require.ErrorContains(t, err, "input and output refer to the same file")
			actual, err := os.ReadFile(input)
			require.NoError(t, err)
			require.Equal(t, plaintext, actual)
		})
	}
}

func TestBufferPoolAndArenaZeroing(t *testing.T) {
	bp := getBuf(mediumChunk)
	backing := *bp
	for i := range backing {
		backing[i] = 0xAB
	}
	putBuf(bp)
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("pooled buffer byte %d was not zeroed: %x", i, b)
		}
	}

	heapArena := allocHeapFallback(4096)
	rawAlias := heapArena.raw
	for i := range rawAlias {
		rawAlias[i] = 0xCD
	}
	heapArena.release()
	for i, b := range rawAlias {
		if b != 0 {
			t.Fatalf("heap arena byte %d was not zeroed: %x", i, b)
		}
	}

	mappedArena := allocOffHeap(4096)
	for i := range mappedArena.raw {
		mappedArena.raw[i] = 0xEF
	}
	mappedArena.release()
	require.Nil(t, mappedArena.raw)
	require.Nil(t, mappedArena.words)
}

func TestPayloadSizeLimitRejectedBeforeKDF(t *testing.T) {
	dir := t.TempDir()
	oversized := filepath.Join(dir, "huge.bin")
	f, err := os.Create(oversized)
	require.NoError(t, err)
	if err := f.Truncate(MaxPayloadSize + 1); err != nil {
		f.Close()
		t.Skipf("sparse file > 256 GiB unsupported on this filesystem: %v", err)
	}
	require.NoError(t, f.Close())

	src, err := os.Open(oversized)
	require.NoError(t, err)
	err = EncryptFile(src, oversized+".eddy", password, true, io.Discard)
	require.NoError(t, src.Close())
	require.ErrorIs(t, err, ErrFileTooLarge)

	oversizedEnc := filepath.Join(dir, "huge.eddy")
	ef, err := os.Create(oversizedEnc)
	require.NoError(t, err)
	_, err = ef.Write(make([]byte, headerLen))
	require.NoError(t, err)
	if err := ef.Truncate(headerLen + MaxPayloadSize + 1); err != nil {
		ef.Close()
		t.Skipf("sparse file > 256 GiB unsupported on this filesystem: %v", err)
	}
	require.NoError(t, ef.Close())

	decSrc, err := os.Open(oversizedEnc)
	require.NoError(t, err)
	err = DecryptFile(decSrc, filepath.Join(dir, "out.bin"), password, false, true, io.Discard)
	require.NoError(t, decSrc.Close())
	require.ErrorIs(t, err, ErrFileTooLarge)

	tmpFiles, err := filepath.Glob(filepath.Join(dir, "*.tmp"))
	require.NoError(t, err)
	require.Empty(t, tmpFiles)
}
