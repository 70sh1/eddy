package core

import (
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"os"
	"strings"
	"sync"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20"
)

type Mode int

const (
	Encryption Mode = iota
	Decryption
)

const (
	headerLen = 92
	bufSize   = 1 << 20

	// MaxPayloadSize is the maximum payload size supported by RFC 8439 ChaCha20
	// after counter 0 is consumed to derive the 64-byte BLAKE2b MAC key
	// (256 GiB - 64 bytes).
	MaxPayloadSize int64 = (1<<32 - 1) * 64
)

// ErrFileTooLarge is returned when an input exceeds the ChaCha20 payload limit.
var ErrFileTooLarge = errors.New("file exceeds maximum supported size (256 GiB - 64 bytes)")

// progressZeroBuf is a read-only zeroed BSS buffer used to report byte progress
// without exposing plaintext or ciphertext bytes to progress writers.
var progressZeroBuf [largeChunk]byte

type progressCountWriter struct {
	w io.Writer
}

func (p progressCountWriter) Write(b []byte) (int, error) {
	rem := len(b)
	for rem > 0 {
		n := min(rem, len(progressZeroBuf))
		written, err := p.w.Write(progressZeroBuf[:n])
		if err != nil {
			return len(b) - rem + written, err
		}
		if written != n {
			return len(b) - rem + written, io.ErrShortWrite
		}
		rem -= n
	}
	return len(b), nil
}

func wrapProgress(progress io.Writer) io.Writer {
	if progress == nil || progress == io.Discard {
		return nil
	}
	return progressCountWriter{w: progress}
}

//go:embed wordlist.txt
var wordlist string

var wordlistWords = sync.OnceValue(func() []string {
	return strings.Split(wordlist, "\n")
})

type processor struct {
	c          *chacha20.Cipher
	blake      hash.Hash
	source     *os.File
	nonce      []byte
	scryptSalt []byte
}

// Creates new ChaCha20-BLAKE2b processor with underlying "source" file.
func newProcessor(source *os.File, password string, mode Mode) (*processor, error) {
	var headerSource io.Reader = source
	if mode == Encryption {
		headerSource = rand.Reader
	}

	var hdr [chacha20.NonceSize + 16]byte
	n, err := io.ReadFull(headerSource, hdr[:])
	if err != nil {
		if n < chacha20.NonceSize {
			return nil, fmt.Errorf("error generating/reading nonce: %w", err)
		}
		return nil, fmt.Errorf("error generating/reading salt: %w", err)
	}

	nonce := append([]byte(nil), hdr[:chacha20.NonceSize]...)
	salt := append([]byte(nil), hdr[chacha20.NonceSize:]...)
	proc, key, err := newProcessorWithKey(source, password, nonce, salt, deriveKey)
	if len(key) > 0 {
		clear(key)
	}
	return proc, err
}

func newProcessorWithKey(source *os.File, password string, nonce, salt []byte, derive func(string, []byte) ([]byte, error)) (*processor, []byte, error) {
	key, err := derive(password, salt)
	if err != nil {
		return nil, nil, err
	}

	c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		clear(key)
		return nil, nil, fmt.Errorf("error initializing cipher: %w", err)
	}

	var blakeKey [64]byte
	c.XORKeyStream(blakeKey[:], blakeKey[:])
	blake, err := blake2b.New512(blakeKey[:])
	clear(blakeKey[:])
	if err != nil {
		clear(key)
		return nil, nil, err
	}

	return &processor{c, blake, source, nonce, salt}, key, nil
}

// Derives a key using scrypt KDF with an off-heap scratch arena released immediately.
func deriveKey(password string, salt []byte) ([]byte, error) {
	return deriveKeyWithPlan(password, salt, 0)
}

func deriveKeyWithPlan(password string, salt []byte, forcedStride int) ([]byte, error) {
	if len(salt) != 16 {
		return nil, errors.New("wrong scrypt salt length")
	}
	_, stride := resolveKDFPlan(1, 0, forcedStride)
	arena := allocOffHeap(scryptFullBytes / stride)
	defer arena.release()
	return scryptKeyWithScratch(password, salt, arena.words, stride)
}

// Generates a secure passphrase of a given length.
// Returns error if length < 6.
// The resulting passphrase has it's words joined with "-" in between them.
func GeneratePassphrase(length int) (string, error) {
	if length < 6 {
		return "", errors.New("length less than 6 is not secure")
	}
	words := wordlistWords()

	passhprase := make([]string, 0, length)
	for range length {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(words))))
		if err != nil {
			return "", err
		}
		passhprase = append(passhprase, words[n.Int64()])
	}
	return strings.Join(passhprase, "-"), nil
}
