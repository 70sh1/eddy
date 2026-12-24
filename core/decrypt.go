package core

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"

	"github.com/70sh1/eddy/pathutils"
	"golang.org/x/crypto/chacha20"
)

// DecryptFile publishes staged plaintext only after authentication, unless force
// is true. Unless overwrite is true, an existing destination is never replaced.
func DecryptFile(source *os.File, pathOut, password string, force, overwrite bool, progress io.Writer) error {
	return FileProcessor{}.DecryptFile(source, pathOut, password, force, overwrite, progress)
}

// DecryptFile authenticates and publishes plaintext using the batch CPU budget.
// Forced decryption parallelizes ChaCha20 and I/O without MAC verification.
func (p FileProcessor) DecryptFile(source *os.File, pathOut, password string, force, overwrite bool, progress io.Writer) error {
	derived := false
	defer func() {
		if !derived {
			p.skipKDF()
		}
	}()

	ctx := p.context()
	if err := ctx.Err(); err != nil {
		return err
	}

	sourceInfo, err := source.Stat()
	if err != nil {
		return fmt.Errorf("error checking input file: %w", err)
	}
	outputInfo, err := os.Stat(pathOut)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("error checking output file: %w", err)
	}
	if err == nil && os.SameFile(sourceInfo, outputInfo) {
		return errors.New("input and output refer to the same file; choose a different output directory")
	}

	// Read the entire 92-byte header in one syscall and reject truncated files before KDF.
	var hdr [headerLen]byte
	n, err := io.ReadFull(source, hdr[:])
	if err != nil {
		if n < chacha20.NonceSize {
			return fmt.Errorf("error generating/reading nonce: %w", err)
		}
		if n < chacha20.NonceSize+16 {
			return fmt.Errorf("error generating/reading salt: %w", err)
		}
		if !force {
			return fmt.Errorf("error verifying file: failed to read MAC tag: %w", err)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		if _, seekErr := source.Seek(headerLen, io.SeekStart); seekErr != nil {
			return seekErr
		}
	}

	var isRegular bool
	var srcOffset int64 = headerLen
	var remaining int64
	if sourceInfo.Mode().IsRegular() {
		if offset, seekErr := source.Seek(0, io.SeekCurrent); seekErr == nil {
			isRegular = true
			srcOffset = offset
			remaining = max(0, sourceInfo.Size()-offset)
			if remaining > MaxPayloadSize {
				return ErrFileTooLarge
			}
			if remaining > 0 {
				adviseSequentialRead(source, sourceInfo.Size())
			}
		}
	}

	nonce := append([]byte(nil), hdr[:12]...)
	salt := append([]byte(nil), hdr[12:28]...)
	expectedTag := hdr[28:92]

	derived = true
	proc, key, err := newProcessorWithKey(source, password, nonce, salt, p.deriveKey)
	if err != nil {
		return err
	}
	defer clear(key)
	prog := wrapProgress(progress)

	if p.onBeforeRead != nil {
		p.onBeforeRead()
	}

	var prefix []byte
	if !force && isRegular && remaining <= smallFileMax && (p.minSize <= 0 || remaining < p.minSize) {
		bp := getBuf(smallFileMax + 1)
		touched := 0
		defer func() {
			*bp = (*bp)[:touched]
			putBuf(bp)
		}()
		buf := *bp
		n, readErr := readFullChunk(source, buf)
		touched = n
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		if readErr == io.EOF && n <= smallFileMax {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := writeComplete(proc.blake, buf[:n]); err != nil {
				return err
			}
			var actualTag [64]byte
			if subtle.ConstantTimeCompare(expectedTag, proc.blake.Sum(actualTag[:0])) != 1 {
				return errors.New("incorrect password or corrupt/forged data")
			}
			proc.c.XORKeyStream(buf[:n], buf[:n])

			tmpFile, err := os.CreateTemp(filepath.Dir(pathOut), "*.tmp")
			if err != nil {
				return err
			}
			untrack := pathutils.TrackTempPath(tmpFile.Name())
			defer func() {
				pathutils.CloseAndRemove(tmpFile)
				untrack()
			}()

			if n > 0 {
				if err := writeComplete(tmpFile, buf[:n]); err != nil {
					return err
				}
				if prog != nil {
					if err := writeComplete(prog, buf[:n]); err != nil {
						return err
					}
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return pathutils.CommitOutput(tmpFile, pathOut, overwrite)
		}
		prefix = bytes.Clone(buf[:n])
		defer clear(prefix)
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(pathOut), "*.tmp")
	if err != nil {
		return err
	}
	untrack := pathutils.TrackTempPath(tmpFile.Name())
	defer func() {
		pathutils.CloseAndRemove(tmpFile)
		untrack()
	}()

	if isRegular && remaining >= 4<<20 {
		preallocateFile(tmpFile, remaining)
	}

	// Decrypt into the temporary file without publishing unauthenticated data.
	var dst io.Writer = tmpFile
	if prog != nil {
		dst = io.MultiWriter(tmpFile, prog)
	}

	usePipe, chunkSize, stripes := p.pipelinePlan(isRegular, remaining, !force)
	if usePipe && prefix == nil {
		var mac hash.Hash
		if !force {
			mac = proc.blake
		}
		var pool *cryptPool
		if p.batch != nil && stripes >= 2 {
			pool = p.batch.getCryptPool()
		}
		err = copyParallelPipeline(parallelPipeConfig{
			ctx:          ctx,
			dst:          dst,
			src:          source,
			srcFile:      source,
			srcOffset:    srcOffset,
			fileSize:     remaining,
			key:          key,
			nonce:        nonce,
			startCounter: 1,
			mac:          mac,
			decrypt:      true,
			chunkSize:    chunkSize,
			stripes:      stripes,
			pool:         pool,
		})
	} else {
		var ciphertext io.Reader = source
		if prefix != nil {
			ciphertext = io.MultiReader(bytes.NewReader(prefix), source)
		}
		var mac hash.Hash
		if !force {
			mac = proc.blake
		}
		err = copySerialWithPromotion(serialPromoteConfig{
			ctx:        ctx,
			processor:  p,
			dst:        dst,
			src:        ciphertext,
			srcFile:    source,
			srcOffset:  srcOffset,
			isRegular:  isRegular,
			remaining:  remaining,
			stream:     proc.c,
			key:        key,
			nonce:      nonce,
			mac:        mac,
			decrypt:    true,
			canPromote: p.batch != nil && isRegular && prefix == nil,
		})
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var actualTag [64]byte
	if !force && subtle.ConstantTimeCompare(expectedTag, proc.blake.Sum(actualTag[:0])) != 1 {
		return errors.New("incorrect password or corrupt/forged data")
	}
	return pathutils.CommitOutput(tmpFile, pathOut, overwrite)
}
