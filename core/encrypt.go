package core

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/70sh1/eddy/pathutils"
)

type encryptor processor

// Reads up to len(b) bytes from encryptor's source (file) into buffer b, truncates it if n < len(b),
// XOR it, updates the encryptor's MAC with the resulting slice,
// returns number of bytes read and error.
func (e *encryptor) Read(b []byte) (int, error) {
	n, err := e.source.Read(b)
	if err != nil {
		return n, err
	}
	b = b[:n]
	e.c.XORKeyStream(b, b)
	err = e.updateMac(b)
	return n, err
}

func (e *encryptor) updateMac(data []byte) error {
	n, err := e.blake.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return errors.New("could not write all bytes to mac")
	}
	return nil
}

// EncryptFile stages encrypted output privately and publishes it when complete.
// Unless overwrite is true, an existing destination is never replaced.
func EncryptFile(source *os.File, pathOut, password string, overwrite bool, progress io.Writer) error {
	return FileProcessor{}.EncryptFile(source, pathOut, password, overwrite, progress)
}

// EncryptFile stages and publishes encrypted output using the batch CPU budget.
func (p FileProcessor) EncryptFile(source *os.File, pathOut, password string, overwrite bool, progress io.Writer) error {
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

	var isRegular bool
	var remaining int64
	if sourceInfo.Mode().IsRegular() {
		if offset, seekErr := source.Seek(0, io.SeekCurrent); seekErr == nil {
			isRegular = true
			remaining = max(0, sourceInfo.Size()-offset)
			if remaining > MaxPayloadSize {
				return ErrFileTooLarge
			}
			if remaining > 0 {
				adviseSequentialRead(source, remaining)
			}
		}
	}

	var hdrRand [28]byte
	if _, err := io.ReadFull(rand.Reader, hdrRand[:]); err != nil {
		return fmt.Errorf("error generating/reading nonce: %w", err)
	}
	nonce := append([]byte(nil), hdrRand[:12]...)
	salt := append([]byte(nil), hdrRand[12:]...)

	derived = true
	proc, key, err := newProcessorWithKey(source, password, nonce, salt, p.deriveKey)
	if err != nil {
		return err
	}
	defer clear(key)
	enc := (*encryptor)(proc)
	prog := wrapProgress(progress)

	var prefix []byte
	if isRegular && remaining <= smallFileMax && (p.minSize <= 0 || remaining < p.minSize) {
		bp := getBuf(headerLen + smallFileMax + 1)
		touched := 0
		defer func() {
			*bp = (*bp)[:touched]
			putBuf(bp)
		}()
		buf := *bp
		n, readErr := readFullChunk(source, buf[headerLen:])
		touched = headerLen + n
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		if readErr == io.EOF && n <= smallFileMax {
			if err := ctx.Err(); err != nil {
				return err
			}
			copy(buf[:12], enc.nonce)
			copy(buf[12:28], enc.scryptSalt)
			ct := buf[headerLen : headerLen+n]
			enc.c.XORKeyStream(ct, ct)
			if err := enc.updateMac(ct); err != nil {
				return err
			}
			enc.blake.Sum(buf[28:28])

			tmpFile, err := os.CreateTemp(filepath.Dir(pathOut), "*.tmp")
			if err != nil {
				return err
			}
			untrack := pathutils.TrackTempPath(tmpFile.Name())
			defer func() {
				pathutils.CloseAndRemove(tmpFile)
				untrack()
			}()

			if err := writeComplete(tmpFile, buf[:headerLen+n]); err != nil {
				return err
			}
			if prog != nil && n > 0 {
				if err := writeComplete(prog, ct); err != nil {
					return err
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return pathutils.CommitOutput(tmpFile, pathOut, overwrite)
		}
		// File grew beyond smallFileMax while reading; spill seamlessly to streaming.
		prefix = bytes.Clone(buf[headerLen : headerLen+n])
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
		preallocateFile(tmpFile, remaining+headerLen)
	}

	var header [headerLen]byte
	copy(header[:12], enc.nonce)
	copy(header[12:28], enc.scryptSalt)
	if err := writeComplete(tmpFile, header[:]); err != nil {
		return err
	}

	var dst io.Writer = tmpFile
	if prog != nil {
		dst = io.MultiWriter(tmpFile, prog)
	}

	usePipe, chunkSize, stripes := p.pipelinePlan(isRegular, remaining, true)
	if usePipe && prefix == nil {
		var pool *cryptPool
		if p.batch != nil && stripes >= 2 {
			pool = p.batch.getCryptPool()
		}
		err = copyParallelPipeline(parallelPipeConfig{
			ctx:          ctx,
			dst:          dst,
			src:          source,
			srcFile:      source,
			srcOffset:    0,
			fileSize:     remaining,
			key:          key,
			nonce:        enc.nonce,
			startCounter: 1,
			mac:          enc.blake,
			decrypt:      false,
			chunkSize:    chunkSize,
			stripes:      stripes,
			pool:         pool,
		})
	} else {
		var r io.Reader = source
		if prefix != nil {
			r = io.MultiReader(bytes.NewReader(prefix), source)
		}
		err = copySerialWithPromotion(serialPromoteConfig{
			ctx:        ctx,
			processor:  p,
			dst:        dst,
			src:        r,
			srcFile:    source,
			srcOffset:  0,
			isRegular:  isRegular,
			remaining:  remaining,
			stream:     enc.c,
			key:        key,
			nonce:      enc.nonce,
			mac:        enc.blake,
			decrypt:    false,
			canPromote: p.batch != nil && isRegular && prefix == nil,
		})
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var tagBuf [64]byte
	tag := enc.blake.Sum(tagBuf[:0])
	if _, err := tmpFile.WriteAt(tag, int64(headerLen-len(tag))); err != nil {
		return err
	}

	return pathutils.CommitOutput(tmpFile, pathOut, overwrite)
}
