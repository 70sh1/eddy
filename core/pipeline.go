package core

import (
	"crypto/cipher"
	"errors"
	"hash"
	"io"
	"runtime"
)

const (
	pipelineChunk   = 1 << 20
	pipelineBuffers = 3
)

func writeComplete(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

type pipelineOutcome struct {
	err        error
	panicValue any
	goexit     bool
}

// The caller is the producer and the sole owner of one cryptographic state;
// one consumer owns the other state. A buffer is owned by exactly one stage.
// Returning joins the consumer, including on errors. Cancellation wakes channel
// waits; it cannot interrupt an already-running Read or Write.
func copyPipeline(dst io.Writer, src io.Reader, stream cipher.Stream, mac hash.Hash, decrypt bool) (returnErr error) {
	free := make(chan []byte, pipelineBuffers)
	ready := make(chan []byte, pipelineBuffers)
	stopped := make(chan struct{})
	var outcome pipelineOutcome
	for range pipelineBuffers {
		free <- make([]byte, pipelineChunk)
	}
	go func() {
		completed := false
		defer func() {
			if value := recover(); value != nil {
				outcome.panicValue = value
			} else if !completed {
				outcome.goexit = true
			}
			close(stopped)
		}()
		for data := range ready {
			if decrypt {
				stream.XORKeyStream(data, data)
			} else {
				outcome.err = writeComplete(mac, data)
			}
			if outcome.err == nil {
				outcome.err = writeComplete(dst, data)
			}
			if outcome.err != nil {
				break
			}
			// Fixed ownership means this channel cannot be full while we own a buffer.
			free <- data[:cap(data)]
		}
		completed = true
	}()
	defer func() {
		producerPanic := recover()
		close(ready)
		<-stopped
		// Join on every exit path. Preserve synchronous caller recovery semantics.
		if producerPanic != nil {
			panic(producerPanic)
		}
		if outcome.panicValue != nil {
			panic(outcome.panicValue)
		}
		if outcome.goexit {
			runtime.Goexit()
		}
		if returnErr == nil {
			returnErr = outcome.err
		} else if outcome.err != nil {
			returnErr = errors.Join(returnErr, outcome.err)
		}
	}()
	var readErr error
	emptyReads := 0
produce:
	for {
		var buffer []byte
		select {
		case <-stopped:
			break produce
		case buffer = <-free:
		}
		// Prefer noticing a consumer failure before starting another file read.
		select {
		case <-stopped:
			break produce
		default:
		}
		n, err := src.Read(buffer)
		if n < 0 || n > len(buffer) {
			readErr = errors.New("invalid read count")
			break
		}
		if n > 0 {
			emptyReads = 0
			data := buffer[:n]
			if decrypt {
				if e := writeComplete(mac, data); e != nil {
					readErr = e
					break
				}
			} else {
				stream.XORKeyStream(data, data)
			}
			select {
			case <-stopped:
				break produce
			case ready <- data:
			}
		} else {
			free <- buffer
			emptyReads++
		}
		if err != nil {
			if err != io.EOF {
				readErr = err
			}
			break
		}
		if emptyReads >= 100 {
			readErr = io.ErrNoProgress
			break
		}
	}
	return readErr
}
