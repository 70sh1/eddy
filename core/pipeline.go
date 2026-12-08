package core

import (
	"context"
	"crypto/cipher"
	"errors"
	"hash"
	"io"
	"os"
	"runtime"
	"sync"

	"golang.org/x/crypto/chacha20"
)

const (
	pipelineChunk   = 1 << 20
	pipelineBuffers = 4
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

type pipeChunk struct {
	buf     []byte
	n       int
	counter uint64
}

type cryptSpan struct {
	start int
	end   int
}

type cryptTask struct {
	key       []byte
	nonce     []byte
	counter   uint32
	data      []byte
	wg        *sync.WaitGroup
	panicOnce *sync.Once
	panicVal  *any
}

// cryptPool shares a pool of idle ChaCha20 stripe workers across a batch so
// active large files opportunistically steal idle cores per chunk.
type cryptPool struct {
	tasks chan cryptTask
	wg    sync.WaitGroup
}

func newCryptPool(workers int) *cryptPool {
	workers = max(1, workers)
	p := &cryptPool{
		tasks: make(chan cryptTask),
	}
	p.wg.Add(workers)
	for range workers {
		go func() {
			defer p.wg.Done()
			for task := range p.tasks {
				func() {
					defer func() {
						if r := recover(); r != nil {
							task.panicOnce.Do(func() { *task.panicVal = r })
						}
						task.wg.Done()
					}()
					xorStripe(task.key, task.nonce, task.counter, task.data)
				}()
			}
		}()
	}
	return p
}

func (p *cryptPool) Close() {
	if p == nil {
		return
	}
	close(p.tasks)
	p.wg.Wait()
}

func xorStripe(key, nonce []byte, counter uint32, data []byte) {
	if len(data) == 0 {
		return
	}
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		panic(err)
	}
	c.SetCounter(counter)
	c.XORKeyStream(data, data)
}

func xorParallel(key, nonce []byte, baseCounter uint64, data []byte, stripes int, pool *cryptPool) {
	if len(data) == 0 {
		return
	}
	numBlocks := (uint64(len(data)) + 63) / 64
	if baseCounter >= 1<<32 || baseCounter+numBlocks > 1<<32 {
		panic("chacha20: counter overflow")
	}
	if stripes <= 1 || len(data) < 128<<10 {
		xorStripe(key, nonce, uint32(baseCounter), data)
		return
	}

	stripeLen := ((len(data) / stripes) + 63) &^ 63
	if stripeLen < 64<<10 {
		stripeLen = 64 << 10
	}
	if stripeLen >= len(data) {
		xorStripe(key, nonce, uint32(baseCounter), data)
		return
	}

	var wg sync.WaitGroup
	var panicOnce sync.Once
	var panicVal any
	var local [8]cryptSpan
	localCount := 0

	firstEnd := stripeLen
	for off := firstEnd; off < len(data); off += stripeLen {
		end := min(off+stripeLen, len(data))
		// Keep the last tail merged if it would be tiny.
		if len(data)-end > 0 && len(data)-end < 32<<10 {
			end = len(data)
		}
		cnt := uint32(baseCounter + uint64(off/64))
		sub := data[off:end]

		if pool != nil {
			wg.Add(1)
			select {
			case pool.tasks <- cryptTask{
				key:       key,
				nonce:     nonce,
				counter:   cnt,
				data:      sub,
				wg:        &wg,
				panicOnce: &panicOnce,
				panicVal:  &panicVal,
			}:
			default:
				wg.Done()
				if localCount < len(local) {
					local[localCount] = cryptSpan{start: off, end: end}
					localCount++
				} else {
					xorStripe(key, nonce, cnt, sub)
				}
			}
		} else {
			wg.Add(1)
			go func(c uint32, s []byte) {
				defer func() {
					if r := recover(); r != nil {
						panicOnce.Do(func() { panicVal = r })
					}
					wg.Done()
				}()
				xorStripe(key, nonce, c, s)
			}(cnt, sub)
		}

		if end == len(data) {
			break
		}
	}

	xorStripe(key, nonce, uint32(baseCounter), data[:firstEnd])
	for i := range localCount {
		sp := local[i]
		xorStripe(key, nonce, uint32(baseCounter+uint64(sp.start/64)), data[sp.start:sp.end])
	}
	wg.Wait()
	if panicVal != nil {
		panic(panicVal)
	}
}

func readFullChunk(src io.Reader, buf []byte) (int, error) {
	filled := 0
	emptyReads := 0
	for filled < len(buf) {
		n, err := src.Read(buf[filled:])
		if n < 0 || n > len(buf)-filled {
			return filled, errors.New("invalid read count")
		}
		if n > 0 {
			filled += n
			emptyReads = 0
		} else if err == nil {
			emptyReads++
			if emptyReads >= 100 {
				return filled, io.ErrNoProgress
			}
		}
		if err != nil {
			return filled, err
		}
	}
	return filled, nil
}

type parallelPipeConfig struct {
	ctx          context.Context
	dst          io.Writer
	src          io.Reader
	srcFile      *os.File
	srcOffset    int64
	fileSize     int64
	key          []byte
	nonce        []byte
	startCounter uint32
	mac          hash.Hash
	decrypt      bool
	chunkSize    int
	stripes      int
	pool         *cryptPool
}

type serialPromoteConfig struct {
	ctx        context.Context
	processor  FileProcessor
	dst        io.Writer
	src        io.Reader
	srcFile    *os.File
	srcOffset  int64
	isRegular  bool
	remaining  int64
	stream     cipher.Stream
	key        []byte
	nonce      []byte
	mac        hash.Hash
	decrypt    bool
	canPromote bool
}

func copySerialWithPromotion(cfg serialPromoteConfig) error {
	bp := getBuf(bufSize)
	maxUsed := 0
	defer func() {
		if bp != nil {
			*bp = (*bp)[:maxUsed]
			putBuf(bp)
		}
	}()
	buf := (*bp)[:bufSize]

	var processed int64
	var evictedUntil int64
	const evictStep = 16 << 20
	emptyReads := 0

	for {
		if cfg.ctx != nil {
			if err := cfg.ctx.Err(); err != nil {
				return err
			}
		}
		if cfg.canPromote && processed > 0 && processed%64 == 0 {
			left := cfg.remaining - processed
			usePipe, chunkSize, stripes := cfg.processor.pipelinePlan(cfg.isRegular, left, cfg.mac != nil)
			if usePipe {
				counter64 := uint64(1) + uint64(processed)/64
				if counter64 < 1<<32 {
					*bp = (*bp)[:maxUsed]
					putBuf(bp)
					bp = nil
					if cfg.processor.onPromote != nil {
						cfg.processor.onPromote()
					}
					var pool *cryptPool
					if cfg.processor.batch != nil && stripes >= 2 {
						pool = cfg.processor.batch.getCryptPool()
					}
					return copyParallelPipeline(parallelPipeConfig{
						ctx:          cfg.ctx,
						dst:          cfg.dst,
						src:          cfg.src,
						srcFile:      cfg.srcFile,
						srcOffset:    cfg.srcOffset + processed,
						fileSize:     left,
						key:          cfg.key,
						nonce:        cfg.nonce,
						startCounter: uint32(counter64),
						mac:          cfg.mac,
						decrypt:      cfg.decrypt,
						chunkSize:    chunkSize,
						stripes:      stripes,
						pool:         pool,
					})
				}
			}
		}

		var n int
		var err error
		if cfg.canPromote {
			n, err = readFullChunk(cfg.src, buf)
		} else {
			n, err = cfg.src.Read(buf)
			if n < 0 || n > len(buf) {
				return errors.New("invalid read count")
			}
		}

		if n > 0 {
			if n > maxUsed {
				maxUsed = n
			}
			emptyReads = 0
			chunk := buf[:n]
			if cfg.decrypt {
				if cfg.mac != nil {
					if e := writeComplete(cfg.mac, chunk); e != nil {
						return e
					}
				}
				cfg.stream.XORKeyStream(chunk, chunk)
			} else {
				cfg.stream.XORKeyStream(chunk, chunk)
				if cfg.mac != nil {
					if e := writeComplete(cfg.mac, chunk); e != nil {
						return e
					}
				}
			}
			if e := writeComplete(cfg.dst, chunk); e != nil {
				return e
			}
			processed += int64(n)
			if cfg.srcFile != nil && cfg.remaining >= 64<<20 && processed-evictedUntil >= evictStep {
				evictReadCache(cfg.srcFile, cfg.srcOffset+evictedUntil, processed-evictedUntil)
				evictedUntil = processed
			}
		} else if err == nil {
			emptyReads++
			if emptyReads >= 100 {
				return io.ErrNoProgress
			}
		}

		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func copyParallelPipeline(cfg parallelPipeConfig) (returnErr error) {
	if cfg.ctx != nil {
		if err := cfg.ctx.Err(); err != nil {
			return err
		}
	}
	chunkSize := cfg.chunkSize
	if chunkSize <= 0 {
		chunkSize = pipelineChunk
	}
	if chunkSize%64 != 0 {
		chunkSize = (chunkSize + 63) &^ 63
	}

	var singleStream *chacha20.Cipher
	var localPool *cryptPool
	pool := cfg.pool
	if cfg.stripes <= 1 {
		var err error
		singleStream, err = chacha20.NewUnauthenticatedCipher(cfg.key, cfg.nonce)
		if err != nil {
			return err
		}
		singleStream.SetCounter(cfg.startCounter)
	} else if pool == nil {
		localPool = newCryptPool(cfg.stripes - 1)
		pool = localPool
	}

	var rented [pipelineBuffers]*[]byte
	free := make(chan []byte, pipelineBuffers)
	for i := range pipelineBuffers {
		bp := getBuf(chunkSize)
		rented[i] = bp
		free <- (*bp)[:chunkSize]
	}

	ch1 := make(chan pipeChunk, pipelineBuffers)
	ch3 := make(chan pipeChunk, pipelineBuffers)
	var ch2 chan pipeChunk
	if cfg.mac != nil {
		ch2 = make(chan pipeChunk, pipelineBuffers)
	}

	cancelled := make(chan struct{})
	var cancelOnce sync.Once
	cancel := func() {
		cancelOnce.Do(func() {
			close(cancelled)
		})
	}
	var stopCancel func() bool
	if cfg.ctx != nil {
		stopCancel = context.AfterFunc(cfg.ctx, cancel)
	}

	var outcomes [3]pipelineOutcome
	var stageWG sync.WaitGroup

	runStage := func(slot int, outCh chan<- pipeChunk, fn func() error) {
		stageWG.Add(1)
		go func() {
			completed := false
			defer func() {
				if value := recover(); value != nil {
					outcomes[slot].panicValue = value
					cancel()
				} else if !completed {
					outcomes[slot].goexit = true
					cancel()
				} else if outcomes[slot].err != nil {
					cancel()
				}
				if outCh != nil {
					close(outCh)
				}
				stageWG.Done()
			}()
			outcomes[slot].err = fn()
			completed = true
		}()
	}

	runTransformLoop := func(inCh <-chan pipeChunk, outCh chan<- pipeChunk, fn func(pipeChunk) error) error {
		for {
			select {
			case <-cancelled:
				return nil
			default:
			}
			var pkt pipeChunk
			var ok bool
			select {
			case <-cancelled:
				return nil
			case pkt, ok = <-inCh:
				if !ok {
					return nil
				}
			}
			if err := fn(pkt); err != nil {
				return err
			}
			select {
			case <-cancelled:
				return nil
			case outCh <- pkt:
			}
		}
	}

	cryptChunk := func(pkt pipeChunk) error {
		if singleStream != nil {
			singleStream.XORKeyStream(pkt.buf[:pkt.n], pkt.buf[:pkt.n])
			return nil
		}
		xorParallel(cfg.key, cfg.nonce, pkt.counter, pkt.buf[:pkt.n], cfg.stripes, pool)
		return nil
	}

	switch {
	case cfg.mac == nil:
		// Forced decryption: Reader -> ChaCha20 -> Writer.
		runStage(0, ch3, func() error {
			return runTransformLoop(ch1, ch3, cryptChunk)
		})
	case cfg.decrypt:
		// Authenticated decryption: Reader -> MAC (ciphertext) -> ChaCha20 -> Writer.
		runStage(0, ch2, func() error {
			return runTransformLoop(ch1, ch2, func(pkt pipeChunk) error {
				return writeComplete(cfg.mac, pkt.buf[:pkt.n])
			})
		})
		runStage(1, ch3, func() error {
			return runTransformLoop(ch2, ch3, cryptChunk)
		})
	default:
		// Authenticated encryption: Reader -> ChaCha20 -> MAC (ciphertext) -> Writer.
		runStage(0, ch2, func() error {
			return runTransformLoop(ch1, ch2, cryptChunk)
		})
		runStage(1, ch3, func() error {
			return runTransformLoop(ch2, ch3, func(pkt pipeChunk) error {
				return writeComplete(cfg.mac, pkt.buf[:pkt.n])
			})
		})
	}

	// Writer stage.
	runStage(2, nil, func() error {
		for {
			select {
			case <-cancelled:
				return nil
			default:
			}
			var pkt pipeChunk
			var ok bool
			select {
			case <-cancelled:
				return nil
			case pkt, ok = <-ch3:
				if !ok {
					return nil
				}
			}
			if err := writeComplete(cfg.dst, pkt.buf[:pkt.n]); err != nil {
				return err
			}
			free <- pkt.buf[:cap(pkt.buf)]
		}
	})

	readerCompleted := false
	defer func() {
		producerPanic := recover()
		if producerPanic != nil || !readerCompleted {
			cancel()
		}
		close(ch1)
		stageWG.Wait()
		if stopCancel != nil {
			stopCancel()
		}
		localPool.Close()
		for _, bp := range rented {
			if bp != nil {
				putBuf(bp)
			}
		}
		if producerPanic != nil {
			panic(producerPanic)
		}
		for i := range outcomes {
			if outcomes[i].panicValue != nil {
				panic(outcomes[i].panicValue)
			}
		}
		for i := range outcomes {
			if outcomes[i].goexit {
				runtime.Goexit()
			}
		}
		for i := range outcomes {
			if outcomes[i].err != nil {
				if returnErr == nil {
					returnErr = outcomes[i].err
				} else {
					returnErr = errors.Join(returnErr, outcomes[i].err)
				}
			}
		}
		if returnErr == nil && cfg.ctx != nil && cfg.ctx.Err() != nil {
			returnErr = cfg.ctx.Err()
		}
	}()

	var readErr error
	var totalRead int64
	var evictedUntil int64
	const evictStep = 16 << 20

produce:
	for {
		var buffer []byte
		select {
		case <-cancelled:
			break produce
		case buffer = <-free:
		}
		select {
		case <-cancelled:
			break produce
		default:
		}

		n, err := readFullChunk(cfg.src, buffer)
		if n > 0 {
			blocksDone := totalRead / 64
			counter64 := uint64(cfg.startCounter) + uint64(blocksDone)
			totalRead += int64(n)
			if cfg.srcFile != nil && cfg.fileSize >= 64<<20 && totalRead-evictedUntil >= evictStep {
				evictReadCache(cfg.srcFile, cfg.srcOffset+evictedUntil, totalRead-evictedUntil)
				evictedUntil = totalRead
			}
			pkt := pipeChunk{
				buf:     buffer,
				n:       n,
				counter: counter64,
			}
			select {
			case <-cancelled:
				break produce
			case ch1 <- pkt:
			}
		} else {
			free <- buffer
		}

		if err != nil {
			if err != io.EOF {
				readErr = err
			}
			break
		}
	}
	readerCompleted = true
	return readErr
}

// The caller is the producer and the sole owner of one cryptographic state;
// one consumer owns the other state. A buffer is owned by exactly one stage.
// Returning joins the consumer, including on errors. Cancellation wakes channel
// waits; it cannot interrupt an already-running Read or Write.
func copyPipeline(dst io.Writer, src io.Reader, stream cipher.Stream, mac hash.Hash, decrypt bool) (returnErr error) {
	var rented [pipelineBuffers]*[]byte
	free := make(chan []byte, pipelineBuffers)
	ready := make(chan []byte, pipelineBuffers)
	stopped := make(chan struct{})
	var outcome pipelineOutcome
	for i := range pipelineBuffers {
		bp := getBuf(pipelineChunk)
		rented[i] = bp
		free <- (*bp)[:pipelineChunk]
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
		for _, bp := range rented {
			if bp != nil {
				putBuf(bp)
			}
		}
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
