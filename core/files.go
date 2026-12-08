package core

import (
	"context"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
)

// LargeFileThreshold is the payload size threshold above which files are
// considered large for batch scheduling and parallel pipeline execution.
const LargeFileThreshold = pipelineMinSize

// A conservative cutoff keeps pipeline setup out of KDF-dominated small files.
const pipelineMinSize = 8 << 20

// Batch coordinates shared KDF memory bounds, ChaCha20 stripe workers, and
// active large-file counts across a multi-file operation.
type Batch struct {
	kdf            *kdfPool
	cryptOnce      sync.Once
	crypt          *cryptPool
	remainingLarge atomic.Int64
	maxMemory      int64
	kdfStride      int
	ctx            context.Context
}

// BatchOption configures a Batch.
type BatchOption func(*Batch)

// WithContext binds a cancellation context to all operations in the batch.
func WithContext(ctx context.Context) BatchOption {
	return func(b *Batch) {
		b.ctx = ctx
	}
}

// WithMaxMemory caps total scrypt scratch memory used by the batch in bytes.
func WithMaxMemory(bytes int64) BatchOption {
	return func(b *Batch) {
		b.maxMemory = bytes
	}
}

// WithKDFStride forces the sparse-checkpoint stride (1, 2, or 4) for scrypt.
func WithKDFStride(stride int) BatchOption {
	return func(b *Batch) {
		b.kdfStride = stride
	}
}

// NewBatch creates a batch coordinator for totalFiles files containing
// largeFiles files at or above LargeFileThreshold.
func NewBatch(totalFiles, largeFiles int, opts ...BatchOption) *Batch {
	b := &Batch{}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	slots, stride := resolveKDFPlan(totalFiles, b.maxMemory, b.kdfStride)
	b.kdf = newKDFPool(slots, stride, int64(totalFiles))
	b.remainingLarge.Store(int64(max(0, largeFiles)))
	return b
}

func (b *Batch) getCryptPool() *cryptPool {
	if b == nil {
		return nil
	}
	b.cryptOnce.Do(func() {
		b.crypt = newCryptPool(runtime.GOMAXPROCS(0))
	})
	return b.crypt
}

// Processor returns a FileProcessor configured to share this batch's resources.
func (b *Batch) Processor() FileProcessor {
	if b == nil {
		return FileProcessor{}
	}
	return FileProcessor{
		batch:     b,
		kdfStride: b.kdfStride,
	}
}

// SkipFile accounts for a file that failed before entering key derivation.
func (b *Batch) SkipFile(isLarge bool) {
	if b == nil {
		return
	}
	b.kdf.skipOne()
	if isLarge {
		b.remainingLarge.Add(-1)
	}
}

// FileDone decrements active large-file tracking when processing completes.
func (b *Batch) FileDone(isLarge bool) {
	if b == nil {
		return
	}
	if isLarge {
		b.remainingLarge.Add(-1)
	}
}

// Close releases all batch KDF arenas and stops shared crypto worker pools.
func (b *Batch) Close() {
	if b == nil {
		return
	}
	b.kdf.Close()
	b.crypt.Close()
}

// FileProcessor processes files with a CPU budget shared by a batch. It is safe
// to use concurrently, provided each operation has its own source and output.
// The zero value plans for one concurrent file. Progress writes are serialized
// but may run on a pipeline worker; they finish before the operation exits.
type FileProcessor struct {
	concurrentFiles int
	minSize         int64
	batch           *Batch
	kdfStride       int
	onPromote       func()
}

// NewFileProcessor plans for at most concurrentFiles simultaneous operations.
// Large files use a multi-stage parallel pipeline when spare CPU budget is available.
func NewFileProcessor(concurrentFiles int) FileProcessor {
	return FileProcessor{concurrentFiles: max(1, concurrentFiles)}
}

func (p FileProcessor) usePipeline(source *os.File) bool {
	if p.activeConcurrency() > runtime.GOMAXPROCS(0)/2 {
		return false
	}
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	offset, err := source.Seek(0, io.SeekCurrent)
	if err != nil {
		return false
	}
	return info.Size()-offset >= p.effectiveMinSize()
}

func (p FileProcessor) effectiveMinSize() int64 {
	if p.minSize > 0 {
		return p.minSize
	}
	return pipelineMinSize
}

func (p FileProcessor) activeConcurrency() int {
	if p.batch != nil {
		return max(1, int(p.batch.remainingLarge.Load()))
	}
	return max(1, p.concurrentFiles)
}

func chachaHasFastSIMD() bool {
	switch runtime.GOARCH {
	case "arm64", "ppc64", "ppc64le", "s390x":
		return true
	default:
		return false
	}
}

func (p FileProcessor) pipelinePlan(isRegular bool, remaining int64, authenticated bool) (usePipe bool, chunkSize int, stripes int) {
	procs := max(1, runtime.GOMAXPROCS(0))
	active := p.activeConcurrency()
	if !isRegular || active > procs/2 || remaining < p.effectiveMinSize() {
		return false, 0, 1
	}
	chunkSize = pipelineChunk
	if p.minSize <= 0 && remaining < 16<<20 {
		chunkSize = mediumChunk
	}
	if authenticated && chachaHasFastSIMD() {
		return true, chunkSize, 1
	}
	capStripes := 4
	if !chachaHasFastSIMD() {
		capStripes = 8
	}
	stripes = min(capStripes, max(1, procs/active))
	return true, chunkSize, stripes
}

func (p FileProcessor) context() context.Context {
	if p.batch != nil && p.batch.ctx != nil {
		return p.batch.ctx
	}
	return context.Background()
}

func (p FileProcessor) deriveKey(password string, salt []byte) ([]byte, error) {
	ctx := p.context()
	if p.batch != nil && p.batch.kdf != nil {
		return p.batch.kdf.deriveCtx(ctx, password, salt)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return deriveKeyWithPlan(password, salt, p.kdfStride)
}

func (p FileProcessor) skipKDF() {
	if p.batch != nil && p.batch.kdf != nil {
		p.batch.kdf.skipOne()
	}
}
