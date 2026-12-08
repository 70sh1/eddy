package core

import (
	"io"
	"os"
	"runtime"
)

// FileProcessor processes files with a CPU budget shared by a batch. It is safe
// to use concurrently, provided each operation has its own source and output.
// The zero value plans for one concurrent file. Progress writes are serialized
// but may run on a pipeline worker; they finish before the operation exits.
type FileProcessor struct {
	concurrentFiles int
	minSize         int64
}

// NewFileProcessor plans for at most concurrentFiles simultaneous operations.
// Large authenticated files use a two-stage pipeline only when there are at
// least two CPUs per operation. Other files retain serial processing.
func NewFileProcessor(concurrentFiles int) FileProcessor {
	return FileProcessor{concurrentFiles: max(1, concurrentFiles)}
}

// A conservative cutoff keeps setup out of operations dominated by the KDF.
const pipelineMinSize = 32 << 20

func (p FileProcessor) usePipeline(source *os.File) bool {
	if max(1, p.concurrentFiles) > runtime.GOMAXPROCS(0)/2 {
		return false
	}
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	offset, err := source.Seek(0, io.SeekCurrent)
	minSize := p.minSize
	if minSize <= 0 {
		minSize = pipelineMinSize
	}
	return err == nil && info.Size()-offset >= minSize
}
