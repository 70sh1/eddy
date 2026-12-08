package ui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/70sh1/eddy/core"
	"github.com/70sh1/eddy/format"
	"github.com/70sh1/eddy/pathutils"
	"github.com/cheggaaa/pb/v3"
	"github.com/fatih/color"
	"golang.org/x/term"
)

const maxIndividualBars = 32

type BarPool struct {
	pool    *pb.Pool
	started bool
}

// Emoji returns value unless emoji output is disabled.
func Emoji(value string, disabled bool) string {
	if disabled {
		return ""
	}
	return value
}

// Start enables terminal rendering when possible. Progress rendering is optional,
// so terminal setup failures must not prevent file processing.
func (p *BarPool) Start() error {
	if p.started || !term.IsTerminal(int(os.Stderr.Fd())) {
		return nil
	}
	if err := p.pool.Start(); err != nil {
		return nil
	}
	p.started = true
	return nil
}

func (p *BarPool) Stop() error {
	if !p.started {
		return nil
	}
	return p.pool.Stop()
}

// Creates new progress bar pool.
func NewBarPool(paths []string, noEmojiAndColor bool) (*BarPool, []*pb.ProgressBar) {
	barTmpl := `{{ string . "status" }} {{ string . "filename" }} {{ string . "filesize" }} {{ bar . "[" "-"  ">" " " "]" }} {{ string . "error" }}`
	bars := make([]*pb.ProgressBar, len(paths))
	for i, path := range paths {
		bar := pb.New64(1).SetTemplateString(barTmpl).SetMaxWidth(90)
		bar.Set("status", Emoji("  ", noEmojiAndColor))
		bar.Set("filename", pathutils.FilenameOverflow(filepath.Base(path), 25))
		bars[i] = bar
	}
	return &BarPool{pool: pb.NewPool(bars...)}, bars
}

func BarFail(bar *pb.ProgressBar, err error, noEmojiAndColor bool) {
	errText := err.Error()
	if !noEmojiAndColor {
		errText = color.RedString(errText)
	}
	bar.SetTemplateString(`{{ string . "status" }} {{ string . "filename" }} {{ string . "error" }}`)
	bar.SetMaxWidth(0)
	bar.Set("status", Emoji("❌", noEmojiAndColor))
	bar.Set("error", errText)
}

type barWriter struct {
	bar *pb.ProgressBar
}

func (w barWriter) Write(p []byte) (int, error) {
	w.bar.Add(len(p))
	return len(p), nil
}

// BatchProgress renders per-file progress bars for small interactive batches,
// a single summary bar for large interactive batches, and avoids allocations
// when stderr is not a terminal.
type BatchProgress struct {
	pool     *BarPool
	bars     []*pb.ProgressBar
	summary  *pb.ProgressBar
	failedMu sync.Mutex
	failed   int64
	noEmoji  bool
	terminal bool
	stopOnce sync.Once
}

func NewBatchProgress(paths []string, noEmojiAndColor bool) *BatchProgress {
	if len(paths) == 0 || !term.IsTerminal(int(os.Stderr.Fd())) {
		return &BatchProgress{noEmoji: noEmojiAndColor}
	}
	if len(paths) <= maxIndividualBars {
		pool, bars := NewBarPool(paths, noEmojiAndColor)
		return &BatchProgress{
			pool:     pool,
			bars:     bars,
			noEmoji:  noEmojiAndColor,
			terminal: true,
		}
	}
	barTmpl := `{{ string . "status" }} {{ bar . "[" "-" ">" " " "]" }} {{ counters . }} {{ string . "failed" }}`
	summary := pb.New64(int64(len(paths))).SetTemplateString(barTmpl).SetMaxWidth(90)
	summary.Set("status", Emoji("⚡ ", noEmojiAndColor))
	summary.SetWriter(os.Stderr)
	return &BatchProgress{
		summary:  summary,
		noEmoji:  noEmojiAndColor,
		terminal: true,
	}
}

func (p *BatchProgress) Start() error {
	if !p.terminal {
		return nil
	}
	if p.pool != nil {
		return p.pool.Start()
	}
	if p.summary != nil {
		p.summary.Start()
	}
	return nil
}

// IndividualBarsShown reports whether per-file progress bars were rendered to
// an interactive terminal (meaning per-file errors were already shown inline).
func (p *BatchProgress) IndividualBarsShown() bool {
	return p.terminal && p.pool != nil && p.pool.started
}

func (p *BatchProgress) Stop() {
	if !p.terminal {
		return
	}
	p.stopOnce.Do(func() {
		if p.pool != nil {
			_ = p.pool.Stop()
		}
		if p.summary != nil {
			p.summary.Finish()
		}
	})
}

func (p *BatchProgress) SetSize(i int, size int64) {
	if p.bars == nil {
		return
	}
	p.bars[i].SetTotal(size)
	p.bars[i].Set("filesize", format.FormatSize(size))
}

func (p *BatchProgress) Writer(i int) io.Writer {
	if p.bars == nil {
		return io.Discard
	}
	return barWriter{bar: p.bars[i]}
}

func (p *BatchProgress) Done(i int, statusEmoji string) {
	if p.bars != nil {
		p.bars[i].SetCurrent(p.bars[i].Total())
		p.bars[i].Set("status", Emoji(statusEmoji, p.noEmoji))
		p.bars[i].Finish()
		return
	}
	if p.summary != nil {
		p.summary.Increment()
	}
}

func (p *BatchProgress) Fail(i int, err error) {
	if p.bars != nil {
		BarFail(p.bars[i], err, p.noEmoji)
		p.bars[i].Finish()
		return
	}
	if p.summary != nil {
		p.failedMu.Lock()
		p.failed++
		msg := fmt.Sprintf("(%d failed)", p.failed)
		if !p.noEmoji {
			msg = color.RedString(msg)
		}
		p.summary.Set("failed", msg)
		p.failedMu.Unlock()
		p.summary.Increment()
	}
}

var (
	activeTermMu    sync.Mutex
	activeTermFD    int
	activeTermState *term.State
)

// RestoreTerminal restores the saved terminal state if an interactive password
// prompt is currently active. It returns true when a prompt was active.
func RestoreTerminal() bool {
	activeTermMu.Lock()
	state := activeTermState
	fd := activeTermFD
	activeTermState = nil
	activeTermMu.Unlock()
	if state == nil {
		return false
	}
	_ = term.Restore(fd, state)
	return true
}

func readPasswordWithState(fd int) ([]byte, error) {
	var oldState *term.State
	if term.IsTerminal(fd) {
		if s, err := term.GetState(fd); err == nil {
			oldState = s
			activeTermMu.Lock()
			activeTermFD = fd
			activeTermState = s
			activeTermMu.Unlock()
		}
	}
	defer func() {
		if oldState != nil {
			activeTermMu.Lock()
			if activeTermState == oldState {
				activeTermState = nil
			}
			activeTermMu.Unlock()
			_ = term.Restore(fd, oldState)
		}
	}()
	return term.ReadPassword(fd)
}

func AskPassword(mode core.Mode, noEmojiAndColor bool) (string, error) {
	fd := int(os.Stdin.Fd())
	fmt.Print(Emoji("🔑 ", noEmojiAndColor), "Password: ")
	password, err := readPasswordWithState(fd)
	if err != nil {
		clear(password)
		return "", err
	}
	defer clear(password)
	fmt.Print("\r")
	if mode == core.Encryption {
		fmt.Print(Emoji("🔑 ", noEmojiAndColor), "Confirm password: ")
		password2, err := readPasswordWithState(fd)
		if err != nil {
			clear(password2)
			return "", err
		}
		defer clear(password2)
		if !slices.Equal(password, password2) {
			fmt.Print("\r")
			return "", errors.New("passwords do not match")
		}
	}

	return string(password), nil
}
