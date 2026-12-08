package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/70sh1/eddy/core"
	"github.com/70sh1/eddy/format"
	"github.com/70sh1/eddy/pathutils"
	"github.com/70sh1/eddy/ui"
	"github.com/fatih/color"
	"github.com/urfave/cli/v2"
)

func main() {
	app := &cli.App{
		Name:    "eddy",
		Usage:   "simple and fast file encryption",
		Version: "1.6.1",
		Authors: []*cli.Author{
			{Name: "70sh1", Email: "70sh1@proton.me"},
		},
		UseShortOptionHandling: true,
		Suggest:                true,
		OnUsageError:           onUsageError,
		Before: func(cCtx *cli.Context) error {
			// Remove date/time prefix from logger
			log.SetFlags(0)
			noEmojiAndColor := cCtx.Bool("no-emoji")
			// Only logging errors with log.Fatal so this prefix is set
			logPrefix := "ERROR: "
			if !noEmojiAndColor {
				logPrefix = "❗ " + color.RedString(logPrefix)
			}
			log.SetPrefix(logPrefix)
			return nil
		},
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "output",
				Aliases: []string{"o"},
				Usage:   "specify output directory `PATH`",
			},
			&cli.IntFlag{
				Name:        "passgenlen",
				Aliases:     []string{"g"},
				Usage:       "specify generated passphrase `LENGTH`",
				DefaultText: "6",
			},
			&cli.BoolFlag{
				Name:    "overwrite",
				Aliases: []string{"w"},
				Usage:   "overwrite existing files",
			},
			&cli.BoolFlag{
				Name:    "no-emoji",
				Aliases: []string{"n"},
				Usage:   "disable emojis in output",
			},
			&cli.BoolFlag{
				Name:  "force",
				Usage: "force decrypt (bypass file authentication)",
			},
			&cli.StringFlag{
				Name:  "unsafe-password",
				Usage: "replace password prompt with the provided `PASSWORD`",
			},
			&cli.StringFlag{
				Name:    "max-memory",
				Aliases: []string{"m"},
				Usage:   "limit key derivation memory (e.g. 128M, 256MiB, 1G; min 16M)",
			},
		},
		Commands: []*cli.Command{
			{
				Name:    "encrypt",
				Aliases: []string{"enc", "e"},
				Usage:   "Encrypts provided files",
				Action:  encrypt,
			},
			{
				Name:    "decrypt",
				Aliases: []string{"dec", "d"},
				Usage:   "Decrypts provided files",
				Action:  decrypt,
			},
			{
				Name:    "generate",
				Aliases: []string{"gen", "g"},
				Usage:   "Generates a passhrase of the given length",
				Action:  generate,
			},
		},
	}
	ctx, getSignalExitCode, stopSignals := setupSignalContext()
	err := app.RunContext(ctx, os.Args)
	stopSignals()
	if code := getSignalExitCode(); code != 0 {
		pathutils.CleanupTrackedPaths()
		os.Exit(code)
	}
	if err != nil {
		var reported reportedBatchError
		if errors.As(err, &reported) {
			os.Exit(1)
		}
		printFatalError(err)
	}
}

type reportedBatchError struct {
	err error
}

func (e reportedBatchError) Error() string { return e.err.Error() }
func (e reportedBatchError) Unwrap() error { return e.err }

func printFatalError(err error) {
	for _, line := range strings.Split(err.Error(), "\n") {
		if line != "" {
			log.Print(line)
		}
	}
	os.Exit(1)
}

func checkAnyOutputAvailable(paths, outputs []string, overwrite bool) error {
	if overwrite || len(outputs) == 0 {
		return nil
	}
	errs := make([]error, 0, len(outputs))
	for i, out := range outputs {
		err := pathutils.CheckOutputAvailable(out, false)
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", paths[i], err))
	}
	return errors.Join(errs...)
}

func signalExitCode(sig os.Signal) int {
	if sig == syscall.SIGTERM {
		return 143
	}
	return 130
}

func setupSignalContext() (context.Context, func() int, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	var exitCode atomic.Int32
	done := make(chan struct{})
	go func() {
		first := true
		for {
			select {
			case sig := <-sigCh:
				code := signalExitCode(sig)
				exitCode.CompareAndSwap(0, int32(code))
				if ui.RestoreTerminal() {
					fmt.Fprintln(os.Stderr)
					pathutils.CleanupTrackedPaths()
					os.Exit(code)
				}
				if first {
					first = false
					cancel()
				} else {
					pathutils.CleanupTrackedPaths()
					os.Exit(code)
				}
			case <-done:
				return
			}
		}
	}()

	stop := func() {
		signal.Stop(sigCh)
		close(done)
		cancel()
	}
	getExitCode := func() int {
		return int(exitCode.Load())
	}
	return ctx, getExitCode, stop
}

func printDoneMessage(startTime time.Time, noEmojiAndColor bool) {
	fmt.Println()
	deltaTime := time.Since(startTime).Round(time.Millisecond)
	fmt.Printf("%sDone in %v\n", ui.Emoji("✨ ", noEmojiAndColor), deltaTime)
}

func parseMaxMemory(raw string) (int64, error) {
	if strings.TrimSpace(raw) == "" {
		return 0, nil
	}
	n, err := format.ParseSize(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid --max-memory value %q: %w", raw, err)
	}
	if n < core.MinKDFMemory {
		return 0, fmt.Errorf("--max-memory must be at least 16MiB (got %q)", raw)
	}
	return n, nil
}

func encrypt(cCtx *cli.Context) error {
	var err error

	outputDir := cCtx.String("output")
	overwrite := cCtx.Bool("overwrite")
	passGenSet := cCtx.IsSet("passgenlen")
	passGenLen := cCtx.Int("passgenlen")
	noEmojiAndColor := cCtx.Bool("no-emoji")
	unsafePasswordSet := cCtx.IsSet("unsafe-password")
	password := cCtx.String("unsafe-password")
	if unsafePasswordSet && password == "" {
		return errors.New("--unsafe-password must not be empty")
	}
	if passGenSet && passGenLen < 6 {
		return errors.New("failed to generate passphrase; length less than 6 is not secure")
	}
	if passGenSet && unsafePasswordSet {
		return errors.New("cannot use --passgenlen together with --unsafe-password")
	}
	maxMemory, err := parseMaxMemory(cCtx.String("max-memory"))
	if err != nil {
		return err
	}
	paths := slices.Clone(cCtx.Args().Slice())

	if paths, outputDir, err = pathutils.CleanAndCheckPaths(paths, outputDir); err != nil {
		return err
	}
	outputs, err := outputPaths(paths, outputDir, core.Encryption)
	if err != nil {
		return err
	}
	if err := checkAnyOutputAvailable(paths, outputs, overwrite); err != nil {
		return err
	}
	if cCtx.Context != nil {
		if err := cCtx.Context.Err(); err != nil {
			return err
		}
	}
	fmt.Println()
	if !unsafePasswordSet && !passGenSet {
		if password, err = ui.AskPassword(core.Encryption, noEmojiAndColor); err != nil {
			return err
		}
		passGenLen = 6
	}

	startTime := time.Now()
	if password == "" {
		if password, err = core.GeneratePassphrase(passGenLen); err != nil {
			return fmt.Errorf("failed to generate passphrase; %w", err)
		}
		fmt.Printf(
			"\r%sNOTE: using this passphrase: '%s'\n\n",
			ui.Emoji("🔑 ", noEmojiAndColor), password,
		)
	}

	err = encryptFilesContext(cCtx.Context, paths, outputs, password, overwrite, noEmojiAndColor, maxMemory)
	if err != nil {
		return err
	}
	printDoneMessage(startTime, noEmojiAndColor)

	return nil
}

// Compute and validate the exact destinations before prompting or starting workers.
func outputPaths(paths []string, outputDir string, mode core.Mode) ([]string, error) {
	outputs := make([]string, len(paths))
	for i, path := range paths {
		if mode == core.Encryption {
			outputs[i] = path + ".eddy"
			if outputDir != "" {
				outputs[i] = filepath.Join(outputDir, filepath.Base(outputs[i]))
			}
		} else {
			base := filepath.Base(path)
			outBase := strings.TrimSuffix(base, ".eddy")
			if outBase == "" || outBase == "." || outBase == ".." || strings.ContainsAny(outBase, `/\`) {
				return nil, fmt.Errorf("invalid output filename derived from %q", path)
			}
			if outputDir != "" {
				outputs[i] = filepath.Join(outputDir, outBase)
			} else {
				dir := filepath.Dir(path)
				if dir == "." && !strings.ContainsAny(path, `/\`) {
					outputs[i] = outBase
				} else {
					outputs[i] = filepath.Join(dir, outBase)
				}
			}
		}
	}
	for i, path := range paths {
		if pathutils.SameExistingFile(path, outputs[i]) {
			return nil, fmt.Errorf("%s: input and output refer to the same file; choose a different output directory", path)
		}
	}
	if err := pathutils.CheckDistinctOutputs(outputs); err != nil {
		return nil, err
	}
	return outputs, nil
}

// Run a fixed worker pool capped at GOMAXPROCS so large batches do not spawn
// excess goroutines.
func runFileWorkers(count int, process func(int)) {
	if count <= 0 {
		return
	}
	workers := min(count, max(1, runtime.GOMAXPROCS(0)))
	var next atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= count {
					return
				}
				process(i)
			}
		}()
	}
	wg.Wait()
}

// Order files largest-first (with missing/unreadable entries prioritized so errors
// surface early) to prevent long large-file tails after small files finish.
func scheduleBatch(paths []string) (order []int, large []bool, largeCount int) {
	type entry struct {
		idx  int
		size int64
	}
	entries := make([]entry, len(paths))
	large = make([]bool, len(paths))
	for i, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			entries[i] = entry{idx: i, size: math.MaxInt64}
			continue
		}
		sz := info.Size()
		entries[i] = entry{idx: i, size: sz}
		if !info.IsDir() && sz >= core.LargeFileThreshold {
			large[i] = true
			largeCount++
		}
	}
	slices.SortStableFunc(entries, func(a, b entry) int {
		return cmp.Compare(b.size, a.size)
	})
	order = make([]int, len(paths))
	for i, e := range entries {
		order[i] = e.idx
	}
	return order, large, largeCount
}

func processBatch(
	ctx context.Context,
	paths, outputs []string,
	overwrite, noEmojiAndColor bool,
	maxMemory int64,
	successEmoji string,
	op func(core.FileProcessor, *os.File, string, io.Writer) error,
) error {
	if len(paths) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	order, large, largeCount := scheduleBatch(paths)
	opts := []core.BatchOption{core.WithContext(ctx)}
	if maxMemory > 0 {
		opts = append(opts, core.WithMaxMemory(maxMemory))
	}
	batch := core.NewBatch(len(paths), largeCount, opts...)
	defer batch.Close()

	progress := ui.NewBatchProgress(paths, noEmojiAndColor)
	if err := progress.Start(); err != nil {
		return err
	}
	defer progress.Stop()

	fileErrors := make([]error, len(paths))
	proc := batch.Processor()

	runFileWorkers(len(paths), func(slot int) {
		i := order[slot]
		pathIn := paths[i]
		pathOut := outputs[i]
		isLarge := large[i]

		if err := ctx.Err(); err != nil {
			batch.SkipFile(isLarge)
			fileErrors[i] = err
			return
		}

		defer func() {
			if r := recover(); r != nil {
				panicErr := fmt.Errorf("internal error: %v", r)
				fileErrors[i] = fmt.Errorf("%s: %w", pathIn, panicErr)
				progress.Fail(i, panicErr)
			}
		}()

		if pathutils.SameExistingFile(pathIn, pathOut) {
			batch.SkipFile(isLarge)
			err := errors.New("input and output refer to the same file; choose a different output directory")
			fileErrors[i] = fmt.Errorf("%s: %w", pathIn, err)
			progress.Fail(i, err)
			return
		}
		if err := pathutils.CheckOutputAvailable(pathOut, overwrite); err != nil {
			batch.SkipFile(isLarge)
			fileErrors[i] = fmt.Errorf("%s: %w", pathIn, err)
			progress.Fail(i, err)
			return
		}
		source, size, err := pathutils.OpenAndGetSize(pathIn)
		if err != nil {
			batch.SkipFile(isLarge)
			fileErrors[i] = fmt.Errorf("%s: %w", pathIn, err)
			progress.Fail(i, err)
			return
		}
		defer source.Close()
		defer batch.FileDone(isLarge)

		progress.SetSize(i, size)
		if err := op(proc, source, pathOut, progress.Writer(i)); err != nil {
			fileErrors[i] = fmt.Errorf("%s: %w", pathIn, err)
			progress.Fail(i, err)
			return
		}
		progress.Done(i, successEmoji)
	})

	progress.Stop()
	joined := errors.Join(fileErrors...)
	if joined != nil && progress.IndividualBarsShown() {
		return reportedBatchError{err: joined}
	}
	return joined
}

func encryptFiles(paths, outputs []string, password string, overwrite, noEmojiAndColor bool) error {
	return encryptFilesWithMemory(paths, outputs, password, overwrite, noEmojiAndColor, 0)
}

func encryptFilesWithMemory(paths, outputs []string, password string, overwrite, noEmojiAndColor bool, maxMemory int64) error {
	return encryptFilesContext(context.Background(), paths, outputs, password, overwrite, noEmojiAndColor, maxMemory)
}

func encryptFilesContext(ctx context.Context, paths, outputs []string, password string, overwrite, noEmojiAndColor bool, maxMemory int64) error {
	return processBatch(ctx, paths, outputs, overwrite, noEmojiAndColor, maxMemory, "🔒", func(p core.FileProcessor, src *os.File, out string, w io.Writer) error {
		return p.EncryptFile(src, out, password, overwrite, w)
	})
}

func decrypt(cCtx *cli.Context) error {
	var err error

	force := cCtx.Bool("force")
	outputDir := cCtx.String("output")
	overwrite := cCtx.Bool("overwrite")
	noEmojiAndColor := cCtx.Bool("no-emoji")
	unsafePasswordSet := cCtx.IsSet("unsafe-password")
	password := cCtx.String("unsafe-password")
	if unsafePasswordSet && password == "" {
		return errors.New("--unsafe-password must not be empty")
	}
	maxMemory, err := parseMaxMemory(cCtx.String("max-memory"))
	if err != nil {
		return err
	}
	paths := slices.Clone(cCtx.Args().Slice())

	if paths, outputDir, err = pathutils.CleanAndCheckPaths(paths, outputDir); err != nil {
		return err
	}
	outputs, err := outputPaths(paths, outputDir, core.Decryption)
	if err != nil {
		return err
	}
	if err := checkAnyOutputAvailable(paths, outputs, overwrite); err != nil {
		return err
	}
	if cCtx.Context != nil {
		if err := cCtx.Context.Err(); err != nil {
			return err
		}
	}
	fmt.Println()
	if !unsafePasswordSet {
		if password, err = ui.AskPassword(core.Decryption, noEmojiAndColor); err != nil {
			return err
		}
	}

	startTime := time.Now()
	err = decryptFilesContext(cCtx.Context, paths, outputs, password, overwrite, force, noEmojiAndColor, maxMemory)
	if err != nil {
		return err
	}
	printDoneMessage(startTime, noEmojiAndColor)

	return nil
}

func decryptFiles(paths, outputs []string, password string, overwrite, force, noEmojiAndColor bool) error {
	return decryptFilesWithMemory(paths, outputs, password, overwrite, force, noEmojiAndColor, 0)
}

func decryptFilesWithMemory(paths, outputs []string, password string, overwrite, force, noEmojiAndColor bool, maxMemory int64) error {
	return decryptFilesContext(context.Background(), paths, outputs, password, overwrite, force, noEmojiAndColor, maxMemory)
}

func decryptFilesContext(ctx context.Context, paths, outputs []string, password string, overwrite, force, noEmojiAndColor bool, maxMemory int64) error {
	return processBatch(ctx, paths, outputs, overwrite, noEmojiAndColor, maxMemory, "🔓", func(p core.FileProcessor, src *os.File, out string, w io.Writer) error {
		return p.DecryptFile(src, out, password, force, overwrite, w)
	})
}

func generate(cCtx *cli.Context) error {
	lengthArg := cCtx.Args().First()
	if lengthArg == "" {
		return cli.ShowSubcommandHelp(cCtx)
	}

	length, err := strconv.Atoi(lengthArg)
	if err != nil {
		return fmt.Errorf("error parsing '%s', must be a number", lengthArg)
	}

	passphrase, err := core.GeneratePassphrase(length)
	if err != nil {
		return fmt.Errorf("failed to generate passphrase: %w", err)
	}

	fmt.Println(passphrase)
	return nil
}

func onUsageError(cCtx *cli.Context, err error, isSubcommand bool) error {
	fmt.Printf("Incorrect Usage: %v\n", err)
	os.Exit(1)
	return nil
}
