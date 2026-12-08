package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	if err := app.Run(os.Args); err != nil {
		log.Fatal(err)
	}
}

func printDoneMessage(startTime time.Time, noEmojiAndColor bool) {
	fmt.Println()
	deltaTime := time.Since(startTime).Round(time.Millisecond)
	fmt.Printf("%sDone in %v\n", ui.Emoji("✨ ", noEmojiAndColor), deltaTime)
}

func encrypt(cCtx *cli.Context) error {
	var err error

	outputDir := cCtx.String("output")
	overwrite := cCtx.Bool("overwrite")
	passGenLen := cCtx.Int("passgenlen")
	noEmojiAndColor := cCtx.Bool("no-emoji")
	password := cCtx.String("unsafe-password")
	paths := append(cCtx.Args().Tail(), cCtx.Args().First())

	if paths, outputDir, err = pathutils.CleanAndCheckPaths(paths, outputDir); err != nil {
		return err
	}
	outputs, err := outputPaths(paths, outputDir, core.Encryption)
	if err != nil {
		return err
	}
	fmt.Println()
	if password == "" && passGenLen == 0 {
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

	err = encryptFiles(paths, outputs, password, overwrite, noEmojiAndColor)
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
		} else {
			outputs[i] = strings.TrimSuffix(path, ".eddy")
		}
		if outputDir != "" {
			outputs[i] = filepath.Join(outputDir, filepath.Base(outputs[i]))
		}
	}
	if err := pathutils.CheckDistinctOutputs(outputs); err != nil {
		return nil, err
	}
	return outputs, nil
}

// Acquire a slot before launching each worker so waiting files do not hold
// goroutines, open files, or processing buffers. The limit is fixed per batch.
func runFileWorkers(count int, process func(int)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, min(count, runtime.GOMAXPROCS(0)))
	wg.Add(count)
	for i := range count {
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			process(i)
		}()
	}
	wg.Wait()
}

func encryptFiles(paths, outputs []string, password string, overwrite, noEmojiAndColor bool) error {
	fileErrors := make([]error, len(paths))
	var remaining atomic.Int64
	remaining.Store(int64(len(paths)))

	barPool, pbars := ui.NewBarPool(paths, noEmojiAndColor)
	if err := barPool.Start(); err != nil {
		return err
	}

	runFileWorkers(len(paths), func(i int) {
		defer remaining.Add(-1)
		bar := pbars[i]
		pathIn := paths[i]
		defer bar.Finish()
		pathOut := outputs[i]
		if err := pathutils.CheckOutputAvailable(pathOut, overwrite); err != nil {
			fileErrors[i] = fmt.Errorf("%s: %w", pathIn, err)
			ui.BarFail(bar, err, noEmojiAndColor)
			return
		}
		source, size, err := pathutils.OpenAndGetSize(pathIn)
		if err != nil {
			fileErrors[i] = fmt.Errorf("%s: %w", pathIn, err)
			ui.BarFail(bar, err, noEmojiAndColor)
			return
		}
		defer source.Close()

		bar.SetTotal(size)
		bar.Set("filesize", format.FormatSize(size))
		barWriter := bar.NewProxyWriter(io.Discard)

		processor := core.NewFileProcessor(min(int(remaining.Load()), runtime.GOMAXPROCS(0)))
		if err := processor.EncryptFile(source, pathOut, password, overwrite, barWriter); err != nil {
			fileErrors[i] = fmt.Errorf("%s: %w", pathIn, err)
			ui.BarFail(bar, err, noEmojiAndColor)
			return
		}

		bar.SetCurrent(bar.Total())
		bar.Set("status", ui.Emoji("🔒", noEmojiAndColor))
	})
	barPool.Stop()
	return errors.Join(fileErrors...)
}

//

func decrypt(cCtx *cli.Context) error {
	var err error

	force := cCtx.Bool("force")
	outputDir := cCtx.String("output")
	overwrite := cCtx.Bool("overwrite")
	noEmojiAndColor := cCtx.Bool("no-emoji")
	password := cCtx.String("unsafe-password")
	paths := append(cCtx.Args().Tail(), cCtx.Args().First())

	if paths, outputDir, err = pathutils.CleanAndCheckPaths(paths, outputDir); err != nil {
		return err
	}
	outputs, err := outputPaths(paths, outputDir, core.Decryption)
	if err != nil {
		return err
	}
	fmt.Println()
	if password == "" {
		if password, err = ui.AskPassword(core.Decryption, noEmojiAndColor); err != nil {
			return err
		}
	}

	startTime := time.Now()
	err = decryptFiles(paths, outputs, password, overwrite, force, noEmojiAndColor)
	if err != nil {
		return err
	}
	printDoneMessage(startTime, noEmojiAndColor)

	return nil
}

func decryptFiles(paths, outputs []string, password string, overwrite, force, noEmojiAndColor bool) error {
	fileErrors := make([]error, len(paths))
	var remaining atomic.Int64
	remaining.Store(int64(len(paths)))

	barPool, pbars := ui.NewBarPool(paths, noEmojiAndColor)
	if err := barPool.Start(); err != nil {
		return err
	}

	runFileWorkers(len(paths), func(i int) {
		defer remaining.Add(-1)
		bar := pbars[i]
		pathIn := paths[i]
		defer bar.Finish()
		pathOut := outputs[i]
		if err := pathutils.CheckOutputAvailable(pathOut, overwrite); err != nil {
			fileErrors[i] = fmt.Errorf("%s: %w", pathIn, err)
			ui.BarFail(bar, err, noEmojiAndColor)
			return
		}
		source, size, err := pathutils.OpenAndGetSize(pathIn)
		if err != nil {
			fileErrors[i] = fmt.Errorf("%s: %w", pathIn, err)
			ui.BarFail(bar, err, noEmojiAndColor)
			return
		}
		defer source.Close()

		bar.SetTotal(size)
		bar.Set("filesize", format.FormatSize(size))
		barWriter := bar.NewProxyWriter(io.Discard)

		processor := core.NewFileProcessor(min(int(remaining.Load()), runtime.GOMAXPROCS(0)))
		err = processor.DecryptFile(source, pathOut, password, force, overwrite, barWriter)
		if err != nil {
			fileErrors[i] = fmt.Errorf("%s: %w", pathIn, err)
			ui.BarFail(bar, err, noEmojiAndColor)
			return
		}

		bar.SetCurrent(bar.Total())
		bar.Set("status", ui.Emoji("🔓", noEmojiAndColor))
	})
	barPool.Stop()
	return errors.Join(fileErrors...)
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
