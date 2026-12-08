package core

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Compare complete file operations, including the unchanged KDF and commit.
func BenchmarkFileProcessor(b *testing.B) {
	for _, size := range []int{16 << 20, 32 << 20, 256 << 20} {
		b.Run(fmt.Sprintf("%dMiB", size>>20), func(b *testing.B) {
			dir := b.TempDir()
			input := filepath.Join(dir, "input")
			source, err := os.Create(input)
			mustPipe(b, err)
			block := patternData(1 << 20)
			for remaining := size; remaining > 0; remaining -= len(block) {
				mustPipe(b, writeComplete(source, block))
			}
			mustPipe(b, source.Sync())
			_, err = source.Seek(0, io.SeekStart)
			mustPipe(b, err)
			encrypted := input + ".eddy"
			mustPipe(b, NewFileProcessor(runtime.GOMAXPROCS(0)).EncryptFile(source, encrypted, password, false, io.Discard))
			mustPipe(b, source.Close())
			for _, decrypt := range []bool{false, true} {
				direction := "encrypt"
				path := input
				if decrypt {
					direction = "decrypt"
					path = encrypted
				}
				b.Run(direction, func(b *testing.B) {
					for _, serial := range []bool{false, true} {
						name := "automatic"
						processor := FileProcessor{}
						if serial {
							name = "serial"
							processor = NewFileProcessor(runtime.GOMAXPROCS(0))
						}
						b.Run(name, func(b *testing.B) {
							source, err := os.Open(path)
							mustPipe(b, err)
							defer source.Close()
							output := filepath.Join(dir, "output")
							b.SetBytes(int64(size))
							b.ReportAllocs()
							b.ResetTimer()
							for range b.N {
								_, err = source.Seek(0, io.SeekStart)
								mustPipe(b, err)
								if decrypt {
									err = processor.DecryptFile(source, output, password, false, true, io.Discard)
								} else {
									err = processor.EncryptFile(source, output, password, true, io.Discard)
								}
								mustPipe(b, err)
								// Drain writes outside the measurement before starting another sample.
								b.StopTimer()
								out, err := os.OpenFile(output, os.O_RDWR, 0)
								mustPipe(b, err)
								mustPipe(b, out.Sync())
								mustPipe(b, out.Close())
								b.StartTimer()
							}
						})
					}
				})
			}
		})
	}
}
