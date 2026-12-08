//go:build !darwin && !linux

package core

import "os"

func adviseSequentialRead(_ *os.File, _ int64) {}

func preallocateFile(_ *os.File, _ int64) {}

func evictReadCache(_ *os.File, _, _ int64) {}
