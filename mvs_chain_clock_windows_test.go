//go:build cgo && windows

package minirehs

import "testing"

func roseCPU(b *testing.B) int64 { return int64(executionProcessCPU(b)) }

func roseClock(b *testing.B) func() int64 {
	var freq, epoch, now int64
	executionCounter(executionQPF, &freq)
	executionCounter(executionQPC, &epoch)
	return func() int64 {
		executionCounter(executionQPC, &now)
		return (now - epoch) * 1e9 / freq
	}
}
