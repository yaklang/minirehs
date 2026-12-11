//go:build cgo && (darwin || linux)

package minirehs

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func roseCPU(b *testing.B) int64 {
	var r unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &r); err != nil {
		b.Fatal(err)
	}
	return r.Utime.Nano() + r.Stime.Nano()
}

func roseClock(b *testing.B) func() int64 {
	epoch := time.Now()
	return func() int64 { return time.Since(epoch).Nanoseconds() }
}
