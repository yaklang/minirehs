//go:build darwin && cgo

package minirehs

import (
	"github.com/yaklang/minirehs/internal/phase2measure"
	"testing"
)

func phase2ProcessMemory(t *testing.T) (uint64, uint64) {
	p, r, ok := phase2measure.Memory()
	if !ok {
		t.Fatal("proc_pid_rusage failed")
	}
	return p, r
}
