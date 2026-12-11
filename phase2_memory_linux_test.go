//go:build linux && cgo

package minirehs

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func phase2ProcessMemory(t *testing.T) (uint64, uint64) {
	b, err := os.ReadFile("/proc/self/smaps_rollup")
	if err != nil {
		t.Fatal(err)
	}
	var rss, private uint64
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) != 3 {
			continue
		}
		switch f[0] {
		case "Rss:", "Private_Clean:", "Private_Dirty:", "Private_Hugetlb:":
		default:
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if f[0] == "Rss:" {
			rss = n * 1024
		} else {
			private += n * 1024
		}
	}
	if rss == 0 || private == 0 {
		t.Fatal("missing smaps counters")
	}
	return private, rss
}
