//go:build cgo && darwin

// Package phase2measure reads current process memory for the benchmark harness.
package phase2measure

/*
#include <libproc.h>
#include <sys/resource.h>
#include <unistd.h>
static int current_memory(uint64_t *out) {
    struct rusage_info_v0 info;
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V0, (rusage_info_t *)&info) < 0) return -1;
    out[0] = info.ri_phys_footprint;
    out[1] = info.ri_resident_size;
    return 0;
}
*/
import "C"

func Memory() (footprint, resident uint64, ok bool) {
	var out [2]C.uint64_t
	rc := C.current_memory(&out[0])
	return uint64(out[0]), uint64(out[1]), rc == 0
}
