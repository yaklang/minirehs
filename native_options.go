package minirehs

import (
	"encoding/binary"
	"math"
)

// Read only during database construction. The A/B harness compiles each
// configuration before running concurrent scans on the immutable database.
var (
	teddyAVX2Enabled           = true
	nativeSparseFollowEnabled  = true
	nativeLeanTablesEnabled    = true
	nativeTriggerFusionEnabled = true
)

func (d *mvsDB) prepareNativeRoutes() {
	if d.kernel == nil || d.reportLoc {
		return
	}
	d.buildTriggerPlan()
	if !nativeLeanTablesEnabled || d.legacyFold || d.legacyInvalidUTF {
		return
	}
	// Offsets address either freshly compiled units or the fully validated,
	// database-owned image. MarshalImage already exports the original blob.
	word := func(at int) int { return int(binary.LittleEndian.Uint32(d.blob[at:])) }
	offsets := 20 + 4*d.n
	lengths := offsets + 4*word(16)
	for idx, n := range d.nfas {
		if n == nil || n.packed != nil || n.hasAssert || !d.nativeOnlyRule(idx) {
			continue
		}
		slot := word(20 + idx*4)
		start, size := word(offsets+4*slot), word(lengths+4*slot)
		*n = mvsNFA{npos: n.npos, nword: n.nword, nsym: n.nsym, single: n.single,
			anchoredStart: n.anchoredStart, requireEnd: n.requireEnd, packed: d.blob[start : start+size : start+size]}
	}
}

func (n *mvsNFA) materialize() *mvsNFA {
	u, err := decodeImageUnit(n.packed, math.MaxInt32)
	if err != nil {
		panic("minirehs: invalid owned NFA unit")
	}
	return nfaFromImageUnit(u)
}

// Always-on singleton qualification and the Go anchor/window executors
// inspect their row views. Other triggered lean rules execute entirely in C.
func (d *mvsDB) nativeOnlyRule(idx int) bool {
	return d.hasLiterals[idx] && d.batchable[idx] && !d.windowable[idx] && !d.anchorable[idx] && !d.biAnchorable[idx]
}
