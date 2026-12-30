//go:build cgo

package ragel

import (
	"reflect"
	"runtime"
	"testing"
)

// Rebinding an immutable plan must publish its own native layout before
// the first cursor is attached. No pointer-keyed cache is required.
func TestFormNativePlanOwnership(t *testing.T) {
	plans := buildTestFormPlans(t)
	raw := []byte(" a=1&b=2&Row[3]=hello+world&plain&x=ok ")
	var c FormCursor
	var b FormBatchBuf
	c.UseBatchBuf(&b)
	for i, p := range plans {
		if p.native == nil || p.native.cp == nil {
			t.Fatalf("plan %d has no compiled layout", i)
		}
		for j := 0; j < i; j++ {
			if p.native == plans[j].native {
				t.Fatalf("layout %d still points to plan %d", i, j)
			}
		}
		p.ReadInto(raw, &c)
		if c.native.plan != p.native {
			t.Fatalf("plan %d rebuilt in cursor", i)
		}
		runtime.GC()
		var pair FormPair
		var index FormIndex
		want := runFormGoRef(p, raw, true)
		count := 0
		for c.Next(&pair, &index) {
			if count >= len(want) {
				t.Fatal("unexpected pair")
			}
			e := want[count]
			if !reflect.DeepEqual(pair, e.pair) || !reflect.DeepEqual(c.Details(), e.details) || !reflect.DeepEqual(c.Assignment(), e.assign) || !reflect.DeepEqual(c.AssignmentEdges(), e.edges) ||
				e.idxBytes != index.Bytes || e.idxDepth != index.Depth || e.idxJoins != index.Joins || e.idxInvalid != index.Invalid || !reflect.DeepEqual(e.idxParts, append([]FormPart(nil), index.Parts[:index.Depth]...)) {
				t.Fatalf("plan %d pair %d changed after GC", i, count)
			}
			count++
		}
		if count != len(want) {
			t.Fatal("lost a pair")
		}
	}
}
