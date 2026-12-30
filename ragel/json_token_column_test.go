package ragel

import (
	"strings"
	"testing"
)

func TestJSONTokenColumnOneConsumer(t *testing.T) {
	_, prog, opt, green := newActionProbe(t, 1024)
	action, err := CompileFlowActions(prog, FlowActionSpec{Options: opt, MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileSchema(Schema{Surface: &SurfaceSpec{CheckUTF8: true}})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileTokenColumn(TokenColumnSpec{Grammar: g, Actions: action, Role: 7, Alternate: 9, Kind: 3, Part: FlowContent})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = CompileTokenColumn(TokenColumnSpec{Grammar: g, Actions: nil, Role: 7}); err == nil {
		t.Fatal("accepted missing action contract")
	}
	rawSpell, _ := CompileSpelling("", nil)
	long := strings.Repeat("b", 91)
	raw := "{\"green\":\"blue\",\"" + long + "green\":\"green\",\"n\":[27,\"a\\u0062\",\"g\\\"r\",\"\",false],\"last\":\"" + long + "\"}"
	expected := []string{"blue", "green", "27", "a\\u0062", "g\\\"r", "", "false", long}
	var dst TokenColumn
	var r JSONContainerReader
	for _, loose := range []bool{true, false} {
		spec := JSONContainerSpec{Loose: loose, TokenSpelling: rawSpell, Paths: true}
		p, err := CompileJSONContainer(spec)
		if err != nil {
			t.Fatal(err)
		}
		const origin = 123
		for _, width := range []int{1, 2, 5, 64, 83, len(raw)} {
			if err := r.Reset(p, origin); err != nil {
				t.Fatal(err)
			}
			if err := r.SubscribeValues(plan, &dst, nil); err != nil {
				t.Fatal(err)
			}
			if r.SubscribeValues(plan, &dst, nil) == nil {
				t.Fatal("duplicate ownership")
			}
			off, rows, bytes := 0, 0, 0
			for {
				end := min(off+width, len(raw))
				buf := []byte(raw[off:end])
				var e JSONEvent
				n, ok, err := r.Next(buf, end == len(raw), &e)
				if err != nil || n < 0 || n > len(buf) || !ok && n != len(buf) {
					t.Fatalf("progress %d/%d %v", n, len(buf), err)
				}
				clear(buf)
				off += n
				o, ready := dst.Output()
				if !ok && off == len(raw) {
					if ready {
						t.Fatal("stale EOF")
					}
					break
				}
				if !ok || e.Kind != JSONStringValue && e.Kind != JSONScalarValue {
					if ready {
						t.Fatal("exposed a pending row, a key or punctuation")
					}
					continue
				}
				if !ready || rows >= len(expected) {
					t.Fatalf("width %d unexpected delivery %d", width, rows)
				}
				w := expected[rows]
				left, right, role := e.Start, e.End, Role(9)
				if e.Kind == JSONStringValue {
					left++
					right--
					role = 7
				}
				f := o.Facts()
				if o.Identity().Ordinal != rows || f.Role != role || f.RawStart != left || f.RawEnd != right || f.Raw.Bytes != len(w) || raw[left-origin:right-origin] != w {
					t.Fatalf("width %d row %d span [%d,%d) want [%d,%d)", width, rows, f.RawStart, f.RawEnd, left, right)
				}
				if len(w) > 0 {
					witness := actionWitness{green: green}
					witness.CommitField(o)
					if witness.at != 1 || witness.raw != (w == "green") {
						t.Fatalf("wrong action %d", rows)
					}
				}
				rows++
				bytes += len(w)
			}
			if rows != len(expected) || dst.Stats().Fields != rows || dst.Stats().FieldBytes != bytes {
				t.Fatal("lost or double-counted columns", rows, bytes, dst.Stats().Fields, dst.Stats().FieldBytes)
			}
		}
	}
	limited, err := CompileJSONContainer(JSONContainerSpec{TokenSpelling: rawSpell, Limits: GrammarLimits{Events: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Reset(limited, 0) != nil || r.SubscribeValues(plan, &dst, nil) != nil {
		t.Fatal("reset")
	}
	data := []byte("[1,2,3]")
	var e JSONEvent
	for {
		n, ok, err := r.Next(data, true, &e)
		if err != nil {
			t.Fatal(err)
		}
		data = data[n:]
		if !ok {
			break
		}
	}
	if dst.Stats().Fields != 1 || r.Summary().Dropped == 0 {
		t.Fatal("event budget")
	}
	if _, ok := dst.Output(); ok {
		t.Fatal("published a dropped value")
	}
}
