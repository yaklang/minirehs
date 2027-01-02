package ragel

import (
	"strings"
	"testing"
)

func TestPairShapeProjection(t *testing.T) {
	form, err := CompileFormPlan(FormSpec{})
	if err != nil {
		t.Fatal(err)
	}
	opts := AssignmentSpec{Keys: []Word{{ID: 1, Text: "omit", Match: WordExact, FoldASCII: true, Class: 1}}}
	opts.Tags[' '] = 1
	assignment, err := CompileAssignments(opts)
	if err != nil {
		t.Fatal(err)
	}
	var fold [256]byte
	for i := range fold {
		fold[i] = asciiLowerLUT[i]
	}
	form = form.WithAssignments(assignment.WithKeyMap(fold))
	prefix, err := CompileASCIIClassifier([]string{"(?i:https?://)"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompilePairShape(PairShapeSpec{
		Fields: form, KeyLimit: 48, DistinctLimit: 3, RejectTags: 1, RejectClasses: 1, Quote: '"',
		Prefix: prefix, Reference: testReferences(t), Schemes: 1, Separators: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	if b.ObservePairShape(plan, 1<<2) != nil || b.ObservePairShape(plan, 1<<3) != nil {
		t.Fatal("binding")
	}
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	type want = PairShapeFacts
	yes := want{true, true, true, true}
	simple := want{true, true, false, true}
	extra := want{true, false, false, true}
	for _, p := range []*Program{prog, prog.PureGoView()} {
		scanner, err := p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer scanner.Close()
		var got, norm PairShapeFacts
		var ok, normOK bool
		callback := func(o RegionOutput) {
			got, ok = plan.Capture(o.Facts(), TrackRaw)
			norm, normOK = plan.Capture(o.Facts(), TrackDecoded)
		}
		for k, item := range []struct {
			data     string
			expected want
		}{
			{"a=1", yes}, {"Ab=1&aB=2", simple}, {"a=b=c", extra}, {"omIt=x", simple},
			{"=x", want{}}, {"a=b&unpaired", want{}}, {"a=b&", yes}, {"&a=b", want{}},
			{"a=b&&x=y", want{}}, {"a=&b=&c=", yes}, {"a=&b=&c=&d=", simple},
			{"a b=1", simple}, {"a=HTTPS://example.org/?b=c", want{true, false, true, true}},
			{"a=https:/example.org/?b=c", extra}, {"a=http://example.org/x?y=z&b=v", want{true, false, true, true}},
			{"\"x=y&\"", want{QuotedPlain: true}}, {"\"=y&x=z\"", want{Plain: true, Simple: true, Distinct: true}},
			{"\"a=\"a\"\"", want{Plain: true, Simple: true, Distinct: true}},
			{strings.Repeat("v", 48) + "=1", yes}, {strings.Repeat("v", 49) + "=1", simple},
			{"k%3Dalpha%26K%3Dbeta", want{}},
		} {
			for _, role := range []FieldRole{2, 1, 3} {
				if err := scanner.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, callback); err != nil {
					t.Fatal(err)
				}
				scanner.SetNextFieldRole(role)
				if _, err := scanner.Push(0, []byte(item.data)); err != nil {
					t.Fatal(err)
				}
				if _, err := scanner.Finish(); err != nil {
					t.Fatal(err)
				}
				if role == 1 {
					if ok || normOK {
						t.Fatal("role leaked")
					}
					continue
				}
				if !ok || got != item.expected {
					t.Fatalf("case %d role %d available=%v got=%+v want=%+v", k, role, ok, got, item.expected)
				}
				if item.data[1] == '%' && (!normOK || norm != simple) {
					t.Fatalf("decoded summary: ok=%v facts=%+v", normOK, norm)
				}
			}
		}
	}
}
