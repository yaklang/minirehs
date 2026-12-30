package ragel

import (
	"bytes"
	"math/rand"
	"slices"
	"testing"
)

func surfaceFixture(t testing.TB, syntax bool, minimum, keep, width int) (*GrammarPlan, *FlowActionPlan) {
	t.Helper()
	spec := SurfaceSpec{CheckUTF8: true, Syntax: syntax, Quotes: "'\"\x60", Escape: '\\', Pairs: "()[]{}", LineOpen: "//", ExceptBeforeLine: ':', LineEnd: '\n', BlockOpen: "/*", BlockClose: "*/", Infix: '\'', Prefixes: "rRbBfFuU"}
	for i := range spec.Flags {
		spec.Flags[i] = uint16(i * 39)
		spec.Totals[i] = byte(i * 17)
		spec.Counted[i] = i&1 != 0
		spec.Trim[i] = i <= 32
	}
	g, err := CompileSchema(Schema{Surface: &spec})
	if err != nil {
		t.Fatal(err)
	}
	parts, err := CompilePartitions(PartitionSpec{Short: 16, Target: 64, WideTarget: 128, WideAfter: 320, MaxParts: 512, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	runs, err := CompileRuns(RunSpec{Trigger: keep*2 + 1, Keep: keep, Exclude: "\n\r", MaxGaps: 4096, MaxView: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	act := FlowActionSpec{MaxBytes: width * 4, Partitions: parts, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}, Selection: &ActionSelectionSpec{Minimum: minimum, Runs: runs, MaxPending: 1 << 20, Sample: &ActionSampleSpec{MaxSource: 1 << 20, Windows: 4, Width: width, Radius: min(256, width/16), Separators: "\n;| ", Join: "\n", Toggle: 96, Run: 3, UTF8: true, Suspend: "\n+", Resume: "-\n"}}}
	sel, err := compileActionSelection(act)
	if err != nil {
		t.Fatal(err)
	}
	return g, &FlowActionPlan{parts: parts, intervals: &partitionActionsPlan{}, max: sel.sample.limit + sel.sample.extra, selection: sel}
}

type surfaceHarness struct {
	stream GrammarStream
	field  flowField
	col    effectiveColumn
	row    machineRow
}

func (h *surfaceHarness) reset(t testing.TB, g *GrammarPlan, a *FlowActionPlan) {
	h.stream.Reset(g, nil)
	if err := h.stream.Begin(1, 19); err != nil {
		t.Fatal(err)
	}
	h.field.open(&h.stream, &flowRoute{actions: a, role: 1, emptyFold: true}, FlowIdentity{})
	h.col.open(&h.field, 19)
	h.field.effective = &h.col
	h.stream.listeners = &h.field
	h.row.universal = true
}

func (h *surfaceHarness) feed(src []byte) {
	s := &h.stream
	for len(src) > 0 {
		if len(src) >= 8 && s.field.Raw.Bytes != 0 {
			n, _ := s.surfaceOnlySpan(&h.row, 0, src, src[0], s.field.RawEnd)
			if n > 0 {
				src = src[n:]
				continue
			}
		}
		s.acceptByte(src[0])
		s.stats.RawBytes++
		src = src[1:]
	}
}

func (h *surfaceHarness) finish() ActionSpelling {
	f := &h.field
	if f.selActive {
		f.selection.finish(f, h.stream.field.Raw.Surface)
	}
	return (FlowOutput{field: f}).ActionSpelling()
}

func surfaceSynthetic(n int, mixed bool) []byte {
	r := rand.New(rand.NewSource(7194))
	alpha := []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-   \t ")
	if mixed {
		alpha = append(alpha, []byte("{}\x60\n;|/':%#=<>()[]     .:  \\\"  \xf0\x9f\x80\x81")...)
	}
	src := make([]byte, n)
	for i := range src {
		src[i] = alpha[r.Intn(len(alpha))]
	}
	if mixed && n > 2000 {
		copy(src[1950:], bytes.Repeat([]byte{96}, 3))
	}
	return src
}

func BenchmarkSurfaceSelection(b *testing.B) {
	g, a := surfaceFixture(b, true, 2048, 128, 16384)
	for _, tc := range []struct {
		name    string
		n, step int
		mixed   bool
	}{
		{"small", 320, 320, true}, {"text", 20000, 20000, false}, {"mixed", 20000, 20000, true}, {"chunks", 20000, 512, true}, {"sampled", 144000, 144000, true}, {"shortChunks", 2048, 33, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			src := surfaceSynthetic(tc.n, tc.mixed)
			h := new(surfaceHarness)
			run := func() {
				h.reset(b, g, a)
				for start := 0; start < len(src); start += tc.step {
					h.feed(src[start:min(len(src), start+tc.step)])
				}
				if h.finish().SourceWidth != len(src) || h.field.actions.status != 0 {
					b.Fatal("incomplete")
				}
			}
			run()
			b.SetBytes(int64(len(src)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				run()
			}
		})
	}
}

// The one-symbol reference is the ordinary continuation path. Check both the
// public output and the frontier from which a later block must resume.
func TestSurfaceSelectionFrontier(t *testing.T) {
	for _, syntax := range []bool{false, true} {
		g, a := surfaceFixture(t, syntax, 64, 11, 128)
		a.selection.sample.MaxSource = 4096
		rng := rand.New(rand.NewSource(119))
		ref, got := new(surfaceHarness), new(surfaceHarness)
		for trial := 0; trial < 120; trial++ {
			n := rng.Intn(4600) + 40
			if trial < 14 {
				n = []int{1, 7, 8, 47, 48, 49, 63, 64, 65, 119, 120, 121, 512, 513}[trial]
			}
			src := surfaceSynthetic(n, true)
			switch trial % 10 {
			case 1:
				for i := range src {
					src[i] = byte(rng.Intn(256))
				}
			case 2:
				for i := range src {
					src[i] = byte(i)
				}
			case 3:
				copy(src, bytes.Repeat([]byte{96, 96, 96, 'x'}, n/4))
			case 4:
				copy(src, bytes.Repeat([]byte{'\n'}, min(n, 1488)))
			case 5:
				for j := 7; j < n; j += 241 {
					copy(src[j:], bytes.Repeat([]byte{'x'}, 24))
				}
			case 6:
				for j := 108; j < n; j += 161 {
					copy(src[j:], bytes.Repeat([]byte{'a'}, 12))
				}
			case 7:
				copy(src, bytes.Repeat([]byte{' '}, n/3))
				copy(src[n/2:], bytes.Repeat([]byte{'\t'}, n-n/2))
			case 8:
				for i := 0; i < n; i += 176 {
					copy(src[i:], []byte("/* aa */  \"\\\" \"  \\ ' // \n\x60 \xf0\x9f\x80\x81 [] ({)"))
				}
			}
			ref.reset(t, g, a)
			ref.field.activateSelection()
			got.reset(t, g, a)
			step := n
			for lo := 0; lo < n; {
				if trial%3 == 1 {
					step = rng.Intn(170) + 1
				}
				if trial%3 == 2 {
					step = 65
				}
				hi := min(lo+step, n)
				for _, b := range src[lo:hi] {
					ref.stream.acceptByte(b)
					ref.stream.stats.RawBytes++
				}
				got.feed(src[lo:hi])
				if got.stream.field.FieldFacts != ref.stream.field.FieldFacts || got.stream.raw.surfaceCursor != ref.stream.raw.surfaceCursor || got.stream.raw.lastKind != ref.stream.raw.lastKind || got.stream.stats != ref.stream.stats || got.col.nextPhysical != ref.col.nextPhysical {
					t.Fatalf("surface state trial=%d end=%d syntax=%t facts=%t cursor=%t", trial, hi, syntax, got.stream.field.FieldFacts == ref.stream.field.FieldFacts, got.stream.raw.surfaceCursor == ref.stream.raw.surfaceCursor)
				}
				gs, rs := got.field.selection, ref.field.selection
				if !got.field.selActive || gs.runs.at != rs.runs.at || gs.holding != rs.holding || gs.reduced != rs.reduced || got.field.actions.status != ref.field.actions.status || got.field.actions.dropped != ref.field.actions.dropped || !bytes.Equal(got.field.actions.raw, ref.field.actions.raw) {
					t.Fatalf("action state trial=%d end=%d", trial, hi)
				}
				if got.field.actions.status == 0 && (gs.runs.counts != rs.runs.counts || gs.runs.last != rs.runs.last || gs.runs.start != rs.runs.start || gs.runs.deleted != rs.runs.deleted || !slices.Equal(gs.runs.gaps, rs.runs.gaps) || !bytes.Equal(gs.pending, rs.pending)) {
					t.Fatalf("run state trial=%d end=%d", trial, hi)
				}
				if gs.sampler.n != rs.sampler.n || gs.sampler.run != rs.sampler.run || !slices.Equal(gs.sampler.markers, rs.sampler.markers) || !slices.Equal(gs.sampler.edges, rs.sampler.edges) || !bytes.Equal(gs.sampler.suffix, rs.sampler.suffix) {
					t.Fatalf("sample state trial=%d end=%d", trial, hi)
				}
				lo = hi
			}
			ref.stream.commitView()
			got.stream.commitView()
			ar, ag := ref.finish(), got.finish()
			if ar != ag || got.stream.field.FieldFacts != ref.stream.field.FieldFacts || !bytes.Equal(got.field.actions.raw, ref.field.actions.raw) || got.field.actions.status != ref.field.actions.status || got.field.actions.dropped != ref.field.actions.dropped {
				t.Fatalf("commit trial=%d", trial)
			}
			gr, rr := FlowOutput{field: &got.field}, FlowOutput{field: &ref.field}
			for i := -1; i <= ar.Width+1; i++ {
				gv, gok := gr.ActionSourceOffset(i)
				rv, rok := rr.ActionSourceOffset(i)
				if gv != rv || gok != rok {
					t.Fatalf("offset trial=%d i=%d", trial, i)
				}
			}
		}
	}
}

func TestSurfaceSelectionEdgeAndMarkerBudget(t *testing.T) {
	g, a := surfaceFixture(t, true, 64, 11, 128)
	got, ref := new(surfaceHarness), new(surfaceHarness)
	for _, period := range []int{0, 1, 3, 8, 11, 32} {
		a.selection.sample.Run = period
		for _, off := range []int{1, 7, 8, 10, 15, 22, 63, 99, 122, 191, 256} {
			for _, edge := range []int{0, 1, 7, 23, 24, 47, 48, 63, 64, 65, 97, 255, 438} {
				got.reset(t, g, a)
				ref.reset(t, g, a)
				src := bytes.Repeat([]byte{96, 'a'}, 360)
				src[off+edge] = 0
				active := src[:off+edge]
				for _, b := range active {
					ref.stream.acceptByte(b)
					ref.stream.stats.RawBytes++
				}
				got.row.universal = true
				got.row.table[0] = 0
				got.feed(src[:off])
				got.row.universal = false
				got.row.table[0] = 1
				at := off
				for at < off+edge {
					n, b := got.stream.surfaceOnlySpan(&got.row, 0, src[at:], src[at], got.stream.field.RawEnd)
					if n <= 0 || at+n > off+edge || b != src[at+n] {
						t.Fatalf("frontier off=%d edge=%d consumed=%d", off, edge, n)
					}
					at += n
				}
				if got.stream.field.FieldFacts != ref.stream.field.FieldFacts || got.stream.raw.surfaceCursor != ref.stream.raw.surfaceCursor || got.col.nextPhysical != ref.col.nextPhysical {
					t.Fatalf("edge state off=%d edge=%d", off, edge)
				}
				if got.finish() != ref.finish() || !bytes.Equal(got.field.actions.raw, ref.field.actions.raw) || !slices.Equal(got.field.selection.sampler.markers, ref.field.selection.sampler.markers) {
					t.Fatalf("edge action off=%d edge=%d period=%d", off, edge, period)
				}
			}
		}
	}
}

// No actions, an unsampled action, a source fork and a reduced spelling
// all share the same physical grammar. Exercise the actual machine entry and
// reuse one cursor across subscriptions, chunk widths and overflow.
type surfaceDelivery struct {
	facts    FieldFacts
	spelling ActionSpelling
	selected []byte
	status   GrammarStatus
	source   [256]uint32
	calls    int
}

func (r *surfaceDelivery) CommitField(out FlowOutput) {
	r.calls++
	r.facts = out.Facts()
	r.spelling = out.ActionSpelling()
	if a, ok := out.Actions(); ok {
		r.status = a.Status()
		// Test the backend's internal storage without exposing it on FlowOutput.
		if r.status == 0 && a.state.dropped == 0 {
			r.selected = bytes.Clone(a.state.raw)
		}
	}
	if a, ok := out.SourceActions(); ok {
		a.ContentHistogram(TrackRaw, &r.source)
	}
}
func TestSurfaceMachineSubscriptions(t *testing.T) {
	g, template := surfaceFixture(t, true, 64, 12, 128)
	_, prog, opts, _ := newActionProbe(t, 512)
	spec := FlowActionSpec{Options: opts, MaxBytes: 512, Lookahead: 8, Partitions: template.parts, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}}
	plain, err := CompileFlowActions(prog, spec)
	if err != nil {
		t.Fatal(err)
	}
	policy := template.selection.ActionSelectionSpec
	sample := template.selection.sample.ActionSampleSpec
	sample.MaxSource = 2048
	policy.Sample = &sample
	spec.Selection = &policy
	selected, err := CompileFlowActions(prog, spec)
	if err != nil {
		t.Fatal(err)
	}
	source, err := selected.WithContent()
	if err != nil {
		t.Fatal(err)
	}
	machine := MustCompileMachine(MachineSpec{Start: "value", Programs: []FieldProgram{{Role: 1, Plan: g}}, States: States{"value": {Otherwise("", Take(1)), AtEnd(Emit(1))}}})
	var cur FlowCursor
	for mode, a := range []*FlowActionPlan{selected, source, plain, nil} {
		plan, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Plan: machine, Bindings: []FlowPort{{Role: 1, Part: FlowContent}}}}, Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Actions: a, Effective: a != nil}}})
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range []int{1, 23, 24, 25, 63, 64, 65, 119, 120, 121, 511, 512, 513, 1051, 2048, 2049, 4097, 283} {
			src := surfaceSynthetic(n, true)
			if n == 1051 || n == 283 {
				copy(src[77:], bytes.Repeat([]byte{'z'}, 36))
			}
			var want surfaceDelivery
			var work FlowStats
			for _, step := range []int{1, 23, 53, 127, n} {
				var result surfaceDelivery
				if err := cur.Reset(plan, 0, 19, &result); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < n; i += step {
					part := bytes.Clone(src[i:min(i+step, n)])
					if used, err := cur.Feed(part, false); err != nil || used != len(part) {
						t.Fatalf("mode=%d length=%d used=%d", mode, n, used)
					}
					clear(part)
				}
				if _, err := cur.Feed(nil, true); err != nil {
					t.Fatal(err)
				}
				if result.calls != 1 || result.facts.Raw.Bytes != n || result.facts.RawStart != 19 || result.facts.RawEnd != 19+n {
					t.Fatalf("identity mode=%d length=%d step=%d", mode, n, step)
				}
				if step == 1 {
					want, work = result, cur.Stats()
					continue
				}
				if result.facts != want.facts || result.spelling != want.spelling || result.status != want.status || !bytes.Equal(result.selected, want.selected) || result.source != want.source || cur.Stats() != work {
					t.Fatalf("delivery mode=%d length=%d step=%d facts=%t spelling=%t status=%t data=%t source=%t stats=%t", mode, n, step, result.facts == want.facts, result.spelling == want.spelling, result.status == want.status, bytes.Equal(result.selected, want.selected), result.source == want.source, cur.Stats() == work)
				}
			}
		}
	}
}
